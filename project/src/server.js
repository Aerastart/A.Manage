import http from 'node:http';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {promises as fs} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {Registry,Runner,inspect,checkService,fail,sanitize} from './core.js';
const here=path.dirname(fileURLToPath(import.meta.url));
const web=path.resolve(here,'../web');
const data=process.env.A_MANAGE_DATA_DIR||path.join(os.homedir(),'.a-manage');
const registry=new Registry(path.join(data,'registry.json'));await registry.load();
const runner=new Runner();
const host=process.env.A_MANAGE_HOST||'127.0.0.1';const port=Number(process.env.A_MANAGE_PORT||4178);
if(host!=='127.0.0.1'&&host!=='::1')throw new Error('首期仅允许回环地址监听，远程访问需要单独安全设计');
const token=process.env.A_MANAGE_TOKEN||crypto.randomBytes(32).toString('hex');
const sessions=new Map();const operations=new Map();const inFlight=new Map();
// Static assets are immutable during one server run: avoid filesystem reads on each page navigation.
const staticAssets=new Map();for(const name of ['index.html','app.js','style.css'])staticAssets.set(name,await fs.readFile(path.join(web,name)));
// The registry is loaded once; snapshots are materialized only after a change, not per request.
let snapshot=null;const invalidate=()=>{snapshot=null};const projectsSnapshot=()=>snapshot??=registry.projects.map(p=>({...p,services:p.services.map(s=>({...s,runtime:runner.state(s)}))}));
runner.subscribers.add(e=>{if(e.type==='state')invalidate()});
const json=(res,status,obj)=>{res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj))};
const read=async req=>{let s='';for await(const b of req){s+=b;if(s.length>64*1024)throw fail(413,'请求过大')}try{return JSON.parse(s||'{}')}catch{throw fail(400,'JSON 格式错误')}};
const auth=req=>{const value=req.headers.authorization||'';const supplied=value.startsWith('Bearer ')?value.slice(7):'';const a=Buffer.from(supplied);const b=Buffer.from(token);return a.length===b.length&&crypto.timingSafeEqual(a,b)};
const originOK=req=>{const origin=req.headers.origin;if(!origin)return true;try{const u=new URL(origin);return (u.hostname==='127.0.0.1'||u.hostname==='localhost')&&u.port===String(port)}catch{return false}};
const route=async(req,res)=>{
 const u=new URL(req.url,'http://localhost');const url=u.pathname;const method=req.method;
 if(url==='/healthz'&&method==='GET')return json(res,200,{status:'ok',version:'0.1.0'});
 if(url==='/api/v1/session'&&method==='POST'){if(!originOK(req))throw fail(403,'Origin 不允许');const body=await read(req);const a=Buffer.from(String(body.token||''));const b=Buffer.from(token);if(a.length!==b.length||!crypto.timingSafeEqual(a,b))throw fail(401,'访问口令错误');const sid=crypto.randomBytes(32).toString('hex');sessions.set(sid,Date.now()+8*3600000);res.setHeader('set-cookie','am_session='+sid+'; HttpOnly; SameSite=Strict; Path=/');return json(res,200,{ok:true})}
 const cookie=String(req.headers.cookie||'').match(/(?:^|;\s*)am_session=([a-f0-9]{64})(?:;|$)/);const session=cookie&&sessions.get(cookie[1]);const authorized=auth(req)||(session&&session>Date.now());
 if(url.startsWith('/api/')){if(!authorized)throw fail(401,'未授权');if(!originOK(req))throw fail(403,'Origin 不允许');if(method!=='GET'&&req.headers['x-am-action']!=='confirmed')throw fail(403,'操作必须由明确确认的客户端提交');
 if(url==='/api/v1/projects'&&method==='GET')return json(res,200,{projects:registry.projects.map(p=>({...p,services:p.services.map(s=>({...s,runtime:runner.state(s)}))}))});
 if(url==='/api/v1/projects'&&method==='POST'){const project=await registry.add(await read(req));invalidate();return json(res,201,{project})}
 let m=url.match(/^\/api\/v1\/projects\/([^/]+)\/services$/);if(m&&method==='POST'){const service=await registry.addService(m[1],await read(req));invalidate();return json(res,201,{service})}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/scan$/);if(m&&method==='POST'){const p=registry.projects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');return json(res,200,{report:await inspect(p.root)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/(logs|check)$/);if(m&&method==='GET'){const {service}=registry.find(m[1]);return json(res,200,m[2]==='logs'?{logs:runner.logs(service)}:{check:await checkService(service,runner)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/operations$/);if(m&&method==='POST'){const {service}=registry.find(m[1]);const b=await read(req);if(!['start','stop','restart'].includes(b.action))throw fail(400,'无效操作');const key=String(req.headers['idempotency-key']||'');if(!/^[a-zA-Z0-9_-]{8,100}$/.test(key))throw fail(400,'缺少有效 Idempotency-Key');const scope=m[1]+':'+key;
 const existing=operations.get(scope);if(existing){if(existing.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,200,existing)}
 const pending=inFlight.get(scope);if(pending){if(pending.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,202,await pending.promise)}
 const job={action:b.action,promise:(async()=>{const result={operationId:crypto.randomUUID(),serviceId:m[1],action:b.action,result:await runner[b.action](service)};operations.set(scope,result);if(operations.size>5000)operations.delete(operations.keys().next().value);return result})()};
 inFlight.set(scope,job);
 try{return json(res,202,await job.promise)}finally{inFlight.delete(scope)}}
 if(url==='/api/v1/events'&&method==='GET'){res.writeHead(200,{'content-type':'text/event-stream','cache-control':'no-cache, no-transform','connection':'keep-alive'});res.write(': connected\n\n');const cb=e=>res.write('data: '+JSON.stringify(e)+'\n\n');runner.subscribers.add(cb);const timer=setInterval(()=>res.write(': heartbeat\n\n'),15000);req.on('close',()=>{clearInterval(timer);runner.subscribers.delete(cb)});return}
 throw fail(404,'接口不存在')}
 if(method!=='GET')throw fail(405,'不支持的方法');
 const file=url==='/'?'index.html':url.slice(1);if(!['index.html','app.js','style.css'].includes(file))throw fail(404,'资源不存在');
 const content=staticAssets.get(file);res.writeHead(200,{'content-type':file.endsWith('.js')?'text/javascript; charset=utf-8':file.endsWith('.css')?'text/css; charset=utf-8':'text/html; charset=utf-8','x-content-type-options':'nosniff','content-security-policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});res.end(content);
};
const server=http.createServer((req,res)=>{route(req,res).catch(e=>{if(!res.headersSent)json(res,e.status||500,{error:sanitize(e.message||'内部错误')});else res.end()})});
server.listen(port,host,()=>{console.log('A.Manage Web: http://'+host+':'+port);if(!process.env.A_MANAGE_TOKEN)console.log('首次启动临时访问口令（仅本机）：'+token);console.log('运行数据目录：'+data)});
