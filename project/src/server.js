import http from 'node:http';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
import crypto from 'node:crypto';
import {promises as fs} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {Registry,Runner,inspect,suggestServices,checkService,fail,sanitize} from './core.js';
const here=path.dirname(fileURLToPath(import.meta.url));
const web=path.resolve(here,'../web');
const data=process.env.A_MANAGE_DATA_DIR||path.resolve(here,'../../../..','AI','data','Projects','A.Manage');
if(!process.env.A_MANAGE_DATA_DIR)throw new Error('请先设置 A_MANAGE_DATA_DIR 为本项目专属数据目录');
const registry=new Registry(path.join(data,'registry.json'));await registry.load();
const runner=new Runner();
const execFileAsync=promisify(execFile);
let pickerBusy=false;
const host=process.env.A_MANAGE_HOST||'127.0.0.1';const port=Number(process.env.A_MANAGE_PORT||4178);
if(host!=='127.0.0.1'&&host!=='::1')throw new Error('首期仅允许回环地址监听，远程访问需要单独安全设计');
const operations=new Map();const inFlight=new Map();
// Per-launch capability and HttpOnly browser session; a fixed confirmation header is not authentication.
const accessKey=process.env.A_MANAGE_ACCESS_KEY||crypto.randomBytes(32).toString('hex');
if(!/^[0-9a-f]{64}$/.test(accessKey))throw Error('A_MANAGE_ACCESS_KEY 必须是 32 字节随机十六进制');
const sessions=new Map();

const equalSecret=(a,b)=>typeof a==='string'&&typeof b==='string'&&/^[0-9a-f]{64}$/.test(a)&&/^[0-9a-f]{64}$/.test(b)&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
const sessionOK=req=>{
 const cookie=String(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('am_session='));
 const token=cookie?.slice('am_session='.length);
 if(!token)return false;
 const expiry=sessions.get(token);
 if(!expiry)return false;
 if(expiry<Date.now()){sessions.delete(token);return false}
 return true;
};
// Static assets are immutable during one server run: avoid filesystem reads on each page navigation.
const staticAssets=new Map();for(const name of ['index.html','app.js','style.css'])staticAssets.set(name,await fs.readFile(path.join(web,name)));
// The registry is loaded once; snapshots are materialized only after a change, not per request.
let snapshot=null;const invalidate=()=>{snapshot=null};const projectsSnapshot=()=>snapshot??=registry.projects.map(p=>({...p,services:p.services.map(s=>({...s,runtime:runner.state(s)}))}));
runner.subscribers.add(e=>{if(e.type==='state'||e.type==='port')invalidate()});
const json=(res,status,obj)=>{res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj))};
const read=async req=>{let s='';for await(const b of req){s+=b;if(s.length>64*1024)throw fail(413,'请求过大')}try{return JSON.parse(s||'{}')}catch{throw fail(400,'JSON 格式错误')}};
const originOK=req=>{const origin=req.headers.origin;if(!origin)return true;try{const u=new URL(origin);return u.origin==='http://'+req.headers.host&&u.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(u.hostname)&&u.port===String(port)}catch{return false}};
const route=async(req,res)=>{
 const authority=String(req.headers.host||'');if(!['127.0.0.1:'+port,'localhost:'+port,'[::1]:'+port].includes(authority))throw fail(403,'只允许本机地址访问');
 const u=new URL(req.url,'http://localhost');const url=u.pathname;const method=req.method;
 if(url==='/healthz'&&method==='GET'){
  return json(res,200,{status:'ok',version:'0.1.0'});
 }
 if(url.startsWith('/api/')){
 if(!originOK(req))throw fail(403,'Origin 不允许');
 if(url==='/api/v1/session'&&method==='POST'){
  if(!req.headers.origin||!originOK(req))throw fail(403,'会话建立必须来自同源浏览器');
  if(!equalSecret(req.headers['x-am-bootstrap'],accessKey))throw fail(403,'未授权的本机客户端');
  const token=crypto.randomBytes(32).toString('hex');
  sessions.set(token,Date.now()+8*60*60*1000);
  if(sessions.size>64){for(const [key,expires] of sessions){if(expires<Date.now()||sessions.size>64)sessions.delete(key)}}
  res.setHeader('set-cookie','am_session='+token+'; HttpOnly; SameSite=Strict; Path=/api; Max-Age=28800');
  return json(res,200,{authorized:true});
 }
 if(!sessionOK(req))throw fail(401,'未授权：请从 A.Manage 启动器打开页面');
 if(method!=='GET'&&(req.headers.origin===undefined||req.headers['x-am-action']!=='confirmed'))throw fail(403,'操作需要同源浏览器明确确认');
 if(url==='/api/v1/pick-directory'&&method==='POST'){
  if(process.platform!=='win32')throw fail(501,'目录选择目前仅支持 Windows');
  if(pickerBusy)throw fail(409,'已有目录选择窗口，请先完成或取消');
  pickerBusy=true;
  try{
   const script="Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; $owner.ShowInTaskbar = $false; $owner.Opacity = 0; $owner.Show(); try { $dialog = New-Object System.Windows.Forms.FolderBrowserDialog; $dialog.Description = '选择已有项目文件夹（仅登记，不修改目录）'; $dialog.ShowNewFolderButton = $false; if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dialog.SelectedPath) } } finally { $dialog.Dispose(); $owner.Dispose() }";
   const {stdout}=await execFileAsync('powershell.exe',['-NoProfile','-STA','-Command',script],{windowsHide:false,encoding:'utf8',timeout:120000,maxBuffer:16384});
   const selected=stdout.trim();if(!selected)return json(res,200,{cancelled:true});
   const root=await fs.realpath(selected);if(!(await fs.stat(root)).isDirectory())throw fail(400,'所选路径不是目录');
   return json(res,200,{cancelled:false,root});
  }catch(e){if(e.killed||e.signal==='SIGTERM')throw fail(408,'目录选择超时，请重试');throw fail(e.status||500,'无法打开目录选择窗口：'+sanitize(e.message))}finally{pickerBusy=false}
 }
 if(url==='/api/v1/pick-executable'&&method==='POST'){
  if(process.platform!=='win32')throw fail(501,'文件选择目前仅支持 Windows');
  if(pickerBusy)throw fail(409,'已有选择窗口，请先完成或取消');
  pickerBusy=true;
  try{
   const script="Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; $owner.ShowInTaskbar = $false; $owner.Opacity = 0; $owner.Show(); try { $dialog = New-Object System.Windows.Forms.OpenFileDialog; $dialog.Title = '选择已有启动程序或脚本'; $dialog.Filter = '启动文件 (*.exe;*.cmd;*.bat)|*.exe;*.cmd;*.bat|所有文件 (*.*)|*.*'; $dialog.CheckFileExists = $true; if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dialog.FileName) } } finally { $dialog.Dispose(); $owner.Dispose() }";
   const {stdout}=await execFileAsync('powershell.exe',['-NoProfile','-STA','-Command',script],{windowsHide:false,encoding:'utf8',timeout:120000,maxBuffer:16384});
   return json(res,200,stdout.trim()?{cancelled:false,file:stdout.trim()}:{cancelled:true});
  }catch(e){throw fail(500,'无法选择文件：'+sanitize(e.message))}finally{pickerBusy=false}
 }
 if(url==='/api/v1/projects'&&method==='GET')return json(res,200,{projects:projectsSnapshot()});
 if(url==='/api/v1/projects'&&method==='POST'){const project=await registry.add(await read(req));invalidate();return json(res,201,{project})}
 let m=url.match(/^\/api\/v1\/projects\/([^/]+)\/services$/);if(m&&method==='POST'){const service=await registry.addService(m[1],await read(req));invalidate();return json(res,201,{service})}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)$/);if(m&&method==='PATCH'){const b=await read(req);const project=await registry.renameProject(m[1],b.name);invalidate();return json(res,200,{project})}
 if(m&&method==='DELETE'){const p=registry.projects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');for(const s of p.services)if(['starting','running','stopping'].includes(runner.state(s).state))throw fail(409,'项目存在运行中的服务，拒绝取消登记');const result=await registry.removeProject(m[1]);invalidate();return json(res,200,result)}
 m=url.match(/^\/api\/v1\/services\/([^/]+)$/);if(m&&method==='PATCH'){const {service}=registry.find(m[1]);if(['starting','running','stopping'].includes(runner.state(service).state))throw fail(409,'请先停止服务，再编辑启动配置');const result=await registry.updateService(m[1],await read(req));invalidate();return json(res,200,{service:result})}
 if(m&&method==='DELETE'){const {service}=registry.find(m[1]);if(['starting','running','stopping'].includes(runner.state(service).state))throw fail(409,'服务仍在运行，拒绝取消登记');const result=await registry.removeService(m[1]);invalidate();return json(res,200,result)}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/suggestions$/);if(m&&method==='GET'){const p=registry.projects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');return json(res,200,await suggestServices(p.root))}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/scan$/);if(m&&method==='POST'){const p=registry.projects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');return json(res,200,{report:await inspect(p.root)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/(logs|check)$/);if(m&&method==='GET'){const {service}=registry.find(m[1]);return json(res,200,m[2]==='logs'?{logs:runner.logs(service)}:{check:await checkService(service,runner)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/operations$/);if(m&&method==='POST'){const {service}=registry.find(m[1]);const b=await read(req);if(!['start','stop','restart'].includes(b.action))throw fail(400,'无效操作');const key=String(req.headers['idempotency-key']||'');if(!/^[a-zA-Z0-9_-]{8,100}$/.test(key))throw fail(400,'缺少有效 Idempotency-Key');const scope=m[1]+':'+key;
 const existing=operations.get(scope);if(existing){if(existing.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,200,existing)}
 const pending=inFlight.get(scope);if(pending){if(pending.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,202,await pending.promise)}
 const job={action:b.action,promise:(async()=>{const result={operationId:crypto.randomUUID(),serviceId:m[1],action:b.action,result:await runner[b.action](service)};operations.set(scope,result);if(operations.size>5000)operations.delete(operations.keys().next().value);return result})()};
 inFlight.set(scope,job);
 try{return json(res,202,await job.promise)}finally{inFlight.delete(scope)}}
 if(url==='/api/v1/events'&&method==='GET'){res.writeHead(200,{'content-type':'text/event-stream','cache-control':'no-cache, no-transform','connection':'keep-alive'});res.write(': connected\n\n');const cb=e=>{if(!sessionOK(req)){res.end();return}res.write('data: '+JSON.stringify(e)+'\n\n')};runner.subscribers.add(cb);const timer=setInterval(()=>{if(!sessionOK(req)){res.end();return}res.write(': heartbeat\n\n')},15000);res.on('close',()=>{clearInterval(timer);runner.subscribers.delete(cb)});return}
 throw fail(404,'接口不存在')}
 if(method!=='GET')throw fail(405,'不支持的方法');
 const file=url==='/'?'index.html':url.slice(1);if(!['index.html','app.js','style.css'].includes(file))throw fail(404,'资源不存在');
 const content=staticAssets.get(file);res.writeHead(200,{'content-type':file.endsWith('.js')?'text/javascript; charset=utf-8':file.endsWith('.css')?'text/css; charset=utf-8':'text/html; charset=utf-8','x-content-type-options':'nosniff','content-security-policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});res.end(content);
};
const server=http.createServer((req,res)=>{route(req,res).catch(e=>{if(!res.headersSent)json(res,e.status||500,{error:sanitize(e.message||'内部错误')});else res.end()})});
server.listen(port,host,()=>{
 if(process.connected)process.send({type:'am-ready',port});
 console.log('A.Manage Web: http://'+host+':'+port);
 if(!process.env.A_MANAGE_ACCESS_KEY)console.log('直接启动访问地址（请勿转发）：http://'+host+':'+port+'/#access='+accessKey);
 console.log('运行数据目录：'+data);
});
