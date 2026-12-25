import http from 'node:http';
import net from 'node:net';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
import crypto from 'node:crypto';
import {promises as fs} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {Registry} from '../modules/project-registry/service.js';
import {Runner,checkService,serviceCommandKey,projectPortRelease,observePreviousJob} from '../modules/service-runtime/service.js';
import {createCodeScan} from '../modules/code-scan/service.js';
import {fail,sanitize,rootPath,runtimeRevision} from './shared.js';
import {OperationAudit} from '../modules/activity-log/service.js';
const {inspect,suggestServices}=createCodeScan({rootPath,serviceCommandKey});
import {loadModuleCatalog} from './module-loader.js';
const here=path.dirname(fileURLToPath(import.meta.url));
const web=path.resolve(here,'../web');
const moduleCatalog=await loadModuleCatalog(path.resolve(here,'..'));
const activityModule=moduleCatalog['activity-log'];
if(activityModule.manifest.hostAsset!=='/modules/activity-log.js')throw new Error('activity-log host asset does not match the established Web import');
if(!process.env.A_MANAGE_DATA_DIR)throw new Error('请先设置 A_MANAGE_DATA_DIR 为本项目专属数据目录');
const data=await fs.realpath(process.env.A_MANAGE_DATA_DIR);
// Windows named pipe: kernel-owned lifetime lock, no disk lock file.
const dataIdentity=crypto.createHash('sha256').update(process.platform==='win32'?data.toLowerCase():data).digest('hex');
const instanceGuard=process.platform==='win32'?net.createServer(socket=>socket.destroy()):null;
if(instanceGuard){
 const pipe=String.raw`\\.\pipe\A.Manage-`+dataIdentity;
 await new Promise((resolve,reject)=>{
  instanceGuard.once('error',reject);
  instanceGuard.listen(pipe,()=>{instanceGuard.removeListener('error',reject);resolve()});
 }).catch(e=>{throw new Error('启动阶段：数据目录实例锁获取失败，可能已有 Manage 实例：'+e.code,{cause:e})});
 instanceGuard.on('error',e=>{console.error('实例锁异常：'+e.message);process.exit(1)});
 instanceGuard.unref();
}
// These three repository roots were retired by the ecosystem owner; scope to this installation's sibling repository roots, not arbitrary projects with the same names.
const ecosystemRoot=path.resolve(here,'../../..');
const retiredRoots=['A.Navigation','A.Toolset','A.Blog'].map(name=>path.join(ecosystemRoot,name));
const registry=new Registry(path.join(data,'registry.json'),{retiredRoots});try{await registry.load()}catch(e){throw new Error('启动阶段：读取项目登记失败：'+e.message,{cause:e})}
const version=JSON.parse(await fs.readFile(path.resolve(here,'../package.json'),'utf8')).version;
const loadedRevision=await runtimeRevision(path.resolve(here,'..'));
const operationAudit=new OperationAudit(data);await operationAudit.load();
const runner=new Runner();
const execFileAsync=promisify(execFile);
let pickerBusy=false;
async function pickPath(directory){
 if(process.platform!=='win32')throw fail(501,'路径选择目前仅支持 Windows');
 if(pickerBusy)throw fail(409,'已有选择窗口，请先完成或取消');
 pickerBusy=true;
 try{
 const common="Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; $owner.ShowInTaskbar = $false; $owner.Opacity = 0; $owner.Show(); ";
 const body=directory?" $dialog = New-Object System.Windows.Forms.FolderBrowserDialog; $dialog.Description = '选择已有项目文件夹（仅登记，不修改目录）'; $dialog.ShowNewFolderButton = $false; if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dialog.SelectedPath) }":" $dialog = New-Object System.Windows.Forms.OpenFileDialog; $dialog.Title = '选择已有启动程序或脚本'; $dialog.Filter = '启动文件 (*.exe;*.cmd;*.bat)|*.exe;*.cmd;*.bat|所有文件 (*.*)|*.*'; $dialog.CheckFileExists = $true; if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dialog.FileName) }";
 const script=common+'try {'+body+' } finally { $dialog.Dispose(); $owner.Dispose() }';
 const {stdout}=await execFileAsync('powershell.exe',['-NoProfile','-STA','-Command',script],{windowsHide:false,encoding:'utf8',timeout:120000,maxBuffer:16384});
 const selected=stdout.trim();if(!selected)return {cancelled:true};
 const resolved=await fs.realpath(selected);const stat=await fs.stat(resolved);
 if(directory?!stat.isDirectory():!stat.isFile())throw fail(400,'所选路径类型无效');
 return directory?{cancelled:false,root:resolved}:{cancelled:false,file:resolved};
 }catch(e){if(e.killed||e.signal==='SIGTERM')throw fail(408,'路径选择超时，请重试');throw fail(e.status||500,'无法选择路径：'+sanitize(e.message))}finally{pickerBusy=false}
}

const host=process.env.A_MANAGE_HOST||'127.0.0.1';const port=Number(process.env.A_MANAGE_PORT||4178);
if(host!=='127.0.0.1'&&host!=='::1')throw new Error('首期仅允许回环地址监听，远程访问需要单独安全设计');
const batchJobs=new Map();const operations=new Map();const inFlight=new Map();const serviceLocks=new Set();const batchReservations=new Set();

async function recordedOperation(id,action,operationId=crypto.randomUUID()){
 const {project,service}=registry.find(id);const meta={operationId,projectId:project.id,serviceId:id,action,runtimeRevision:loadedRevision};
 try{const result=await runner[action](service);const ok=!['failed'].includes(result.state);await operationAudit.record({...meta,ok,outcome:ok?(['running','stopped'].includes(result.state)?result.state:'accepted'):'failed'});return result}
 catch(e){await operationAudit.record({...meta,ok:false,outcome:'rejected'});throw e}
}
async function locked(id,fn,{batch=false}={}){if(serviceLocks.has(id)||(!batch&&batchReservations.size>0))throw fail(409,'服务正在操作');if(serviceLocks.size>=4)throw fail(409,'全局操作并发已达上限，请稍后重试');serviceLocks.add(id);try{return await fn()}finally{serviceLocks.delete(id)}}
// Validate the allowlisted assets at startup; requests read the current files.
for(const name of ['index.html','app.js','style.css']){try{await fs.readFile(path.join(web,name))}catch(e){throw new Error('启动阶段：加载 Web 资源 '+name+' 失败：'+e.message,{cause:e})}}
// The registry is loaded once; snapshots are materialized only after a change, not per request.
let portRefresh=null;let runtimeBatchBusy=false;
function refreshPortObservations(){
 if(portRefresh)return portRefresh;
 portRefresh=runner.observePorts(registry.activeProjects.flatMap(p=>p.services)).finally(()=>{portRefresh=null});
 return portRefresh;
}
let snapshot=null;const invalidate=()=>{snapshot=null};const projectsSnapshot=()=>snapshot??=registry.activeProjects.map(p=>({...p,services:p.services.map(s=>({...s,runtime:runner.state(s)}))}));
runner.subscribers.add(e=>{if(e.type==='state'||e.type==='port')invalidate()});
const json=(res,status,obj)=>{res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj))};
const read=async req=>{let s='';for await(const b of req){s+=b;if(s.length>64*1024)throw fail(413,'请求过大')}try{return JSON.parse(s||'{}')}catch{throw fail(400,'JSON 格式错误')}};
const originOK=req=>{const origin=req.headers.origin;if(!origin)return true;try{const u=new URL(origin);return u.origin==='http://'+req.headers.host&&u.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(u.hostname)&&u.port===String(port)}catch{return false}};
const route=async(req,res)=>{
 const authority=String(req.headers.host||'');if(!['127.0.0.1:'+port,'localhost:'+port,'[::1]:'+port].includes(authority))throw fail(403,'只允许本机地址访问');
 const u=new URL(req.url,'http://localhost');const url=u.pathname;const method=req.method;
 if(url==='/healthz'&&method==='GET'){
  return json(res,200,{status:'ok',application:'A.Manage',mode:'local-development',version,dataIdentity,runtimeRevision:loadedRevision,runtimePid:process.pid,features:['project-progress','expected-port-checks','progress-overview','runtime-batch-check','operation-audit','prior-job-observation']});
 }
 if(url.startsWith('/api/')){
 if(!originOK(req))throw fail(403,'Origin 不允许');
 if(method!=='GET'&&(req.headers.origin===undefined||req.headers['x-am-action']!=='confirmed'))throw fail(403,'操作需要同源浏览器明确确认');
 if((url==='/api/v1/pick-directory'||url==='/api/v1/pick-executable')&&method==='POST'){
 const directory=url.endsWith('directory');return json(res,200,await pickPath(directory));
 }
 if(url==='/api/v1/operation-audit'&&method==='GET')return json(res,200,operationAudit.snapshot());
 if(url==='/api/v1/workspace'&&method==='GET')return json(res,200,{categories:registry.categories,groups:registry.activeGroups});
 if(url==='/api/v1/workspace'&&method==='PUT'){const result=await registry.updateWorkspace(await read(req));invalidate();return json(res,200,result)}
 if(url==='/api/v1/batch'&&method==='POST'){
 const b=await read(req);if(!['start','stop','restart'].includes(b.action)||!Array.isArray(b.services)||!b.services.length||b.services.length>200||b.services.some(s=>typeof s!=='string'))throw fail(400,'批量操作无效');
 const ids=[...new Set(b.services)];const key=String(req.headers['idempotency-key']||'');
 if(!/^[a-zA-Z0-9_-]{8,100}$/.test(key))throw fail(400,'缺少有效 Idempotency-Key');
 const signature=JSON.stringify([b.action,ids]);
 const prior=batchJobs.get(key);if(prior){if(prior.signature!==signature)throw fail(409,'幂等键已用于其他批量操作');return json(res,200,await prior.promise)}
 for(const id of ids)registry.find(id);
 if(batchJobs.size>=1000){const old=[...batchJobs].find(([,job])=>job.done);if(!old)throw fail(409,'批量任务过多');batchJobs.delete(old[0])}
 if(ids.some(id=>serviceLocks.has(id)||batchReservations.has(id)))throw fail(409,'批量任务包含正在操作的服务');
 if(batchReservations.size||serviceLocks.size)throw fail(409,'已有操作正在执行，请完成后再提交批量任务');
 for(const id of ids)batchReservations.add(id);
 const job={signature,done:false};job.promise=Promise.resolve().then(async()=>{
 const results=new Array(ids.length);let cursor=0;
 await Promise.all(Array.from({length:Math.min(4,ids.length)},async()=>{while(cursor<ids.length){const index=cursor++,id=ids[index];try{results[index]={id,ok:true,result:await locked(id,()=>recordedOperation(id,b.action),{batch:true})}}catch(e){results[index]={id,ok:false,error:sanitize(e.message)}}}}));
 invalidate();return {results};
 }).finally(()=>{for(const id of ids)batchReservations.delete(id);job.done=true});batchJobs.set(key,job);return json(res,200,await job.promise);
 }
 if(url==='/api/v1/runtime-checks'&&method==='GET'){
 const offset=Number(u.searchParams.get('offset')??'0'),limit=Number(u.searchParams.get('limit')??'20');
 if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>50)throw fail(400,'无效的运行状态分页');
 if(runtimeBatchBusy)throw fail(409,'已有批量运行检查，请稍后重试');runtimeBatchBusy=true;
 try{
  const active=registry.activeProjects.flatMap(p=>p.services.map(s=>({projectId:p.id,serviceId:s.id}))),page=active.slice(offset,offset+limit),results=new Array(page.length);let cursor=0;
  await Promise.all(Array.from({length:Math.min(2,page.length)},async()=>{while(cursor<page.length){const index=cursor++,item=page[index];try{const {service}=registry.find(item.serviceId);results[index]={...item,check:await checkService(service,runner)}}catch(e){results[index]={...item,error:sanitize(e.message||'检查失败')}}}}));
  return json(res,200,{results,total:active.length,offset,limit,checkedAt:new Date().toISOString()});
 }finally{runtimeBatchBusy=false}
 }
 if(url==='/api/v1/progress-overview'&&method==='GET'){const offset=Number(u.searchParams.get('offset')??'0'),limit=Number(u.searchParams.get('limit')??'20');return json(res,200,await registry.progressOverview({offset,limit}))}
 if(url==='/api/v1/projects'&&method==='GET'){await refreshPortObservations();return json(res,200,{projects:projectsSnapshot()})}
 if(url==='/api/v1/projects'&&method==='POST'){const project=await registry.add(await read(req));invalidate();return json(res,201,{project})}
 let m=url.match(/^\/api\/v1\/projects\/([^/]+)\/services$/);if(m&&method==='POST'){const service=await registry.addService(m[1],await read(req));invalidate();return json(res,201,{service})}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)$/);if(m&&method==='PATCH'){const b=await read(req);const project=await registry.renameProject(m[1],b.name);invalidate();return json(res,200,{project})}
 if(m&&method==='DELETE'){const p=registry.activeProjects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');const result=await registry.removeProject(m[1],current=>{for(const s of current.services)if(serviceLocks.has(s.id)||batchReservations.has(s.id)||runner.live.has(s.id)||runner.pending.has(s.id)||runner.stopping.has(s.id)||runner.restarting.has(s.id))throw fail(409,'项目存在运行中或正在操作的服务，请先停止服务再取消登记')});invalidate();return json(res,200,result)}
 m=url.match(/^\/api\/v1\/services\/([^/]+)$/);if(m&&method==='PATCH')return locked(m[1],async()=>{const {service}=registry.find(m[1]);if(runner.live.has(service.id)||runner.pending.has(service.id)||runner.restarting.has(service.id)||['starting','running','stopping'].includes(runner.state(service).state))throw fail(409,'请先停止服务，再编辑启动配置');const result=await registry.updateService(m[1],await read(req));invalidate();return json(res,200,{service:result})});
 if(m&&method==='DELETE')return locked(m[1],async()=>{const {service}=registry.find(m[1]);if(runner.live.has(service.id)||runner.pending.has(service.id)||runner.restarting.has(service.id)||['starting','running','stopping'].includes(runner.state(service).state))throw fail(409,'服务仍在运行，拒绝取消登记');const result=await registry.removeService(m[1]);invalidate();return json(res,200,result)});
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/progress$/);if(m&&method==='GET')return json(res,200,{progress:await registry.projectProgress(m[1])});
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/suggestions$/);if(m&&method==='GET'){const p=registry.activeProjects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');const data=await suggestServices(p.root);return json(res,200,{...data,suggestions:data.suggestions.filter(item=>!p.services.some(s=>serviceCommandKey(s)===serviceCommandKey(item)))})}
 m=url.match(/^\/api\/v1\/projects\/([^/]+)\/scan$/);if(m&&method==='POST'){const p=registry.activeProjects.find(p=>p.id===m[1]);if(!p)throw fail(404,'项目不存在');return json(res,200,{report:await inspect(p.root)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/prior-job$/);if(m&&method==='GET'){const {service}=registry.find(m[1]);return json(res,200,{observation:await observePreviousJob(service,runner)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/(logs|check)$/);if(m&&method==='GET'){const {service}=registry.find(m[1]);return json(res,200,m[2]==='logs'?{logs:runner.logs(service)}:{check:await checkService(service,runner)})}
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/release-port$/);if(m&&(method==='GET'||method==='POST'))return locked(m[1],async()=>{const {service}=registry.find(m[1]);const project=registry.projects.find(p=>p.services.some(x=>x.id===service.id));if(runner.pending.has(service.id)||runner.stopping.has(service.id)||runner.restarting.has(service.id))throw fail(409,'服务正在操作');const port=service.port||runner.state(service).detectedPort;if(!port)throw fail(409,'请先配置实际占用端口');if(registry.projects.some(p=>p.services.some(x=>x.id!==service.id&&(x.port===port||runner.state(x).network?.some(n=>n.port===port)))))throw fail(409,'端口与其他登记服务冲突');const expected=method==='POST'?await read(req):null;if(method==='POST'&&(!expected||expected.port!==port||!Number.isInteger(expected.pid)||typeof expected.stamp!=='string'||typeof expected.executable!=='string'||typeof expected.manualConfirmed!=='boolean'))throw fail(400,'需要确认监听进程身份');if(runner.live.get(service.id)?.job?.ready)throw fail(409,'此服务由当前管理器独占 Job 控制，请使用停止操作释放端口');if(expected&&await runner.protectsPid(expected.pid,service.id))throw fail(409,'监听进程属于其他受控服务或其归属暂不可核验');const result=await projectPortRelease({...service,port},project.root,expected);if(expected){if(portRefresh)await portRefresh;await refreshPortObservations();invalidate()}return json(res,200,{result})});
 m=url.match(/^\/api\/v1\/services\/([^/]+)\/operations$/);if(m&&method==='POST'){const b=await read(req);if(!['start','stop','restart'].includes(b.action))throw fail(400,'无效操作');const key=String(req.headers['idempotency-key']||'');if(!/^[a-zA-Z0-9_-]{8,100}$/.test(key))throw fail(400,'缺少有效 Idempotency-Key');const scope=m[1]+':'+key;
 const existing=operations.get(scope);if(existing){if(existing.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,200,existing)}
 const pending=inFlight.get(scope);if(pending){if(pending.action!==b.action)throw fail(409,'幂等键已用于其他操作');return json(res,202,await pending.promise)}
 const job={action:b.action,promise:locked(m[1],async()=>{const result={operationId:crypto.randomUUID(),serviceId:m[1],action:b.action};result.result=await recordedOperation(m[1],b.action,result.operationId);operations.set(scope,result);if(operations.size>5000)operations.delete(operations.keys().next().value);return result})};
 inFlight.set(scope,job);
 try{return json(res,202,await job.promise)}finally{inFlight.delete(scope)}}
 if(url==='/api/v1/events'&&method==='GET'){res.writeHead(200,{'content-type':'text/event-stream','cache-control':'no-cache, no-transform','connection':'keep-alive'});res.write(': connected\n\n');const cb=e=>{if(!res.write('data: '+JSON.stringify(e)+'\n\n'))res.destroy()};runner.subscribers.add(cb);const timer=setInterval(()=>{if(!res.write(': heartbeat\n\n'))res.destroy()},15000);res.on('close',()=>{clearInterval(timer);runner.subscribers.delete(cb)});return}
 throw fail(404,'接口不存在')}
 if(method!=='GET')throw fail(405,'不支持的方法');
 const file=url==='/'?'index.html':url.slice(1);const activityAsset=activityModule.manifest.hostAsset.slice(1);if(!['index.html','app.js','style.css',activityAsset].includes(file))throw fail(404,'资源不存在');
 const content=await fs.readFile(file===activityAsset?activityModule.entryPath:path.join(web,file));res.writeHead(200,{'content-type':file.endsWith('.js')?'text/javascript; charset=utf-8':file.endsWith('.css')?'text/css; charset=utf-8':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});res.end(content);
};
if(!Number.isInteger(port)||port<1||port>65535)throw Error('无效监听端口');
const server=http.createServer((req,res)=>{route(req,res).catch(e=>{if(!res.headersSent)json(res,e.status||500,{error:sanitize(e.message||'内部错误')});else res.end()})});
server.on('close',()=>instanceGuard?.close());
server.on('error',e=>{instanceGuard?.close();console.error('启动阶段：HTTP 监听失败：'+e.message);process.exitCode=1;if(process.connected)process.disconnect()});
server.listen(port,host,()=>{
 if(process.connected)process.send({type:'am-ready',port});
 console.log('A.Manage Web: http://'+host+':'+port);

 console.log('运行数据目录：'+data);
});
