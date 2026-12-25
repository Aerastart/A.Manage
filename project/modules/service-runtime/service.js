import {spawn,execFile} from 'node:child_process';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import {promisify} from 'node:util';
import {randomUUID,createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {sanitize,fail} from '../../src/shared.js';
// Minimal inherited environment: never pass unrelated project credentials into managed children.
export function childEnvironment(source=process.env){
 const allow=['SystemRoot','WINDIR','ComSpec','PATH','PATHEXT','TEMP','TMP','USERPROFILE','HOMEDRIVE','HOMEPATH','APPDATA','LOCALAPPDATA','PROGRAMFILES','PROGRAMFILES(X86)','PROGRAMW6432','PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS','LANG','LC_ALL'];
 const env={};for(const key of allow){const actual=Object.keys(source).find(k=>k.toUpperCase()===key.toUpperCase());if(actual&&typeof source[actual]==='string')env[actual]=source[actual]}
 const pathKey=Object.keys(env).find(k=>k.toUpperCase()==='PATH')||'PATH';
 env[pathKey]=[path.dirname(process.execPath),env[pathKey]||''].filter(Boolean).join(path.delimiter);
 return env;
}
export function serviceCommandKey(service,platform=process.platform){
 let {cwd,executable,args}=service;
 if(platform==='win32'){
  if(/^(?:cmd|cmd\.exe)$/i.test(path.win32.basename(executable))&&args.length>=3&&args[0].toLowerCase()==='/d'&&args[1].toLowerCase()==='/c'&&/\.(cmd|bat)$/i.test(args[2])){executable=args[2];args=args.slice(3)}
  cwd=path.win32.normalize(cwd).toLowerCase();executable=path.win32.normalize(executable).toLowerCase();
 }
 return JSON.stringify([cwd,executable,args]);
}
export function launchCommand(service,platform=process.platform){
 const {executable,args}=service;
 if(platform!=='win32')return {executable,args,windowsVerbatimArguments:false};
 const cmd=/^(?:cmd|cmd\.exe)$/i.test(path.win32.basename(executable));
 const batch=/\.(cmd|bat)$/i.test(executable);
 const wrapped=cmd&&args.length>=3&&args[0].toLowerCase()==='/d'&&args[1].toLowerCase()==='/c';
 if(batch||wrapped){
  const tokens=batch?[executable,...args]:args.slice(2);
  if(tokens.some(t=>/["%!?&|<>^\r\n\0]/.test(t)))throw fail(400,'批处理参数包含不支持的特殊字符，请使用明确的启动脚本');
  const command=tokens.map(t=>'"'+t+'"').join(' ');
  return {executable:process.env.ComSpec||'cmd.exe',args:['/d','/s','/c','"'+command+'"'],windowsVerbatimArguments:true};
 }
 return {executable,args,windowsVerbatimArguments:false};
}
const jobScript=fileURLToPath(new URL('./win-job.ps1',import.meta.url));
const trustedPowerShell=path.join(process.env.SystemRoot||'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
function windowsQuote(v){return '"'+String(v).replace(/(\\*)"/g,'$1$1\\"').replace(/(\\+)$/g,'$1$1')+'"'}
function stableJobName(serviceId){return 'Local\\AManage-'+createHash('sha256').update(String(serviceId)).digest('hex').slice(0,32)}
function createOwnedLaunch(command,cwd,serviceId){
 const nonce=randomUUID().replaceAll('-',''),name=stableJobName(serviceId);
 const cmd=[windowsQuote(command.executable),...command.args.map(v=>command.windowsVerbatimArguments?v:windowsQuote(v))].join(' ');
 const payload=Buffer.from(JSON.stringify({app:command.executable,cmd,cwd,nonce}),'utf8').toString('base64');
 return {name,marker:'AMJOB_READY_'+nonce,executable:process.execPath,args:[fileURLToPath(new URL('./win-job-host.mjs',import.meta.url)),name,payload]};
}
async function jobMembers(item,{fresh=false}={}){
 if(!item.job)return null;
 if(!fresh&&item.job.members&&Date.now()-item.job.members.at<1500)return item.job.members.value;
 try{const {stdout}=await promisify(execFile)(trustedPowerShell,['-NoProfile','-NonInteractive','-File',jobScript,'-Mode','members','-Name',item.job.name],{cwd:path.dirname(jobScript),windowsHide:true,timeout:8000,maxBuffer:65536});
 const raw=stdout.trim();const value=raw==='missing'||raw===''?[]:raw.split(',').map(Number);
 if(value&&value.some(v=>!Number.isInteger(v)||v<=0))return null;
 item.job.members={at:Date.now(),value};return value;
 }catch{return null}
}
// Explicit read-only historical observation. A name match is not authentication,
 // does not restore the old private control pipe, and never returns a PID to stop.
export async function observePreviousJob(service,runner){
 if(process.platform!=='win32')return {status:'unsupported',memberCount:null,controlGranted:false};
 if(runner.live.has(service.id))return {status:'current-instance-record',memberCount:null,controlGranted:false};
 const members=await jobMembers({job:{name:stableJobName(service.id)}},{fresh:true});
 if(members===null)return {status:'unknown',memberCount:null,controlGranted:false};
 return {status:members.length?'observed-uncontrolled':'not-observed',memberCount:members.length,controlGranted:false};
}
async function ownedPids(item,fresh=false){
 if(!item||!item.child.pid||item.child.exitCode!==null||item.child.killed)return null;
 return item.job?(item.job.ready?await jobMembers(item,{fresh}):null):[item.child.pid];
}
export class Runner {
 constructor({startupTimeoutMs=12000}={}){this.startupTimeoutMs=startupTimeoutMs;this.live=new Map();this.history=new Map();this.subscribers=new Set();this.pending=new Set();this.stopping=new Set();this.restarting=new Set();this.portObservations=new Map()}
 emit(event){const safe={...event,at:new Date().toISOString()};if(safe.line)safe.line=sanitize(safe.line);for(const cb of this.subscribers)cb(safe)}
 async observePorts(services){const listeners=await windowsListeners();for(const s of services){const item=this.live.get(s.id);if(!item)continue;const pids=await ownedPids(item);const rows=pids&&listeners?listeners.filter(r=>pids.includes(r.pid)):[];const network=rows.map(({address,port})=>({address,port}));if(JSON.stringify(item.network||[])!==JSON.stringify(network)){item.network=network;this.emit({type:'state',serviceId:s.id})}}const ports=new Map();const numbers=[...new Set(services.flatMap(s=>[s.port,...(s.expectedPorts||[]),this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)]).filter(Boolean))];for(let i=0;i<numbers.length;i+=16)await Promise.all(numbers.slice(i,i+16).map(async port=>ports.set(port,Boolean(listeners?.some(r=>r.port===port))||await portBusy(port))));for(const s of services){const candidates=[...new Set([s.port,...(s.expectedPorts||[]),this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)].filter(Boolean))];const port=candidates.find(n=>ports.get(n))||candidates[0];const next=port?{port,busy:ports.get(port)}:null;const old=this.portObservations.get(s.id);if(next)this.portObservations.set(s.id,next);else this.portObservations.delete(s.id);if(JSON.stringify(old??null)!==JSON.stringify(next))this.emit({type:'state',serviceId:s.id})}const ids=new Set(services.map(s=>s.id));for(const id of this.portObservations.keys())if(!ids.has(id))this.portObservations.delete(id)}
 state(s){const p=this.live.get(s.id);return p?{state:p.state,pid:p.child.pid,startedAt:p.startedAt,exitCode:p.exitCode,detectedPort:p.detectedPort,lastError:p.lastError,readiness:p.readiness||'unverified',network:p.network||[],ownership:p.child.exitCode===null&&!p.child.killed?(p.job?(p.job.ready?'current-job':'unverified'):'current-handle'):'unverified'}:(()=>{const h=this.history.get(s.id);const observation=this.portObservations.get(s.id);if(observation?.busy)return {state:'unknown',portOccupied:true,detectedPort:observation.port,reason:'端口已占用，进程归属未确认'};if(!h)return {state:'unknown',reason:'当前管理器实例没有该服务的进程句柄'};const {lines,...state}=h;return state})()}
 logs(s){return this.live.get(s.id)?.lines||this.history.get(s.id)?.lines||[]}
 async protectsPid(pid,except){for(const [id,item] of this.live){if(id===except&&!item.job)continue;const pids=await ownedPids(item,true);if(item.job&&!pids)return true;if(pids?.includes(pid))return true}return false}
 async start(s,{internalRestart=false}={}){if((this.restarting.has(s.id)&&!internalRestart)||this.pending.has(s.id)||this.stopping.has(s.id)||this.live.has(s.id))throw fail(409,'服务已启动或正在操作');this.pending.add(s.id);try{if(this.state(s).state==='unknown'&&!s.port&&this.history.has(s.id))throw fail(409,'旧进程状态未确认');const knownPorts=[...new Set([s.port,...(s.expectedPorts||[]),this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)].filter(Boolean))];const listeners=knownPorts.length?await windowsListeners():null;for(const knownPort of knownPorts)if(await portBusy(knownPort)||listeners?.some(r=>r.port===knownPort))throw fail(409,'端口 '+knownPort+' 已被占用，进程归属未确认，禁止重复启动');
 const command=launchCommand(s);const job=process.platform==='win32'?createOwnedLaunch(command,s.cwd,s.id):null;const child=spawn(job?.executable||command.executable,job?.args||command.args,{cwd:job?path.dirname(jobScript):s.cwd,env:childEnvironment(),windowsVerbatimArguments:job?false:command.windowsVerbatimArguments,windowsHide:true,shell:false,stdio:[job?'pipe':'ignore','pipe','pipe'],detached:Boolean(job)});const item={child,job,state:'starting',startedAt:new Date().toISOString(),lines:[],exitCode:null,detectedPort:null,lastError:null,readiness:'unverified'};this.live.set(s.id,item);if(job)child.stdin.on('error',()=>{});
 const readinessTimer=setInterval(async()=>{if(item.checking||item.state!=='running')return;item.checking=true;try{const result=await checkService(s,this);if(this.live.get(s.id)!==item)return;const next=result.health==='partial'?'partial-ports':result.webUrl?'verified-http':result.port.reachable===false?'unreachable':'unverified';if(next!==item.readiness){item.readiness=next;this.emit({type:'state',serviceId:s.id,state:item.state,readiness:next})}}catch{}finally{item.checking=false}},3000);readinessTimer.unref();
 // Buffer stdout/stderr separately: credentials may be split across stream chunks.
 const buffers={stdout:'',stderr:'',error:''};
 const discarding={stdout:false,stderr:false,error:false};
 const record=(kind,text)=>{
  if(!text)return;
  if(kind==='stdout'&&job&&text.startsWith(job.marker+' ')&&!job.ready){const pid=Number(text.slice(job.marker.length+1));if(Number.isInteger(pid)&&pid>0&&!job.validating){job.validating=true;jobMembers(item,{fresh:true}).then(members=>{if(!job.cancelled&&members?.includes(pid)&&this.live.get(s.id)===item&&child.exitCode===null){job.ready=true;item.state='running';job.onReady?.();this.emit({type:'state',serviceId:s.id,state:item.state,pid:child.pid})}})}return}
  const value=sanitize(text).slice(0,4000);
  const match=value.match(/(?:https?:\/\/(?:localhost|127\.0\.0\.1):|(?:listening|port|端口)\s*(?:on|at|:|=|为)?\s*)(\d{2,5})/i);
  if(match&&Number(match[1])<=65535){item.detectedPort=Number(match[1]);this.emit({type:'port',serviceId:s.id,port:item.detectedPort})}
  item.lines.push({kind,line:value,at:new Date().toISOString()});if(item.lines.length>500)item.lines.shift();
  this.emit({type:'log',serviceId:s.id,kind,line:value});
 };
 const push=(kind,chunk)=>{
  let text=String(chunk);
  if(discarding[kind]){const end=text.indexOf('\n');if(end<0)return;discarding[kind]=false;text=text.slice(end+1)}
  buffers[kind]+=text;
  let index;
  while((index=buffers[kind].indexOf('\n'))>=0){
   const line=buffers[kind].slice(0,index).replace(/\r$/,'');
   buffers[kind]=buffers[kind].slice(index+1);record(kind,line);
  }
  // Bound memory; do not publish an incomplete line (which may contain half a secret).
  if(buffers[kind].length>65536){record(kind,'[超长日志行已截断]');buffers[kind]='';discarding[kind]=true}
 };
 const flush=()=>{for(const kind of Object.keys(buffers))buffers[kind]=''}; // Never publish a partial residual line.
 child.stdout.on('data',b=>push('stdout',b));child.stderr.on('data',b=>push('stderr',b));
 child.on('spawn',()=>{if(!job&&item.state==='starting')item.state='running';this.emit({type:'state',serviceId:s.id,state:item.state,pid:child.pid})});
 child.on('error',e=>{push('error',e.message+'\n');item.state='failed';item.lastError=sanitize(e.message);this.emit({type:'state',serviceId:s.id,state:'failed',error:item.lastError})});
 child.on('close',(code,signal)=>{clearInterval(readinessTimer);flush();item.exitCode=code;item.state=item.state==='failed'?'failed':code===0||item.state==='stopping'?'stopped':'failed';this.history.set(s.id,{state:item.state,exitCode:code,lines:item.lines,network:item.network||[],detectedPort:item.detectedPort,lastError:item.lastError||((code!==0&&item.state!=='stopped')?'进程退出，退出码 '+String(code??signal):null),stoppedAt:new Date().toISOString()});if(this.live.get(s.id)===item&&!job?.cancelled)this.live.delete(s.id);this.stopping.delete(s.id);this.emit({type:'state',serviceId:s.id,state:item.state,exitCode:code,signal})});
 await new Promise((resolve,reject)=>{
 if(!job){child.once('spawn',resolve);child.once('error',e=>reject(fail(400,'无法启动 '+s.executable+'：'+sanitize(e.message))));return}
 const timer=setTimeout(async()=>{job.cancelled=true;item.state='unknown';item.lastError='Windows Job 启动核验超时';try{if(child.stdin?.writable)child.stdin.write('STOP '+job.name+'\n');if(child.exitCode===null)await new Promise((ok,no)=>{const end=()=>{clearTimeout(t);ok()};const t=setTimeout(()=>{child.removeListener('close',end);no(new Error('cancel timeout'))},10000);child.once('close',end);if(child.exitCode!==null)end()});const members=await jobMembers(item,{fresh:true});if(members&&!members.length&&this.live.get(s.id)===item){this.live.delete(s.id);reject(fail(409,'Windows Job 启动验证超时，取消且已核验清空'));return}}catch{}item.state='unknown';item.lastError='Windows Job 启动取消未确认清空，阻止重启';this.emit({type:'state',serviceId:s.id,state:'unknown'});reject(fail(409,item.lastError))},this.startupTimeoutMs);
 const done=()=>{clearTimeout(timer);resolve()};
 job.onReady=done;if(job.ready)done();
 child.once('error',()=>{clearTimeout(timer);reject(fail(409,'无法创建 Windows Job 宿主'))});
 child.once('close',()=>{clearTimeout(timer);if(!job.ready&&!job.cancelled)reject(fail(409,'无法启动：Windows Job 未完成归属验证，拒绝运行；请查看日志'))});
 });
 // Do not delay returning the spawn acknowledgement: callers may subscribe to exit immediately.
 // Readiness is deliberately independent of spawn acknowledgement.
 return {state:item.state,pid:child.pid||null,ready:false,note:item.state==='failed'?'启动后进程已退出，请查看日志':'仅确认进程创建，不代表服务就绪'}}finally{this.pending.delete(s.id)}}
 async waitForClose(serviceId,item){
  if(this.live.get(serviceId)!==item)return;
  await new Promise((resolve,reject)=>{
   const done=()=>{clearTimeout(timer);item.child.removeListener('close',done);resolve()};
   const timer=setTimeout(()=>{item.child.removeListener('close',done);reject(fail(409,'停止超时，进程尚未确认退出'))},10000);
   item.child.once('close',done);
   if(this.live.get(serviceId)!==item)done();
  });
 }
 async stop(s,{force=false,internalRestart=false}={}){
  if(this.pending.has(s.id)||this.stopping.has(s.id)||(this.restarting.has(s.id)&&!internalRestart))throw fail(409,'服务正在操作');
  const item=this.live.get(s.id);if(!item)throw fail(409,'只能停止由当前 A.Manage 实例启动的服务');
  if(item.state==='stopping')throw fail(409,'正在停止');
  if(process.platform==='win32'&&!force){
   if(!item.job?.ready)throw fail(409,'进程树未由当前管理器独占 Windows Job 确证，拒绝停止');
   if(!item.child.pid||item.child.exitCode!==null||item.child.killed)throw fail(409,'当前直接进程句柄已不可确认，拒绝停止');
   if(item.job){const members=await jobMembers(item,{fresh:true});if(!members?.length)throw fail(409,'无法重新核验当前 Windows Job 归属，拒绝停止')}
  }
  if(force)throw fail(409,'强制终止尚未开放：缺少进程树归属验证，避免误停其他项目');
  this.stopping.add(s.id);item.state='stopping';
  try{
   if(item.job){if(!item.child.stdin?.writable)throw fail(409,'当前Job控制管道不可用，拒绝停止');item.child.stdin.write('STOP '+item.job.name+'\n')}else if(!item.child.kill('SIGTERM')&&this.live.get(s.id)===item)throw fail(409,'停止信号发送失败');
   if(this.live.get(s.id)===item)this.emit({type:'state',serviceId:s.id,state:'stopping'});
   const knownPorts=[...new Set([s.port,...(s.expectedPorts||[]),item.detectedPort,...(item.network||[]).map(n=>n.port)].filter(Boolean))];await this.waitForClose(s.id,item);
   if(item.job){let finished;for(let i=0;i<5;i++){finished=await jobMembers(item,{fresh:true});if(finished&&!finished.length)break;await new Promise(r=>setTimeout(r,200))}if(!finished||finished.length)throw fail(409,'Job 宿主已退出，但子进程集合未确认清空')}
   const listeners=knownPorts.length?await windowsListeners():null;if(process.platform==='win32'&&knownPorts.length&&!listeners)throw fail(409,'进程已退出，但监听表读取失败，无法确认端口释放');for(const port of knownPorts){if(await portBusy(port)||listeners?.some(r=>r.port===port)){this.portObservations.set(s.id,{port,busy:true});this.emit({type:'state',serviceId:s.id});throw fail(409,'直接进程已退出，但端口 '+port+' 仍占用，不能确认服务完全停止')}}
   this.portObservations.delete(s.id);this.emit({type:'state',serviceId:s.id,state:'stopped'});return {state:'stopped'};
  }catch(e){if(this.live.get(s.id)===item){item.state=item.job||item.child.killed?'unknown':'running';item.lastError=e.message;this.emit({type:'state',serviceId:s.id,state:item.state})}throw e}finally{this.stopping.delete(s.id)}
 }
 async restart(s){
  if(this.restarting.has(s.id)||this.pending.has(s.id)||this.stopping.has(s.id))throw fail(409,'服务正在操作');
  // Reserve the service across the entire stop -> close -> start transaction.
  this.restarting.add(s.id);
  try{
   const item=this.live.get(s.id);
   if(!item)throw fail(409,'没有当前管理器持有的进程，拒绝将未知状态当作可重启');
   await this.stop(s,{internalRestart:true});
   return await this.start(s,{internalRestart:true});
  }finally{this.restarting.delete(s.id)}
 }
}
function probeTcp(host,port){return new Promise(resolve=>{const s=net.connect({host,port,timeout:800});s.once('connect',()=>{s.destroy();resolve(true)});s.once('error',()=>resolve(false));s.once('timeout',()=>{s.destroy();resolve(false)})})}
const loopbackHosts=['127.0.0.1','::1'];
export async function portBusy(port){return (await Promise.all(loopbackHosts.map(host=>probeTcp(host,port)))).some(Boolean)}
// Single Windows listener parser for observation, readiness checks and lifecycle safety.
export function parseWindowsListeners(stdout){
 const rows=[];
 for(const line of stdout.split(/\r?\n/)){
  const f=line.trim().split(/\s+/);
  if(f[0]!=='TCP'||f.length!==5||!['0.0.0.0:0','[::]:0'].includes(f[2]))continue;
  const i=f[1].lastIndexOf(':'),address=f[1].slice(0,i),port=Number(f[1].slice(i+1)),pid=Number(f[4]);
  if(i>0&&net.isIP(address.replace(/^\[|\]$/g,''))&&Number.isInteger(port)&&port>0&&port<=65535&&Number.isInteger(pid)&&pid>0)rows.push({address,port,pid});
 }
 return rows;
}
async function windowsListeners(){if(process.platform!=='win32')return null;try{const {stdout}=await promisify(execFile)('netstat.exe',['-ano'],{windowsHide:true,timeout:4000,maxBuffer:4*1024*1024});return parseWindowsListeners(stdout)}catch{return null}}
function ownsListeners(rows,pids){return Boolean(rows?.length)&&Boolean(pids?.length)&&rows.every(row=>pids.includes(row.pid))}
function localHostSupported(rows,host){
 return rows.some(r=>host==='127.0.0.1'?['127.0.0.1','0.0.0.0','[::]'].includes(r.address):['[::1]','[::]'].includes(r.address))
}
// Some Web frameworks expose GET / but not HEAD /. Only retry explicit unsupported
// HEAD responses, not authorization, server errors, timeouts or foreign redirects.
// GET body is not read; destroy once response headers have been validated.
function probeHttpStatus(host,port,method){return new Promise(resolve=>{
 const req=http.request({host,port,path:'/',method,timeout:1500},res=>{
  const status=res.statusCode;res.destroy();resolve(status);
 });
 req.on('error',()=>resolve(null));req.on('timeout',()=>{req.destroy();resolve(null)});req.end();
})}
async function probeHttp(host,port){
 const head=await probeHttpStatus(host,port,'HEAD');
 if(head>=200&&head<400)return true;
 if(head!==405&&head!==501)return false;
 const get=await probeHttpStatus(host,port,'GET');return get>=200&&get<400;
}
export async function checkService(service,runner){
 const state=runner.state(service);const number=service.port||state.detectedPort||state.network?.[0]?.port||service.expectedPorts?.[0]||null;
 const expected=[...new Set([service.port,...(service.expectedPorts||[])].filter(Boolean))];
 const numbers=[...new Set([number,...expected].filter(Boolean))];
 const probesByPort=new Map(await Promise.all(numbers.map(async n=>[n,await Promise.all(loopbackHosts.map(async host=>({host,reachable:await probeTcp(host,n)})))])));
 const reachableOf=n=>probesByPort.get(n)?.some(p=>p.reachable)??null;
 const reachable=reachableOf(number);
 const item=runner.live?.get(service.id);let ownership='unverified',webUrl=null,addresses=[];
 const current=()=>item&&item.child.pid===state.pid&&runner.live.get(service.id)===item&&item.child.exitCode===null&&!item.child.killed;
 // A single pair of real listener/member snapshots covers all expected ports. Avoid
 // one PowerShell process per port on the periodic monitor tick.
 const first=numbers.length&&current()?await windowsListeners():null;
 const pids=first&&current()?await ownedPids(item,true):null;
 const rows=first?.filter(r=>r.port===number);
 let confirmedHost=null;
 if(reachable&&ownsListeners(rows,pids)&&current()){
  for(const {host,reachable:ok} of probesByPort.get(number)||[]){
   if(ok&&localHostSupported(rows,host)&&await probeHttp(host,number)){confirmedHost=host;break}
  }
 }
 const second=first&&current()?await windowsListeners():null;
 const againPids=second&&current()?await ownedPids(item,true):null;
 const owned=n=>current()&&ownsListeners(first?.filter(r=>r.port===n),pids)&&ownsListeners(second?.filter(r=>r.port===n),againPids);
 const owner=n=>owned(n)?(item.job?'verified-job':'verified-direct'):'unverified';
 const bound=n=>owned(n)?[...new Set(second.filter(r=>r.port===n).map(r=>r.address))]:[];
 if(reachable&&owned(number)){
  ownership=owner(number);addresses=bound(number);
  if(confirmedHost&&localHostSupported(second.filter(r=>r.port===number),confirmedHost))webUrl='http://'+(confirmedHost.includes(':')?'['+confirmedHost+']':confirmedHost)+':'+number+'/';
 }
 const expectedPortChecks=expected.map(n=>({number:n,reachable:reachableOf(n),ownership:owner(n),http:n===number&&Boolean(webUrl)?'verified':'not-verified',addresses:bound(n)}));
 const health=state.state==='failed'?'failed':state.state==='stopped'?'stopped':state.state==='unknown'?'unknown':state.state==='running'?(number?(reachable?(webUrl?(expectedPortChecks.some(p=>!p.reachable||p.ownership==='unverified')?'partial':'healthy'):'unknown'):'degraded'):'running-no-port'):'starting';
 return {serviceId:service.id,process:state,port:{number,reachable,ownership,source:service.port?'configured':state.detectedPort?'output':state.network?.[0]?.port?'listener':service.expectedPorts?.length?'expected':'unknown'},network:{addresses,configuredPort:service.port||null,detectedPort:state.detectedPort||null},webUrl,candidateUrl:null,expectedPortChecks,health,checkedAt:new Date().toISOString(),note:reachable&&!webUrl?(['verified-direct','verified-job'].includes(ownership)?'已确认本次受控监听进程，但未确认 HTTP 入口':'端口可达，监听进程归属未确认，不提供访问链接'):null};
}


 // Explicit, user-confirmed release of a project-associated listener; not automatic adoption.
 export async function projectPortRelease(service,root,expected=null){
  if(process.platform!=='win32')throw fail(501,'端口释放仅支持 Windows');
  const port=service.port||expected?.port;
  if(!Number.isInteger(port)||port<1||port>65535)throw fail(409,'请先配置实际占用端口');
  const input=Buffer.from(JSON.stringify({port,root,manager:process.pid,expected}),'utf8').toString('base64');
  const script="$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $WarningPreference='SilentlyContinue'; $VerbosePreference='SilentlyContinue'; [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); $x=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+input+"'))|ConvertFrom-Json; "+String.raw`
  try {
  $ids=@(Get-NetTCPConnection -State Listen -LocalPort $x.port -ErrorAction Stop | Select-Object -ExpandProperty OwningProcess -Unique)
  if($ids.Count -ne 1){throw 'Expected exactly one listener owner'}
  $n=[int]$ids[0]; if($n -le 4 -or $n -eq $x.manager){throw 'Protected process'}
  $p=Get-Process -Id $n -ErrorAction Stop
  try {
   $null=$p.Handle
   $w=Get-CimInstance Win32_Process -Filter "ProcessId=$n"
   $base=$x.root.TrimEnd([char[]]@('\','/'))+'\'
   $exe=[string]$w.ExecutablePath; $cmd=[string]$w.CommandLine
   if(!$exe -or !$cmd -or $p.ProcessName -match '^(System|Idle|svchost|services|lsass|csrss|wininit|winlogon|smss|explorer)$'){throw 'Protected or unidentified process'}
   $base=$base.Replace('/','\'); $normalizedExe=$exe.Replace('/','\'); $normalizedCmd=$cmd.Replace('/','\')
   $associated=$normalizedExe.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or $normalizedCmd.IndexOf($base,[StringComparison]::OrdinalIgnoreCase) -ge 0
   if(!$associated -and $x.expected -and !$x.expected.manualConfirmed){throw 'No project path evidence'}
   $a=[int]$x.manager; for($i=0;$i -lt 64 -and $a -gt 0;$i++){if($a -eq $n){throw 'Manager ancestor protected'};$parent=Get-CimInstance Win32_Process -Filter "ProcessId=$a";if(!$parent){break};$a=[int]$parent.ParentProcessId}
   $stamp=$p.StartTime.ToUniversalTime().Ticks.ToString()
   if($x.expected){
    if($x.expected.pid -ne $n -or $x.expected.stamp -ne $stamp -or $x.expected.executable -ne $exe){throw 'Listener identity changed'}
    $again=@(Get-NetTCPConnection -State Listen -LocalPort $x.port -ErrorAction Stop | Select-Object -ExpandProperty OwningProcess -Unique)
    if($again.Count -ne 1 -or $again[0] -ne $n -or $p.HasExited){throw 'Listener changed'}
    $p.Kill();if(!$p.WaitForExit(10000)){throw 'Process exit timeout'}
   }
   @{pid=$n;stamp=$stamp;executable=$exe;port=$x.port;associated=$associated;name=$p.ProcessName}|ConvertTo-Json -Compress
  } finally {$p.Dispose()}
  } catch { @{error=[string]$_.Exception.Message}|ConvertTo-Json -Compress }
`;
  let result;try{const {stdout}=await promisify(execFile)('powershell.exe',['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')],{windowsHide:true,timeout:25000,maxBuffer:65536});result=JSON.parse(stdout.trim().replace(/^\uFEFF/,''))}catch(e){throw fail(409,e.killed?'端口核查超时，请重试':'PowerShell 执行失败或返回格式异常，请检查 Windows 权限及 PowerShell 环境')}if(result.error){const reasons={'Expected exactly one listener owner':'未找到唯一监听进程，端口可能已释放或存在多个占用者','Protected process':'禁止结束受保护进程','Protected or unidentified process':'进程受保护或无法读取身份','No project path evidence':'无法确认监听进程与项目路径关联','Manager ancestor protected':'禁止结束管理器上级进程','Listener identity changed':'监听进程身份已变化，请重新核查','Listener changed':'监听状态已变化，请重新核查','Process exit timeout':'进程退出超时'};throw fail(409,'端口释放核查失败：'+(reasons[result.error]||sanitize(String(result.error)).slice(0,300)))}
  if(expected){const rows=await windowsListeners();if(!rows||rows.some(r=>r.port===port)||await portBusy(port))throw fail(409,'端口仍占用或无法核实释放');}
  return result;
 }
