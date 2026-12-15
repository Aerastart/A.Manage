import {spawn} from 'node:child_process';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
const EXCLUDE = new Set(['.git','node_modules','.next','dist','build','coverage','.venv','venv','target','.cache','secrets','private','data']);
const SECRET = /(^|[._-])(secret|token|password|credential|private.?key|\.env)([._-]|$)/i;
export const id = () => crypto.randomUUID();
export const sanitize = s => String(s).replace(/(bearer\s+)[^\s]+/ig,'$1[REDACTED]').replace(/((?:password|token|api[_-]?key|secret)\s*[=:]\s*)[^\s,;]+/ig,'$1[REDACTED]');
export const fail = (status,message) => Object.assign(new Error(message),{status});
export async function rootPath(p) { if(typeof p!=='string'||!path.isAbsolute(p)) throw fail(400,'必须提供绝对目录');const root=await fs.realpath(p).catch(()=>{throw fail(400,'目录不存在或不可访问')});if(!(await fs.stat(root)).isDirectory())throw fail(400,'不是目录');return root; }
export async function inspect(root,{limit=1200,depth=4}={}) {
 const base=await rootPath(root); const found=[]; const hints=[];let count=0;let truncated=false;
 async function walk(dir,d){if(d>depth||count>=limit){truncated=true;return}let entries;try{entries=await fs.readdir(dir,{withFileTypes:true})}catch{return}
 for(const e of entries){if(count++>=limit){truncated=true;return}if(e.isSymbolicLink())continue;const rel=path.relative(base,path.join(dir,e.name)).replaceAll('\\','/');if(e.isDirectory()){if(!EXCLUDE.has(e.name.toLowerCase())&&!SECRET.test(e.name))await walk(path.join(dir,e.name),d+1);continue}
 if(!e.isFile()||SECRET.test(e.name))continue;
 if(['package.json','Cargo.toml','pyproject.toml','requirements.txt','go.mod','Dockerfile','compose.yaml','compose.yml','docker-compose.yml','docker-compose.yaml','.sln','.csproj'].some(x=>e.name===x||e.name.endsWith(x)&&x.startsWith('.'))){found.push(rel);if(e.name==='package.json'){try{const stat=await fs.stat(path.join(dir,e.name));if(stat.size>128*1024)continue;const j=JSON.parse(await fs.readFile(path.join(dir,e.name),'utf8'));hints.push({file:rel,name:String(j.name||''),scripts:Object.keys(j.scripts||{})})}catch{}}}
 }}
 await walk(base,0);return {root:base,files:found,hints,scanned:count,truncated,warning:'仅静态读取清单，不执行代码；此结果不是漏洞审计'};
}
// Read-only launch suggestions: inspect manifests and existing launch scripts, never execute them.
export async function suggestServices(root){
 const base=await rootPath(root);const suggestions=[];const seen=new Set();
 const add=s=>{const key=s.cwd+'|'+s.executable+'|'+s.args.join(' ');if(!seen.has(key)){seen.add(key);suggestions.push({...s,id:crypto.randomUUID(),port:null})}};
 const dirs=[base];for(const name of ['project','app','server','backend','frontend','web']){
  const sub=path.join(base,name);try{if((await fs.stat(sub)).isDirectory())dirs.push(sub)}catch{}
 }
 for(const dir of dirs){
  const pkg=path.join(dir,'package.json');
  try{if((await fs.stat(pkg)).size<=128*1024){
   const json=JSON.parse(await fs.readFile(pkg,'utf8'));const scripts=json.scripts||{};
   for(const name of ['start','dev','serve','preview'])if(typeof scripts[name]==='string'){
    add({name:(json.name||path.basename(dir))+' · '+name,cwd:dir,executable:'npm.cmd',args:['run',name],source:path.relative(base,pkg)||'package.json',reason:'检测到 package.json scripts.'+name});
   }
  }}catch{}
  for(const file of ['start.cmd','start.bat','run.cmd','run.bat','启动.cmd','启动.bat']){
   const script=path.join(dir,file);try{if((await fs.stat(script)).isFile())add({name:path.basename(dir)+' · '+file,cwd:dir,executable:'cmd.exe',args:['/d','/c',script],source:path.relative(base,script),reason:'发现现有 Windows 启动脚本'})}catch{}
  }
 }
 return {suggestions:suggestions.slice(0,30),warning:'仅读取清单与检查脚本是否存在；未执行任何命令。建议需人工确认，可能包含不可信启动行为。'};
}
export class Registry {
 constructor(file){this.file=file;this.projects=[];this.writeQueue=Promise.resolve()}
 mutate(fn){const task=this.writeQueue.then(fn);this.writeQueue=task.catch(()=>{});return task}
 async load(){try{const j=JSON.parse(await fs.readFile(this.file,'utf8'));this.projects=Array.isArray(j.projects)?j.projects:[]}catch(e){if(e.code!=='ENOENT')throw e}}
 async save(){await fs.mkdir(path.dirname(this.file),{recursive:true});const temp=this.file+'.'+process.pid+'.'+crypto.randomUUID()+'.tmp';try{await fs.writeFile(temp,JSON.stringify({schema:1,projects:this.projects},null,2),{mode:0o600});await fs.rename(temp,this.file)}catch(e){await fs.rm(temp,{force:true}).catch(()=>{});throw e}}
 async add(input){const root=await rootPath(input.root);return this.mutate(async()=>{if(this.projects.some(p=>p.root.toLowerCase()===root.toLowerCase()))throw fail(409,'项目已登记');const project={id:id(),name:String(input.name||path.basename(root)).slice(0,100),root,services:[],createdAt:new Date().toISOString()};this.projects.push(project);try{await this.save()}catch(e){this.projects.splice(this.projects.indexOf(project),1);throw e}return project})}
 async addService(projectId,input){const cwd=await rootPath(input.cwd||this.projects.find(x=>x.id===projectId)?.root||'');return this.mutate(async()=>{const p=this.projects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');const rel=path.relative(p.root,cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw fail(400,'服务工作目录必须位于项目根目录内');if(typeof input.executable!=='string'||!input.executable.trim()||/[\r\n\0]/.test(input.executable))throw fail(400,'可执行文件无效');if(!Array.isArray(input.args)||input.args.some(a=>typeof a!=='string'||a.length>4096)||input.args.length>64)throw fail(400,'参数无效');const s={id:id(),name:String(input.name||input.executable).slice(0,100),cwd,executable:input.executable,args:input.args,port:Number.isInteger(input.port)&&input.port>0&&input.port<65536?input.port:null,createdAt:new Date().toISOString()};p.services.push(s);try{await this.save()}catch(e){p.services.splice(p.services.indexOf(s),1);throw e}return s})}
 find(serviceId){for(const p of this.projects){const service=p.services.find(x=>x.id===serviceId);if(service)return {project:p,service}}throw fail(404,'服务不存在')}
}
export class Runner {
 constructor(){this.live=new Map();this.history=new Map();this.subscribers=new Set();this.pending=new Set();this.stopping=new Set()}
 emit(event){const safe={...event,at:new Date().toISOString()};if(safe.line)safe.line=sanitize(safe.line);for(const cb of this.subscribers)cb(safe)}
 state(s){const p=this.live.get(s.id);return p?{state:p.state,pid:p.child.pid,startedAt:p.startedAt,exitCode:p.exitCode}:this.history.get(s.id)||{state:'stopped'}}
 logs(s){return this.live.get(s.id)?.lines||this.history.get(s.id)?.lines||[]}
 async start(s){if(this.pending.has(s.id)||this.stopping.has(s.id)||this.live.has(s.id))throw fail(409,'服务已启动或正在操作');this.pending.add(s.id);try{if(s.port&&await portBusy(s.port))throw fail(409,'端口已被占用，禁止误杀外部服务');
 const child=spawn(s.executable,s.args,{cwd:s.cwd,env:process.env,windowsHide:true,shell:false,stdio:['ignore','pipe','pipe'],detached:false});const item={child,state:'starting',startedAt:new Date().toISOString(),lines:[],exitCode:null};this.live.set(s.id,item);
 const push=(kind,chunk)=>{for(const line of String(chunk).split(/\r?\n/)){if(!line)continue;const value=sanitize(line).slice(0,4000);item.lines.push({kind,line:value,at:new Date().toISOString()});if(item.lines.length>500)item.lines.shift();this.emit({type:'log',serviceId:s.id,kind,line:value})}};
 child.stdout.on('data',b=>push('stdout',b));child.stderr.on('data',b=>push('stderr',b));
 child.on('spawn',()=>{if(item.state==='starting')item.state='running';this.emit({type:'state',serviceId:s.id,state:item.state,pid:child.pid})});
 child.on('error',e=>{push('error',e.message);item.state='failed';this.emit({type:'state',serviceId:s.id,state:'failed'})});
 child.on('close',(code,signal)=>{item.exitCode=code;item.state=code===0||item.state==='stopping'?'stopped':'failed';this.history.set(s.id,{state:item.state,exitCode:code,lines:item.lines,stoppedAt:new Date().toISOString()});if(this.live.get(s.id)===item)this.live.delete(s.id);this.stopping.delete(s.id);this.emit({type:'state',serviceId:s.id,state:item.state,exitCode:code,signal})});
 return {state:'starting',pid:child.pid||null}}finally{this.pending.delete(s.id)}}
 async stop(s){
  if(this.pending.has(s.id)||this.stopping.has(s.id))throw fail(409,'服务正在操作');
  const item=this.live.get(s.id);if(!item)throw fail(409,'只能停止由当前 A.Manage 实例启动的服务');
  if(item.state==='stopping')throw fail(409,'正在停止');
  this.stopping.add(s.id);item.state='stopping';
  try{
   if(process.platform==='win32'){
    // taskkill /T is required to stop common npm/node child process trees on Windows.
    // PID is taken only from the live child handle, never from a persisted PID.
    if(!Number.isSafeInteger(item.child.pid)||item.child.pid<=0)throw fail(409,'进程 PID 无效');
    const result=await new Promise((resolve,reject)=>{
     const killer=spawn('taskkill.exe',['/PID',String(item.child.pid),'/T','/F'],{shell:false,windowsHide:true,stdio:'ignore'});
     killer.once('error',reject);killer.once('exit',code=>resolve(code));
    });
    if(result!==0&&this.live.get(s.id)===item)throw fail(409,'Windows 进程树停止失败');
   }else{
    if(!item.child.kill('SIGTERM')&&this.live.get(s.id)===item)throw fail(409,'停止信号发送失败');
   }
   this.emit({type:'state',serviceId:s.id,state:'stopping'});
   return {state:'stopping'};
  }catch(e){if(this.live.get(s.id)===item)item.state='running';this.stopping.delete(s.id);throw e}
 }
 async restart(s){
  if(this.pending.has(s.id)||this.stopping.has(s.id))throw fail(409,'服务正在操作');
  const item=this.live.get(s.id);
  if(item){
   await this.stop(s);
   if(this.live.get(s.id)===item)await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{item.child.removeListener('close',done);reject(fail(409,'停止超时，拒绝重复启动'))},10000);
    const done=()=>{clearTimeout(timer);resolve()};
    item.child.once('close',done);
   });
  }
  return this.start(s);
 }
}
export function portBusy(port){return new Promise(resolve=>{const s=net.connect({host:'127.0.0.1',port,timeout:800});s.once('connect',()=>{s.destroy();resolve(true)});s.once('error',()=>resolve(false));s.once('timeout',()=>{s.destroy();resolve(false)})})}
export async function checkService(service,runner){const state=runner.state(service);const port=service.port?await portBusy(service.port):null;return {serviceId:service.id,process:state,port:{number:service.port,reachable:port},health:state.state==='running'?(service.port?(port?'running':'degraded'):'running'):(state.state==='stopped'?'stopped':'unknown'),checkedAt:new Date().toISOString()}}
