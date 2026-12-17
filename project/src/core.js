import {spawn,execFile} from 'node:child_process';
import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
import {promisify} from 'node:util';
const EXCLUDE = new Set(['.git','node_modules','.next','dist','build','coverage','.venv','venv','target','.cache','secrets','private','data']);
const SECRET = /(^|[._-])(secret|token|password|credential|private.?key|\.env)([._-]|$)/i;
export const id = () => crypto.randomUUID();
export const sanitize = s => String(s).replace(/(bearer\s+)[^\s]+/ig,'$1[REDACTED]').replace(/((?:password|token|api[_-]?key|secret)\s*[=:]\s*)[^\s,;]+/ig,'$1[REDACTED]');
export const fail = (status,message) => Object.assign(new Error(message),{status});
export async function rootPath(p) { if(typeof p!=='string'||!path.isAbsolute(p)) throw fail(400,'必须提供绝对目录');const root=await fs.realpath(p).catch(()=>{throw fail(400,'目录不存在或不可访问')});if(!(await fs.stat(root)).isDirectory())throw fail(400,'不是目录');return root; }
// Shared bounded directory inventory for both scan consumers.
const inventories=new Map();
async function inventory(root,limit,depth){
 const base=await rootPath(root),key=JSON.stringify([base,limit,depth]);const old=inventories.get(key);if(old&&Date.now()-old.at<3000)return old.promise;
 const promise=(async()=>{const dirs=[];let scanned=0,truncated=false;
 async function walk(dir,d){if(d>depth||scanned>=limit){truncated=true;return}let entries;try{entries=await fs.readdir(dir,{withFileTypes:true})}catch{return}
 const accepted=[];dirs.push({dir,entries:accepted});for(const entry of entries){if(scanned>=limit){truncated=true;break}scanned++;if(entry.isSymbolicLink()||SECRET.test(entry.name))continue;accepted.push(entry);if(entry.isDirectory()&&!EXCLUDE.has(entry.name.toLowerCase()))await walk(path.join(dir,entry.name),d+1)}}
 await walk(base,0);return {base,dirs,scanned,truncated}})();
 inventories.set(key,{at:Date.now(),promise});if(inventories.size>32)inventories.delete(inventories.keys().next().value);try{return await promise}catch(e){inventories.delete(key);throw e}
}
export async function inspect(root,{limit=1800,depth=6}={}){
 const {base,dirs,scanned,truncated}=await inventory(root,limit,depth);const files=[],hints=[];
 for(const {dir,entries} of dirs)for(const e of entries){if(!e.isFile())continue;const rel=path.relative(base,path.join(dir,e.name)).replaceAll('\\','/');if(!['package.json','Cargo.toml','pyproject.toml','requirements.txt','go.mod','Dockerfile','compose.yaml','compose.yml','docker-compose.yml','docker-compose.yaml','.sln','.csproj'].some(x=>e.name===x||x.startsWith('.')&&e.name.endsWith(x)))continue;files.push(rel);if(e.name==='package.json')try{const pkg=path.join(dir,e.name);if((await fs.stat(pkg)).size<=131072){const j=JSON.parse(await fs.readFile(pkg,'utf8'));hints.push({file:rel,name:String(j.name||''),scripts:Object.keys(j.scripts||{})})}}catch{}}
 return {root:base,files,hints,scanned,truncated,warning:'仅静态读取清单，不执行代码；此结果不是漏洞审计'};
}
// Bounded read-only discovery; never execute a discovered script during scanning.
export async function suggestServices(root,{maxEntries=1800,maxDepth=6}={}){
 const {base,dirs,scanned,truncated}=await inventory(root,maxEntries,maxDepth),suggestions=[],seen=new Set();
 const add=s=>{const key=serviceCommandKey(s);if(!seen.has(key)&&suggestions.length<80){seen.add(key);suggestions.push({...s,id:crypto.randomUUID(),port:Number.isInteger(s.port)&&s.port>0&&s.port<=65535?s.port:null,classification:'unverified-candidate',risk:'需人工核对用途与副作用，可能不是常驻服务'})}};
 for(const {dir,entries} of dirs){
  const names=new Set(entries.filter(e=>e.isFile()&&!e.isSymbolicLink()).map(e=>e.name));
  const relative=file=>path.relative(base,path.join(dir,file)).replaceAll('\\','/');
  const pkg=path.join(dir,'package.json');
  if(names.has('package.json'))try{
   if((await fs.stat(pkg)).size<131072){
    const json=JSON.parse(await fs.readFile(pkg,'utf8'));const scripts=json.scripts||{};
    for(const key of ['start','dev','serve','preview','dev:tauri','tauri','desktop','start:desktop']){
     if(typeof scripts[key]!=='string')continue;
     add({name:(json.name||path.basename(dir))+' · '+key,cwd:dir,executable:process.platform==='win32'?'cmd.exe':'npm',args:process.platform==='win32'?['/d','/c','npm.cmd','run',key]:['run',key],source:relative('package.json'),reason:'Node scripts.'+key,port:Number(scripts[key].match(/(?:--port(?:=|\s+)|(?:^|\s)-p\s+)(\d{1,5})(?=\s|$)/)?.[1])||null});
    }
   }
  }catch{}
  for(const entry of entries){
   if(!entry.isFile()||entry.isSymbolicLink())continue;
   const file=entry.name,ext=path.extname(file).toLowerCase();
   if(SECRET.test(file))continue;
   if((ext==='.bat'||ext==='.cmd')&&!/^(install|setup|uninstall|clean|build|test|update|sync|deploy|remove|delete)([._-]|$)/i.test(file)){
    add({name:path.basename(dir)+' · '+file,cwd:dir,executable:'cmd.exe',args:['/d','/c',path.join(dir,file)],source:relative(file),reason:'发现 Windows 批处理入口（需确认用途）',port:null});
   }
   if(ext==='.exe'&&/(start|launch|server|desktop|app|run)/i.test(file)&&!/(uninstall|setup|update)/i.test(file)){
    add({name:path.basename(dir)+' · '+file,cwd:dir,executable:path.join(dir,file),args:[],source:relative(file),reason:'发现可能的可执行入口（需确认用途）',port:null});
   }
  }
  if(names.has('Cargo.toml'))add({name:path.basename(dir)+' · Rust (待确认)',cwd:dir,executable:'cargo',args:['run'],source:relative('Cargo.toml'),reason:'检测到 Rust 清单；仅候选命令，可能不是服务',port:null});
  if(names.has('pyproject.toml')||names.has('requirements.txt')){
   for(const file of ['main.py','app.py','server.py','manage.py']){
    if(names.has(file))add({name:path.basename(dir)+' · '+file,cwd:dir,executable:'python',args:[file],source:relative(file),reason:'检测到 Python 入口候选，需确认依赖与参数',port:null});
   }
  }
  if(names.has('go.mod')&&names.has('main.go'))add({name:path.basename(dir)+' · Go',cwd:dir,executable:'go',args:['run','.'],source:relative('main.go'),reason:'检测到 Go main.go 候选',port:null});
 }
 for(const s of suggestions){
  const source=s.source.toLowerCase(), key=s.args.at(-1);
  const native=/\.(cmd|bat|exe)$/i.test(source);
  const named=native&&/(启动|start|launch|server)/i.test(path.basename(source));
  const desktop=source.endsWith('package.json')&&['dev:tauri','start:desktop','desktop'].includes(key);
  const primary=source.endsWith('package.json')&&key==='start';
  s.priority=named?90:desktop?80:primary?70:source.endsWith('package.json')&&['dev','serve'].includes(key)?50:20;
  s.classification=s.priority>=70?'preferred-candidate':'secondary-candidate';
 }
 suggestions.sort((a,b)=>b.priority-a.priority||a.source.localeCompare(b.source));
 const nativePrimary=suggestions.filter(s=>s.priority===90);
 if(nativePrimary.length){for(const s of suggestions){if(s.priority<90)s.classification='secondary-candidate'}}
 const parentEntryHint=path.basename(base).toLowerCase()==='project'?'如果正式启动 CMD 位于上一级目录，请登记包含该启动器的项目根目录。':null;
 return {suggestions,scanned,truncated,parentEntryHint,warning:'目录只读取一次并共享条目预算；仅扫描文件名与受限 package.json 清单，不执行脚本；所有候选均未验证，启动前必须人工确认。'};
}
export class Registry {
 constructor(file){this.file=file;this.projects=[];this.categories=[];this.groups=[];this.writeQueue=Promise.resolve()}
 mutate(fn){const task=this.writeQueue.then(fn);this.writeQueue=task.catch(()=>{});return task}
 async load(){
 let raw;try{raw=await fs.readFile(this.file,'utf8')}catch(e){if(e.code==='ENOENT')return;throw e}
 try{const j=JSON.parse(raw.replace(/^\uFEFF/,''));this.validate(j);this.projects=j.projects;this.categories=j.categories??[];this.groups=j.groups??[]}catch(e){throw Error('登记数据无法读取：'+e.message+'；原文件未修改，请核对并恢复有效数据',{cause:e})}
 }
 validate(j){
 const valid=x=>typeof x==='string'&&x.trim().length>0;
 if(!j||j.schema!==1||!Array.isArray(j.projects))throw Error('登记版本或项目列表无效');
 const categories=j.categories??[],groups=j.groups??[],ids=new Set(),services=new Set(),roots=new Set();
 if(!Array.isArray(categories)||categories.some(x=>!valid(x))||new Set(categories).size!==categories.length||!Array.isArray(groups))throw Error('分类或组合结构无效');
 for(const p of j.projects){if(!p||!valid(p.id)||ids.has(p.id)||!valid(p.name)||!valid(p.root)||!path.isAbsolute(p.root)||!Array.isArray(p.services)||p.category!=null&&!categories.includes(p.category))throw Error('项目记录无效或重复');ids.add(p.id);const root=path.normalize(p.root).toLowerCase();if(roots.has(root))throw Error('项目目录重复');roots.add(root);
 for(const s of p.services){if(!s||!valid(s.id)||services.has(s.id)||!valid(s.name)||!valid(s.cwd)||!path.isAbsolute(s.cwd)||!valid(s.executable)||/[\r\n\0]/.test(s.executable)||!Array.isArray(s.args)||s.args.length>64||s.args.some(a=>typeof a!=='string'||a.length>4096)||s.port!=null&&(!Number.isInteger(s.port)||s.port<1||s.port>65535))throw Error('服务记录无效或重复');const rel=path.relative(p.root,s.cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw Error('服务目录超出项目范围');services.add(s.id)}}
 if(groups.some(g=>!g||!valid(g.name)||!Array.isArray(g.services)||g.services.some(id=>typeof id!=='string'||!services.has(id)))||new Set(groups.map(g=>g.name)).size!==groups.length)throw Error('组合记录无效');
 }
 async save(){this.validate({schema:1,projects:this.projects,categories:this.categories,groups:this.groups});await fs.mkdir(path.dirname(this.file),{recursive:true});const temp=this.file+'.'+process.pid+'.'+crypto.randomUUID()+'.tmp';try{await fs.writeFile(temp,JSON.stringify({schema:1,projects:this.projects,categories:this.categories,groups:this.groups},null,2),{mode:0o600});await fs.rename(temp,this.file)}catch(e){await fs.rm(temp,{force:true}).catch(()=>{});throw e}}
 async add(input){const root=await rootPath(input.root);return this.mutate(async()=>{if(this.projects.some(p=>p.root.toLowerCase()===root.toLowerCase()))throw fail(409,'项目已登记');const category=input.category??null;if(category!==null&&!this.categories.includes(category))throw fail(400,'分类不存在');const project={category,id:id(),name:String(input.name||(path.basename(root).toLowerCase()==='project'?path.basename(path.dirname(root)):path.basename(root))).slice(0,100),root,services:[],createdAt:new Date().toISOString()};this.projects.push(project);try{await this.save()}catch(e){this.projects.splice(this.projects.indexOf(project),1);throw e}return project})}
 async addService(projectId,input){const cwd=await rootPath(input.cwd||this.projects.find(x=>x.id===projectId)?.root||'');return this.mutate(async()=>{const p=this.projects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');const rel=path.relative(p.root,cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw fail(400,'服务工作目录必须位于项目根目录内');if(typeof input.executable!=='string'||!input.executable.trim()||/[\r\n\0]/.test(input.executable))throw fail(400,'可执行文件无效');if(!Array.isArray(input.args)||input.args.some(a=>typeof a!=='string'||a.length>4096)||input.args.length>64)throw fail(400,'参数无效');if(p.services.some(s=>serviceCommandKey(s)===serviceCommandKey({...input,cwd})))throw fail(409,'相同启动入口已登记');const s={id:id(),name:String(input.name||input.executable).slice(0,100),cwd,executable:input.executable,args:input.args,port:Number.isInteger(input.port)&&input.port>0&&input.port<65536?input.port:null,createdAt:new Date().toISOString()};p.services.push(s);try{await this.save()}catch(e){p.services.splice(p.services.indexOf(s),1);throw e}return s})}
 async updateWorkspace(input){
 return this.mutate(async()=>{
 const categories=input.categories,groups=input.groups,assignments=input.assignments;
 if(!Array.isArray(categories)||!Array.isArray(groups)||!Array.isArray(assignments)||categories.length>200||groups.length>200)throw fail(400,'工作区配置无效');
 const valid=x=>typeof x==='string'&&x.trim()&&x.length<=100;
 if(categories.some(x=>!valid(x))||new Set(categories).size!==categories.length)throw fail(400,'分类名称无效或重复');
 const ids=new Set(this.projects.flatMap(p=>p.services.map(s=>s.id)));
 if(groups.some(g=>!g||!valid(g.name)||!Array.isArray(g.services)||g.services.some(s=>!ids.has(s)))||new Set(groups.map(g=>g.name)).size!==groups.length)throw fail(400,'组合无效或包含未登记服务');
 if(assignments.some(a=>!a||!this.projects.some(p=>p.id===a.id)||(a.category!==null&&!categories.includes(a.category))))throw fail(400,'项目分类无效');
 if(new Set(assignments.map(a=>a.id)).size!==this.projects.length||assignments.length!==this.projects.length)throw fail(409,'项目列表已变化，请刷新后重试');const old={categories:this.categories,groups:this.groups,projects:this.projects};
 this.categories=[...categories];this.groups=groups.map(g=>({name:g.name,services:[...new Set(g.services)]}));
 this.projects=assignments.map(a=>({...this.projects.find(p=>p.id===a.id),category:a.category}));
 try{await this.save()}catch(e){Object.assign(this,old);throw e}
 return {categories:this.categories,groups:this.groups};
 });
 }
 async renameProject(projectId,name){
  if(typeof name!=='string'||!name.trim()||name.length>100)throw fail(400,'项目名称无效');
  return this.mutate(async()=>{const p=this.projects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');const before=p.name;p.name=name.trim();try{await this.save()}catch(e){p.name=before;throw e}return p});
 }
 async removeProject(projectId,check=()=>{}){
  return this.mutate(async()=>{const index=this.projects.findIndex(x=>x.id===projectId);if(index<0)throw fail(404,'项目不存在');const p=this.projects[index];check(p);const oldGroups=this.groups;const removed=new Set(p.services.map(s=>s.id));this.groups=this.groups.map(g=>({...g,services:g.services.filter(id=>!removed.has(id))}));this.projects.splice(index,1);try{await this.save()}catch(e){this.projects.splice(index,0,p);this.groups=oldGroups;throw e}return {removed:true,id:projectId}});
 }
 async updateService(serviceId,input){
  return this.mutate(async()=>{
   const {project,service}=this.find(serviceId);const next={...service};
   if(input.name!==undefined){if(typeof input.name!=='string'||!input.name.trim()||input.name.length>100)throw fail(400,'服务名称无效');next.name=input.name.trim()}
   if(input.port!==undefined){if(input.port!==null&&(!Number.isInteger(input.port)||input.port<1||input.port>65535))throw fail(400,'端口无效');next.port=input.port}
   if(input.executable!==undefined){if(typeof input.executable!=='string'||!input.executable.trim()||/[\r\n\0]/.test(input.executable))throw fail(400,'可执行文件无效');next.executable=input.executable}
   if(input.args!==undefined){if(!Array.isArray(input.args)||input.args.length>64||input.args.some(a=>typeof a!=='string'||a.length>4096))throw fail(400,'参数无效');next.args=[...input.args]}
   if(input.cwd!==undefined){const cwd=await rootPath(input.cwd);const rel=path.relative(project.root,cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw fail(400,'工作目录超出项目范围');next.cwd=cwd}
   if(project.services.some(s=>s.id!==serviceId&&serviceCommandKey(s)===serviceCommandKey(next)))throw fail(409,'相同启动入口已登记');
   const before={...service};Object.assign(service,next);
   try{await this.save()}catch(e){Object.assign(service,before);throw e}return service;
  });
 }
 async removeService(serviceId){
  return this.mutate(async()=>{const {project,service}=this.find(serviceId);const index=project.services.indexOf(service);const oldGroups=this.groups;this.groups=this.groups.map(g=>({...g,services:g.services.filter(id=>id!==serviceId)}));project.services.splice(index,1);try{await this.save()}catch(e){project.services.splice(index,0,service);this.groups=oldGroups;throw e}return {removed:true,id:serviceId}});
 }
 find(serviceId){for(const p of this.projects){const service=p.services.find(x=>x.id===serviceId);if(service)return {project:p,service}}throw fail(404,'服务不存在')}
}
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
export class Runner {
 constructor(){this.live=new Map();this.history=new Map();this.subscribers=new Set();this.pending=new Set();this.stopping=new Set();this.restarting=new Set();this.portObservations=new Map()}
 emit(event){const safe={...event,at:new Date().toISOString()};if(safe.line)safe.line=sanitize(safe.line);for(const cb of this.subscribers)cb(safe)}
 async observePorts(services){const listeners=await windowsListeners();for(const s of services){const item=this.live.get(s.id);if(!item)continue;const rows=item.child.exitCode===null&&!item.child.killed&&listeners?listeners.filter(r=>r.pid===item.child.pid):[];const network=rows.map(({address,port})=>({address,port}));if(JSON.stringify(item.network||[])!==JSON.stringify(network)){item.network=network;this.emit({type:'state',serviceId:s.id})}}const ports=new Map();const numbers=[...new Set(services.flatMap(s=>[s.port,this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)]).filter(Boolean))];for(let i=0;i<numbers.length;i+=16)await Promise.all(numbers.slice(i,i+16).map(async port=>ports.set(port,Boolean(listeners?.some(r=>r.port===port))||await portBusy(port))));for(const s of services){const candidates=[...new Set([s.port,this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)].filter(Boolean))];const port=candidates.find(n=>ports.get(n))||candidates[0];const next=port?{port,busy:ports.get(port)}:null;const old=this.portObservations.get(s.id);if(next)this.portObservations.set(s.id,next);else this.portObservations.delete(s.id);if(JSON.stringify(old??null)!==JSON.stringify(next))this.emit({type:'state',serviceId:s.id})}const ids=new Set(services.map(s=>s.id));for(const id of this.portObservations.keys())if(!ids.has(id))this.portObservations.delete(id)}
 state(s){const p=this.live.get(s.id);return p?{state:p.state,pid:p.child.pid,startedAt:p.startedAt,exitCode:p.exitCode,detectedPort:p.detectedPort,lastError:p.lastError,readiness:p.readiness||'unverified',network:p.network||[],ownership:p.child.exitCode===null&&!p.child.killed?'current-handle':'unverified'}:(()=>{const h=this.history.get(s.id);const observation=this.portObservations.get(s.id);if(observation?.busy)return {state:'unknown',portOccupied:true,detectedPort:observation.port,reason:'端口已占用，进程归属未确认'};if(!h)return {state:'unknown',reason:'当前管理器实例没有该服务的进程句柄'};const {lines,...state}=h;return state})()}
 logs(s){return this.live.get(s.id)?.lines||this.history.get(s.id)?.lines||[]}
 async start(s,{internalRestart=false}={}){if((this.restarting.has(s.id)&&!internalRestart)||this.pending.has(s.id)||this.stopping.has(s.id)||this.live.has(s.id))throw fail(409,'服务已启动或正在操作');this.pending.add(s.id);try{if(this.state(s).state==='unknown'&&!s.port&&this.history.has(s.id))throw fail(409,'旧进程状态未确认');const knownPorts=[...new Set([s.port,this.history.get(s.id)?.detectedPort,...(this.history.get(s.id)?.network||[]).map(n=>n.port)].filter(Boolean))];const listeners=knownPorts.length?await windowsListeners():null;for(const knownPort of knownPorts)if(await portBusy(knownPort)||listeners?.some(r=>r.port===knownPort))throw fail(409,'端口 '+knownPort+' 已被占用，进程归属未确认，禁止重复启动');
 const command=launchCommand(s);const child=spawn(command.executable,command.args,{cwd:s.cwd,env:childEnvironment(),windowsVerbatimArguments:command.windowsVerbatimArguments,windowsHide:true,shell:false,stdio:['ignore','pipe','pipe'],detached:false});const item={child,state:'starting',startedAt:new Date().toISOString(),lines:[],exitCode:null,detectedPort:null,lastError:null,readiness:'unverified'};this.live.set(s.id,item);
 const readinessTimer=setInterval(async()=>{if(item.checking||item.state!=='running')return;item.checking=true;try{const result=await checkService(s,this);if(this.live.get(s.id)!==item)return;const next=result.webUrl?'verified-http':result.port.reachable===false?'unreachable':'unverified';if(next!==item.readiness){item.readiness=next;this.emit({type:'state',serviceId:s.id,state:item.state,readiness:next})}}catch{}finally{item.checking=false}},3000);readinessTimer.unref();
 // Buffer stdout/stderr separately: credentials may be split across stream chunks.
 const buffers={stdout:'',stderr:'',error:''};
 const discarding={stdout:false,stderr:false,error:false};
 const record=(kind,text)=>{
  if(!text)return;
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
 const flush=()=>{for(const kind of Object.keys(buffers)){if(buffers[kind])record(kind,buffers[kind]);buffers[kind]=''}};
 child.stdout.on('data',b=>push('stdout',b));child.stderr.on('data',b=>push('stderr',b));
 child.on('spawn',()=>{if(item.state==='starting')item.state='running';this.emit({type:'state',serviceId:s.id,state:item.state,pid:child.pid})});
 child.on('error',e=>{push('error',e.message+'\n');item.state='failed';item.lastError=sanitize(e.message);this.emit({type:'state',serviceId:s.id,state:'failed',error:item.lastError})});
 child.on('close',(code,signal)=>{clearInterval(readinessTimer);flush();item.exitCode=code;item.state=item.state==='failed'?'failed':code===0||item.state==='stopping'?'stopped':'failed';this.history.set(s.id,{state:item.state,exitCode:code,lines:item.lines,network:item.network||[],detectedPort:item.detectedPort,lastError:item.lastError||((code!==0&&item.state!=='stopped')?'进程退出，退出码 '+String(code??signal):null),stoppedAt:new Date().toISOString()});if(this.live.get(s.id)===item)this.live.delete(s.id);this.stopping.delete(s.id);this.emit({type:'state',serviceId:s.id,state:item.state,exitCode:code,signal})});
 await new Promise((resolve,reject)=>{child.once('spawn',resolve);child.once('error',e=>reject(fail(400,'无法启动 '+s.executable+'：'+sanitize(e.message))))});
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
   // A Windows signal to a Node ChildProcess terminates only that exact direct
   // child, not its descendants. Shell/script wrappers must never be treated
   // as proof of ownership of their descendants.
   const exe=String(s.executable||'').replaceAll('\\','/').split('/').pop().toLowerCase();
   const wrappers=new Set(['cmd','cmd.exe','powershell','powershell.exe','pwsh','pwsh.exe','npm','npm.cmd','npx','npx.cmd','yarn','yarn.cmd','pnpm','pnpm.cmd','bun','bun.exe','python','python.exe','py','py.exe','cargo','cargo.exe','go','go.exe']);
   if(wrappers.has(exe)||/\.(bat|cmd|ps1)$/i.test(exe))throw fail(409,'此服务通过脚本或命令包装器启动，无法证明子进程归属；拒绝停止以免留下孤儿进程');
   if(!item.child.pid||item.child.exitCode!==null||item.child.killed)throw fail(409,'当前直接进程句柄已不可确认，拒绝停止');
   // Direct process only; do not use taskkill /T or kill by a reused PID.
  }
  if(force)throw fail(409,'强制终止尚未开放：缺少进程树归属验证，避免误停其他项目');
  this.stopping.add(s.id);item.state='stopping';
  try{
   if(!item.child.kill('SIGTERM')&&this.live.get(s.id)===item)throw fail(409,'停止信号发送失败');
   if(this.live.get(s.id)===item)this.emit({type:'state',serviceId:s.id,state:'stopping'});
   const knownPorts=[...new Set([s.port,item.detectedPort,...(item.network||[]).map(n=>n.port)].filter(Boolean))];await this.waitForClose(s.id,item);
   const listeners=knownPorts.length?await windowsListeners():null;if(process.platform==='win32'&&knownPorts.length&&!listeners)throw fail(409,'进程已退出，但监听表读取失败，无法确认端口释放');for(const port of knownPorts){if(await portBusy(port)||listeners?.some(r=>r.port===port)){this.portObservations.set(s.id,{port,busy:true});this.emit({type:'state',serviceId:s.id});throw fail(409,'直接进程已退出，但端口 '+port+' 仍占用，不能确认服务完全停止')}}
   this.portObservations.delete(s.id);this.emit({type:'state',serviceId:s.id,state:'stopped'});return {state:'stopped'};
  }catch(e){if(this.live.get(s.id)===item){item.state=item.child.killed?'unknown':'running';item.lastError=e.message;this.emit({type:'state',serviceId:s.id,state:item.state})}throw e}finally{this.stopping.delete(s.id)}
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
export function portBusy(port){return new Promise(resolve=>{const s=net.connect({host:'127.0.0.1',port,timeout:800});s.once('connect',()=>{s.destroy();resolve(true)});s.once('error',()=>resolve(false));s.once('timeout',()=>{s.destroy();resolve(false)})})}
// Verify direct listener ownership only; descendants require separate lifecycle proof.
async function windowsListeners(){if(process.platform!=='win32')return null;try{const {stdout}=await promisify(execFile)('netstat.exe',['-ano','-p','tcp'],{windowsHide:true,timeout:4000,maxBuffer:4*1024*1024});const rows=[];for(const line of stdout.split(/\r?\n/)){const f=line.trim().split(/\s+/);if(f[0]!=='TCP'||f.length!==5||!['0.0.0.0:0','[::]:0'].includes(f[2]))continue;const i=f[1].lastIndexOf(':');const port=Number(f[1].slice(i+1)),pid=Number(f[4]);if(i>0&&Number.isInteger(port)&&port>0&&port<=65535&&Number.isInteger(pid)&&pid>0)rows.push({address:f[1].slice(0,i),port,pid})}return rows}catch{return null}}
async function listenerOwners(port){
 if(process.platform!=='win32')return null;
 try{const {stdout}=await promisify(execFile)('netstat.exe',['-ano','-p','tcp'],{windowsHide:true,timeout:4000,maxBuffer:4*1024*1024});
 const owners=new Set();owners.addresses=new Set();for(const line of stdout.split(/\r?\n/)){const fields=line.trim().split(/\s+/);if(fields[0]!=='TCP'||fields.length!==5||!['0.0.0.0:'+port,'127.0.0.1:'+port].includes(fields[1])||fields[2]!=='0.0.0.0:0')continue;const pid=Number(fields[4]);if(Number.isInteger(pid)&&pid>0){owners.add(pid);owners.addresses.add(fields[1].slice(0,fields[1].lastIndexOf(':')))}}return owners;
 }catch{return null}
}
function probeHttp(port){return new Promise(resolve=>{const req=http.request({host:'127.0.0.1',port,path:'/',method:'HEAD',timeout:1500},res=>{res.resume();resolve(res.statusCode>=200&&res.statusCode<400)});req.on('error',()=>resolve(false));req.on('timeout',()=>{req.destroy();resolve(false)});req.end()})}
export async function checkService(service,runner){
 const state=runner.state(service);const number=service.port||state.detectedPort||state.network?.[0]?.port||null;
 const reachable=number?await portBusy(number):null;
 const item=runner.live?.get(service.id);let ownership='unverified',webUrl=null,addresses=[];
 if(reachable&&item&&item.child.pid===state.pid&&item.child.exitCode===null&&!item.child.killed){
 const owners=await listenerOwners(number);
 if(owners?.size===1&&owners.has(state.pid)&&runner.live.get(service.id)===item&&item.child.exitCode===null&&!item.child.killed){
 ownership='verified-direct';addresses=[...owners.addresses];
 if(await probeHttp(number)){const again=await listenerOwners(number);if(again?.size===1&&again.has(state.pid)&&runner.live.get(service.id)===item&&item.child.exitCode===null&&!item.child.killed)webUrl='http://127.0.0.1:'+number+'/'}
 }
 }
 const health=state.state==='failed'?'failed':state.state==='stopped'?'stopped':state.state==='unknown'?'unknown':state.state==='running'?(number?(reachable?(webUrl?'healthy':'unknown'):'degraded'):'running-no-port'):'starting';
 return {serviceId:service.id,process:state,port:{number,reachable,ownership,source:service.port?'configured':state.detectedPort?'output':'unknown'},network:{addresses,configuredPort:service.port||null,detectedPort:state.detectedPort||null},webUrl,candidateUrl:null,health,checkedAt:new Date().toISOString(),note:reachable&&!webUrl?(ownership==='verified-direct'?'已确认直接监听进程，但未确认 HTTP 入口':'端口可达，监听进程归属未确认，不提供访问链接'):null};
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
