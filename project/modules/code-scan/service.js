import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const EXCLUDE = new Set(['.git','node_modules','.next','dist','build','coverage','.venv','venv','target','.cache','secrets','private','data']);
const SECRET = /(^|[._-])(secret|token|password|credential|private.?key|\.env)([._-]|$)/i;
export function createCodeScan({rootPath,serviceCommandKey}){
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
async function inspect(root,{limit=1800,depth=6}={}){
 const {base,dirs,scanned,truncated}=await inventory(root,limit,depth);const files=[],hints=[];
 for(const {dir,entries} of dirs)for(const e of entries){if(!e.isFile())continue;const rel=path.relative(base,path.join(dir,e.name)).replaceAll('\\','/');if(!['package.json','Cargo.toml','pyproject.toml','requirements.txt','go.mod','Dockerfile','compose.yaml','compose.yml','docker-compose.yml','docker-compose.yaml','.sln','.csproj'].some(x=>e.name===x||x.startsWith('.')&&e.name.endsWith(x)))continue;files.push(rel);if(e.name==='package.json')try{const pkg=path.join(dir,e.name);if((await fs.stat(pkg)).size<=131072){const j=JSON.parse(await fs.readFile(pkg,'utf8'));hints.push({file:rel,name:String(j.name||''),scripts:Object.keys(j.scripts||{})})}}catch{}}
 return {root:base,files,hints,scanned,truncated,warning:'仅静态读取清单，不执行代码；此结果不是漏洞审计'};
}
// Bounded read-only discovery; never execute a discovered script during scanning.
async function suggestServices(root,{maxEntries=1800,maxDepth=6}={}){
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

return {inspect,suggestServices};
}
