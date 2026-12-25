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
 const accepted=[];dirs.push({dir,entries:accepted});for(const entry of entries){if(scanned>=limit){truncated=true;break}scanned++;if(entry.isSymbolicLink()||SECRET.test(entry.name))continue;accepted.push(entry)}for(const entry of accepted.filter(e=>e.isDirectory()&&!EXCLUDE.has(e.name.toLowerCase())).sort((a,b)=>(a.name==='project'?0:a.name==='apps'?1:2)-(b.name==='project'?0:b.name==='apps'?1:2)||a.name.localeCompare(b.name)))await walk(path.join(dir,entry.name),d+1)}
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
 // Project asset registration is the only source of a candidate installed runtime path.
 // Never execute declarations, read credential files, or search another project's environment.
 let assetText='';try{const f=path.join(base,'asset-manifest.yaml'),st=await fs.lstat(f);if(st.isFile()&&!st.isSymbolicLink()&&st.size<131072)assetText=await fs.readFile(f,'utf8')}catch{}
 const configuredPort=Number(assetText.match(/^\s*configured_url:\s*['"]?http:\/\/127\.0\.0\.1:(\d{1,5})(?:\/|['"]|\s|$)/m)?.[1])||null;
 async function installedConsole(name){
  if(process.platform!=='win32')return null;
  const runtimeRoot=path.win32.resolve('E:\\AI\\Environment\\Runtime',path.basename(base));
  for(const m of assetText.matchAll(/^\s*path:\s*['"]?([^'"\r\n]+)['"]?[ \t]*$/gm)){
   const v=m[1].trim();if(!path.win32.isAbsolute(v))continue;
   const rel=path.win32.relative(runtimeRoot,v);
   if(rel==='..'||rel.startsWith('..\\')||path.win32.isAbsolute(rel)||!/^\.venv[0-9]*$/i.test(rel))continue;
   const exe=path.win32.join(v,'Scripts',name+'.exe');
   try{const st=await fs.lstat(exe);if(!st.isFile()||st.isSymbolicLink())continue;const actual=await fs.realpath(exe),r=path.win32.relative(runtimeRoot,actual);if(r==='..'||r.startsWith('..\\')||path.win32.isAbsolute(r))continue;return actual}catch{}
  }
  return null;
 }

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
    let ports=[];
    if(/(启动|start|launch|server)/i.test(file))try{
     const candidate=path.join(dir,file);
     if((await fs.stat(candidate)).size<=32768){
      const body=await fs.readFile(candidate,'utf8');
      const explicit=[...body.matchAll(/(?:--port(?:=|\s+)|(?:^|\s)-p\s+)(\d{1,5})(?=\s|$)/gm)].map(m=>Number(m[1]));
      const urls=[...body.matchAll(/https?:\/\/(?:127\.0\.0\.1|localhost):(\d{1,5})(?=\D|$)/gi)].map(m=>Number(m[1]));
      ports=[...new Set([...explicit,...urls])].filter(n=>n>0&&n<=65535).slice(0,16);
     }
    }catch{}
    add({name:path.basename(dir)+' · '+file,cwd:dir,executable:'cmd.exe',args:['/d','/c',path.join(dir,file)],source:relative(file),reason:'发现 Windows 批处理入口（需确认用途）'+(ports.length?'；声明候选端口 '+ports.join(', '):''),port:ports[0]||null,expectedPorts:ports});
   }
   if(ext==='.exe'&&/(start|launch|server|desktop|app|run)/i.test(file)&&!/(uninstall|setup|update)/i.test(file)){
    add({name:path.basename(dir)+' · '+file,cwd:dir,executable:path.join(dir,file),args:[],source:relative(file),reason:'发现可能的可执行入口（需确认用途）',port:null});
   }
  }
  if(names.has('Cargo.toml'))add({name:path.basename(dir)+' · Rust (待确认)',cwd:dir,executable:'cargo',args:['run'],source:relative('Cargo.toml'),reason:'检测到 Rust 清单；仅候选命令，可能不是服务',port:null});
  if(names.has('pyproject.toml'))try{
  const file=path.join(dir,'pyproject.toml');if((await fs.stat(file)).size<=65536){
   const body=await fs.readFile(file,'utf8');const section=body.match(/^\[project\.scripts\][ \t]*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/m);
   // Console entries are a declaration, not evidence of current wheel installation.
   // Never offer automatic import/execution until the project runtime is independently verified.
   if(section)for(const m of section[1].matchAll(/^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([A-Za-z0-9_.]+:[A-Za-z0-9_]+)["']\s*(?:#.*)?$/gm)){
    if(!/(?:serve|server|start|launch)$/i.test(m[1]))continue;
    const installed=await installedConsole(m[1]);add({name:m[1]+' · Python 正式声明',cwd:dir,executable:installed||m[1],args:[],source:relative('pyproject.toml'),reason:'project.scripts → '+m[2]+(installed?'；资产登记中的专属运行环境已发现实际入口（确认版本后可登记）':'；须确认当前版本的已安装运行环境'),port:installed?configuredPort:null,expectedPorts:installed&&configuredPort?[configuredPort]:[],available:Boolean(installed),consoleEntry:true});
   }
  }
 }catch{}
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
  s.priority=s.consoleEntry?85:named?90:desktop?80:primary?70:source.endsWith('package.json')&&['dev','serve'].includes(key)?50:20;
  s.classification=s.priority>=70?'preferred-candidate':'secondary-candidate';
 }
 suggestions.sort((a,b)=>b.priority-a.priority||a.source.localeCompare(b.source));
 // A single-port root launcher that disagrees with every declared package service
 // must be reviewed rather than recommended as a silently valid startup.
 const packagePorts=[...new Set(suggestions.filter(s=>s.source.endsWith('package.json')&&s.port).map(s=>s.port))];
 if(packagePorts.length===1)for(const s of suggestions){
  if(s.priority===90&&!s.source.includes('/')&&s.expectedPorts?.length===0&&!s.port){
   s.port=packagePorts[0];s.expectedPorts=[packagePorts[0]];s.reason+='；子工程唯一声明的候选端口 '+packagePorts[0]+'（实际仍须验证）';
  }
  if(s.priority===90&&!s.source.includes('/')&&s.expectedPorts?.length===1&&s.port!==packagePorts[0]){
   s.available=false;s.reason+='；与子工程唯一声明端口 '+packagePorts[0]+' 不一致，待项目确认';
  }
 }
 const nativePrimary=suggestions.filter(s=>s.priority===90);
 if(nativePrimary.length){for(const s of suggestions){if(s.priority<90)s.classification='secondary-candidate'}}
 const parentEntryHint=path.basename(base).toLowerCase()==='project'?'如果正式启动 CMD 位于上一级目录，请登记包含该启动器的项目根目录。':null;
 return {suggestions,scanned,truncated,parentEntryHint,warning:'目录只读取一次并共享条目预算；仅扫描文件名与受限 package.json 清单，不执行脚本；所有候选均未验证，启动前必须人工确认。'};
}

return {inspect,suggestServices};
}
