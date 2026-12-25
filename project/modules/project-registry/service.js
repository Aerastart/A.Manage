import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {rootPath,fail,id,sanitize} from '../../src/shared.js';
import {serviceCommandKey} from '../service-runtime/service.js';
function validPorts(ports){return Array.isArray(ports)&&ports.length<=16&&new Set(ports).size===ports.length&&ports.every(p=>Number.isInteger(p)&&p>0&&p<=65535)}
export class Registry {
 constructor(file,{retiredRoots=[]}={}){this.retiredRoots=retiredRoots.map(root=>path.resolve(root));this.file=file;this.projects=[];this.categories=[];this.groups=[];this.writeQueue=Promise.resolve();this.saveQueue=Promise.resolve()}
 isRetired(root){const normalize=value=>process.platform==='win32'?path.resolve(value).toLowerCase():path.resolve(value);return this.retiredRoots.some(parent=>{const rel=path.relative(normalize(parent),normalize(root));return rel===''||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep))})}
 assertActive(project){if(this.isRetired(project.root))throw fail(410,'已退役的生态项目仅保留历史登记，不可独立运行');return project}
 get activeProjects(){return this.projects.filter(p=>!this.isRetired(p.root))}
 get activeGroups(){const ids=new Set(this.activeProjects.flatMap(p=>p.services.map(s=>s.id)));return this.groups.map(g=>({...g,services:g.services.filter(id=>ids.has(id))}))}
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
 for(const s of p.services){if(!s||!valid(s.id)||services.has(s.id)||!valid(s.name)||!valid(s.cwd)||!path.isAbsolute(s.cwd)||!valid(s.executable)||/[\r\n\0]/.test(s.executable)||!Array.isArray(s.args)||s.args.length>64||s.args.some(a=>typeof a!=='string'||a.length>4096)||s.port!=null&&(!Number.isInteger(s.port)||s.port<1||s.port>65535)||s.expectedPorts!==undefined&&!validPorts(s.expectedPorts))throw Error('服务记录无效或重复');const rel=path.relative(p.root,s.cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw Error('服务目录超出项目范围');services.add(s.id)}}
 if(groups.some(g=>!g||!valid(g.name)||!Array.isArray(g.services)||g.services.some(id=>typeof id!=='string'||!services.has(id)))||new Set(groups.map(g=>g.name)).size!==groups.length)throw Error('组合记录无效');
 }
 async save(){
  const snapshot={schema:1,projects:this.projects,categories:this.categories,groups:this.groups};
  this.validate(snapshot);
  const payload=JSON.stringify(snapshot,null,2),file=this.file;
  const task=this.saveQueue.then(async()=>{
   await fs.mkdir(path.dirname(file),{recursive:true});
   const temp=file+'.'+process.pid+'.'+crypto.randomUUID()+'.tmp';
   try{
    await fs.writeFile(temp,payload,{mode:0o600});
    // Windows antivirus/indexing and concurrent file handles may briefly prevent replacement.
    for(let attempt=0;;attempt++){
     try{await fs.rename(temp,file);break}
     catch(e){if(process.platform!=='win32'||!['EPERM','EBUSY','EACCES'].includes(e.code)||attempt>=3)throw e;await new Promise(resolve=>setTimeout(resolve,15*(2**attempt)))}
    }
   }catch(e){await fs.rm(temp,{force:true}).catch(()=>{});throw e}
  });
  this.saveQueue=task.catch(()=>{});
  return task;
 }
 // Fixed authoritative progress path, bounded read-only preview; never scan or accept arbitrary paths.
 async projectProgress(projectId,{metadataOnly=false}={}){
  const p=this.activeProjects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');
  const base={projectId:p.id,relativePath:'进度/当前推进.md',checkedAt:new Date().toISOString()};
  const fallback=(status,message)=>({...base,status,message,updatedAt:null,size:null,preview:[]});
  let file;
  try{
   const root=await fs.realpath(p.root);const parent=path.join(root,'进度');
   // Existing projects can explicitly name a dated authoritative progress file in root README.
   // No arbitrary paths, directory scans or chronological guesses; ambiguous declared links fail closed.
   const declared=new Set();const readme=path.join(root,'README.md');
   try{const doc=await fs.lstat(readme,{bigint:true});
    if(!doc.isFile()||doc.isSymbolicLink()||doc.size>65536n||await fs.realpath(readme)!==readme)return fallback('blocked','无法安全核实README权威进度链接');
    {
     const handle=await fs.open(readme,'r');try{const stat=await handle.stat({bigint:true});if(stat.ino===0n||stat.ino!==doc.ino||stat.size!==doc.size||stat.mtimeNs!==doc.mtimeNs)return fallback('changed','README正在更新，请刷新');const buffer=Buffer.alloc(65536);const {bytesRead}=await handle.read(buffer,0,buffer.length,0);const text=buffer.subarray(0,bytesRead).toString('utf8');
      for(const m of text.matchAll(/\[([^\]\r\n]+)\]\(([^)\r\n]+)\)/g)){
       if(!/(?:当前推进|最新进度|权威进度|当前进度)/.test(m[1]))continue;
       const rel=m[2].replace(/^\.\//,'');if(!/^进度\/[^\\\/:*?"<>|\r\n]+\.md$/i.test(rel)||rel.includes('..'))return fallback('blocked','README 进度链接不符合项目目录范围');
       declared.add(rel);
      }
     }finally{await handle.close()}
    }
   }catch(e){if(e.code!=='ENOENT')return fallback('unreadable','无法核实README权威进度链接')}
   if(declared.size>1)return fallback('blocked','README声明了多个不同权威进度文件');
   if(declared.size===1)base.relativePath=[...declared][0];
   const relativePath=base.relativePath,target=path.join(root,...relativePath.split('/'));
   const [folder,info]=await Promise.all([fs.lstat(parent),fs.lstat(target,{bigint:true})]);
   if(relativePath!=='进度/当前推进.md'){try{await fs.lstat(path.join(parent,'当前推进.md'));return fallback('blocked','固定进度文件与README权威指向不一致，需先确认唯一正文')}catch(e){if(e.code!=='ENOENT')throw e}}
   if(!folder.isDirectory()||folder.isSymbolicLink()||!info.isFile()||info.isSymbolicLink())return fallback('blocked','非普通文件或目录，不读取链接');
   const resolved=await fs.realpath(target),rel=path.relative(root,resolved);
   if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel)||rel.split(path.sep).join('/')!==relativePath)return fallback('blocked','进度文件不位于固定项目路径');
   file=await fs.open(resolved,'r');const actual=await file.stat({bigint:true});
   // Windows path-stat dev is 0 while handle-stat reports volume serial; compare inode plus immutable snapshot fields and recheck path.
   if(!actual.isFile()||actual.ino===0n||actual.ino!==info.ino||(process.platform!=='win32'&&actual.dev!==info.dev)||actual.size!==info.size||actual.mtimeNs!==info.mtimeNs||await fs.realpath(target)!==resolved)return fallback('changed','文件在读取前已变更，请刷新');
   if(metadataOnly)return {...base,status:'recorded',updatedAt:actual.mtime.toISOString(),size:Number(actual.size),preview:[],message:'仅核验权威文件元数据；查看详情读取有界摘录'};
   const cap=12288,buffer=Buffer.alloc(Number(actual.size>BigInt(cap)?BigInt(cap):actual.size));
   const {bytesRead}=await file.read(buffer,0,buffer.length,0);const end=await file.stat({bigint:true});
   if(end.size!==actual.size||end.mtimeNs!==actual.mtimeNs)return fallback('changed','文件正在更新，请刷新');
   let raw=new TextDecoder('utf-8',{fatal:true}).decode(buffer.subarray(0,bytesRead),{stream:bytesRead<actual.size});
   if(bytesRead<actual.size){const last=raw.lastIndexOf('\n');raw=last<0?'':raw.slice(0,last)}
   // Never render HTML or Markdown as executable content; labeled sensitive rows are withheld.
   const preview=raw.replace(/^\uFEFF/,'').split(/\r?\n/).map(line=>line.trim()).filter(line=>line&&/^(?:#{1,6}\s|[-*]\s|\d+\.\s)/.test(line)).filter(line=>!/(?:password|bearer|token|api[\s_-]?key|secret|密码|密钥|凭据)/i.test(line)).slice(0,8).map(line=>sanitize(line).slice(0,360));
   return {...base,status:'recorded',updatedAt:actual.mtime.toISOString(),size:Number(actual.size),preview,truncated:bytesRead<actual.size||preview.length===8,message:'仅展示权威文件的有界只读摘录；不是运行状态或完成比例'};
  }catch(e){
   if(e.code==='ENOENT'||e.code==='ENOTDIR')return fallback('missing','未找到固定权威进度文件');
   if(e instanceof TypeError)return fallback('unreadable','不是有效 UTF-8 文档');
   return fallback('unreadable','无法安全读取权威进度文件');
  }finally{if(file)await file.close().catch(()=>{})}
 }
 async progressOverview({offset=0,limit=20}={}){
  if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>50)throw fail(400,'无效的进度分页');
  const snapshot=this.activeProjects.slice().map(p=>({id:p.id,name:p.name,category:p.category??null})),page=snapshot.slice(offset,offset+limit),items=new Array(page.length);let cursor=0;
  await Promise.all(Array.from({length:Math.min(4,page.length)},async()=>{while(cursor<page.length){
   const i=cursor++,project=page[i];try{const {preview,...metadata}=await this.projectProgress(project.id,{metadataOnly:true});items[i]={...project,...metadata}}
   catch(e){items[i]={...project,status:e.status===404?'removed':'unreadable',relativePath:null,updatedAt:null,size:null,message:'项目已变化或不可读取',checkedAt:new Date().toISOString()}}
  }}));
  return {items,total:snapshot.length,offset,limit,checkedAt:new Date().toISOString()};
 }
 async add(input){if(typeof input.root==='string'&&path.isAbsolute(input.root))this.assertActive({root:input.root});const root=await rootPath(input.root);this.assertActive({root});return this.mutate(async()=>{if(this.projects.some(p=>p.root.toLowerCase()===root.toLowerCase()))throw fail(409,'项目已登记');const category=input.category??null;if(category!==null&&!this.categories.includes(category))throw fail(400,'分类不存在');const project={category,id:id(),name:String(input.name||(path.basename(root).toLowerCase()==='project'?path.basename(path.dirname(root)):path.basename(root))).slice(0,100),root,services:[],createdAt:new Date().toISOString()};this.projects.push(project);try{await this.save()}catch(e){this.projects.splice(this.projects.indexOf(project),1);throw e}return project})}
 async addService(projectId,input){const cwd=await rootPath(input.cwd||this.projects.find(x=>x.id===projectId)?.root||'');return this.mutate(async()=>{const p=this.projects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');this.assertActive(p);const rel=path.relative(p.root,cwd);if(rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel))throw fail(400,'服务工作目录必须位于项目根目录内');if(typeof input.executable!=='string'||!input.executable.trim()||/[\r\n\0]/.test(input.executable))throw fail(400,'可执行文件无效');if(!Array.isArray(input.args)||input.args.some(a=>typeof a!=='string'||a.length>4096)||input.args.length>64)throw fail(400,'参数无效');if(p.services.some(s=>serviceCommandKey(s)===serviceCommandKey({...input,cwd})))throw fail(409,'相同启动入口已登记');const s={id:id(),name:String(input.name||input.executable).slice(0,100),cwd,executable:input.executable,args:input.args,port:Number.isInteger(input.port)&&input.port>0&&input.port<65536?input.port:null,createdAt:new Date().toISOString()};if(input.expectedPorts!==undefined){if(!validPorts(input.expectedPorts))throw fail(400,'候选监听端口无效');if(input.expectedPorts.length)s.expectedPorts=[...input.expectedPorts]}p.services.push(s);try{await this.save()}catch(e){p.services.splice(p.services.indexOf(s),1);throw e}return s})}
 async updateWorkspace(input){
 return this.mutate(async()=>{
 const categories=input.categories,groups=input.groups,assignments=input.assignments;
 if(!Array.isArray(categories)||!Array.isArray(groups)||!Array.isArray(assignments)||categories.length>200||groups.length>200)throw fail(400,'工作区配置无效');
 const valid=x=>typeof x==='string'&&x.trim()&&x.length<=100;
 if(categories.some(x=>!valid(x))||new Set(categories).size!==categories.length)throw fail(400,'分类名称无效或重复');
 const active=this.activeProjects;const ids=new Set(active.flatMap(p=>p.services.map(s=>s.id)));
 if(groups.some(g=>!g||!valid(g.name)||!Array.isArray(g.services)||g.services.some(s=>!ids.has(s)))||new Set(groups.map(g=>g.name)).size!==groups.length)throw fail(400,'组合无效或包含未登记服务');
 if(assignments.some(a=>!a||!active.some(p=>p.id===a.id)||(a.category!==null&&!categories.includes(a.category))))throw fail(400,'项目分类无效');
 if(new Set(assignments.map(a=>a.id)).size!==active.length||assignments.length!==active.length)throw fail(409,'项目列表已变化，请刷新后重试');const old={categories:this.categories,groups:this.groups,projects:this.projects};
 this.categories=[...categories];this.groups=groups.map(g=>({name:g.name,services:[...new Set(g.services)]}));
 const archived=this.projects.filter(p=>this.isRetired(p.root)).map(p=>({...p,category:categories.includes(p.category)?p.category:null}));this.projects=[...assignments.map(a=>({...active.find(p=>p.id===a.id),category:a.category})),...archived];
 try{await this.save()}catch(e){Object.assign(this,old);throw e}
 return {categories:this.categories,groups:this.groups};
 });
 }
 async renameProject(projectId,name){
  if(typeof name!=='string'||!name.trim()||name.length>100)throw fail(400,'项目名称无效');
  return this.mutate(async()=>{const p=this.projects.find(x=>x.id===projectId);if(!p)throw fail(404,'项目不存在');this.assertActive(p);const before=p.name;p.name=name.trim();try{await this.save()}catch(e){p.name=before;throw e}return p});
 }
 async removeProject(projectId,check=()=>{}){
  return this.mutate(async()=>{const index=this.projects.findIndex(x=>x.id===projectId);if(index<0)throw fail(404,'项目不存在');const p=this.projects[index];this.assertActive(p);check(p);const oldGroups=this.groups;const removed=new Set(p.services.map(s=>s.id));this.groups=this.groups.map(g=>({...g,services:g.services.filter(id=>!removed.has(id))}));this.projects.splice(index,1);try{await this.save()}catch(e){this.projects.splice(index,0,p);this.groups=oldGroups;throw e}return {removed:true,id:projectId}});
 }
 async updateService(serviceId,input){
  return this.mutate(async()=>{
   const {project,service}=this.find(serviceId);const next={...service};
   if(input.name!==undefined){if(typeof input.name!=='string'||!input.name.trim()||input.name.length>100)throw fail(400,'服务名称无效');next.name=input.name.trim()}
   if(input.port!==undefined){if(input.port!==null&&(!Number.isInteger(input.port)||input.port<1||input.port>65535))throw fail(400,'端口无效');next.port=input.port}if(input.expectedPorts!==undefined){if(!validPorts(input.expectedPorts))throw fail(400,'候选监听端口无效');next.expectedPorts=[...input.expectedPorts]}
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
 find(serviceId){for(const p of this.projects){const service=p.services.find(x=>x.id===serviceId);if(service)return {project:this.assertActive(p),service}}throw fail(404,'服务不存在')}
}
