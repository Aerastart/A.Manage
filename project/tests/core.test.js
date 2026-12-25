import test from 'node:test';import assert from 'node:assert/strict';import {mkdtemp,writeFile,mkdir,rm} from 'node:fs/promises';import {fileURLToPath} from 'node:url';import {loadModuleCatalog} from '../src/module-loader.js';import os from 'node:os';import path from 'node:path';import {Registry} from '../modules/project-registry/service.js';import {Runner,serviceCommandKey,checkService,childEnvironment,launchCommand} from '../modules/service-runtime/service.js';import {sanitize,rootPath} from '../src/shared.js';import {createCodeScan} from '../modules/code-scan/service.js';const {inspect,suggestServices}=createCodeScan({rootPath,serviceCommandKey});

test('正式模块目录清单验证入口、依赖、验证文件及发行边界',async()=>{
 const projectRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
 const catalog=await loadModuleCatalog(projectRoot);
 assert.deepEqual(Object.keys(catalog).sort(),['activity-log','code-scan','project-registry','service-runtime']);
 for(const item of Object.values(catalog)){
  assert.equal(item.manifest.status,'enabled');
  assert.equal(item.manifest.required,true);
  assert.equal(item.manifest.dynamicToggle,false);
  assert.equal(item.manifest.releaseScope,'unassigned');
  assert.equal(item.manifest.contractVersion,'1.0.0');
 }
 assert.equal(catalog['activity-log'].manifest.hostAsset,'/modules/activity-log.js');
});
test('模块目录清单拒绝越界入口路径',async()=>{
 const root=await mkdtemp(path.join(os.tmpdir(),'am-module-'));
 try{
  const moduleRoot=path.join(root,'modules','fixture');await mkdir(moduleRoot,{recursive:true});
  await writeFile(path.join(moduleRoot,'module.json'),JSON.stringify({name:'fixture',version:'1.0.0',contractVersion:'1.0.0',status:'enabled',required:true,dynamicToggle:false,releaseScope:'unassigned',entry:'../../../outside.js',exports:['run'],dependencies:[],verification:[]}));
  await assert.rejects(loadModuleCatalog(root,{moduleNames:['fixture']}),/escapes project root/);
 }finally{await rm(root,{recursive:true,force:true})}
});

test('敏感日志脱敏',()=>{assert.equal(sanitize('token=abc123'),'token=[REDACTED]');assert.equal(sanitize('Bearer xyz'),'Bearer [REDACTED]')});
test('只读扫描排除秘密目录、忽略符号链接和依赖目录',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{await writeFile(path.join(d,'package.json'),JSON.stringify({name:'sample',scripts:{start:'node app.js'}}));await mkdir(path.join(d,'node_modules'));await writeFile(path.join(d,'node_modules','package.json'),'{}');await mkdir(path.join(d,'secrets'));await writeFile(path.join(d,'secrets','package.json'),'{}');const report=await inspect(d);assert.deepEqual(report.files,['package.json']);assert.deepEqual(report.hints[0].scripts,['start'])}finally{await rm(d,{recursive:true,force:true})}});
test('多项目登记和服务工作目录边界',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const reg=new Registry(path.join(d,'config','registry.json'));const p=await reg.add({root:d,name:'one'});await assert.rejects(reg.add({root:d}),{status:409});await reg.addService(p.id,{executable:process.execPath,args:['--version'],cwd:d});assert.equal(reg.projects[0].services.length,1);const reg2=new Registry(reg.file);await reg2.load();assert.equal(reg2.projects.length,1)}finally{await rm(d,{recursive:true,force:true})}});

test('项目配置读入后保留内存快照且无需每次读盘',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const file=path.join(d,'registry.json');const r=new Registry(file);await r.add({root:d,name:'cached'});const loaded=new Registry(file);await loaded.load();await rm(file);assert.equal(loaded.projects[0].name,'cached')}finally{await rm(d,{recursive:true,force:true})}});

test('配置保存失败时回滚新增项目',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'config','registry.json'));r.save=async()=>{throw Error('disk unavailable')};await assert.rejects(r.add({root:d,name:'rollback'}),/disk unavailable/);assert.equal(r.projects.length,0)}finally{await rm(d,{recursive:true,force:true})}});
test('配置保存失败时回滚新增服务',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});r.save=async()=>{throw Error('disk unavailable')};await assert.rejects(r.addService(p.id,{executable:process.execPath,args:[]}),/disk unavailable/);assert.equal(p.services.length,0)}finally{await rm(d,{recursive:true,force:true})}});

test('不存在的启动命令应清理占用并记录失败',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-'));
 try{
  const runner=new Runner();const service={id:'missing-command',cwd:d,executable:'a-manage-command-not-found-83472',args:[],port:null};
  await assert.rejects(runner.start(service),/无法启动/);
  if(runner.live.has(service.id))await new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>reject(Error('close event timeout')),3000);
   const cb=e=>{if(e.type==='state'&&e.serviceId===service.id&&e.state==='failed'&&!runner.live.has(service.id)){clearTimeout(timer);runner.subscribers.delete(cb);resolve()}};
   runner.subscribers.add(cb);
  });
  assert.equal(runner.state(service).state,'failed');
 }finally{await rm(d,{recursive:true,force:true})}
});
test('同一服务并发启动只能成功一次',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-'));const runner=new Runner();
 const service={id:'single-instance',cwd:d,executable:process.execPath,args:['-e','setTimeout(()=>{},30000)'],port:null};
 try{
  const results=await Promise.allSettled([runner.start(service),runner.start(service)]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(results.filter(r=>r.status==='rejected'&&r.reason.status===409).length,1);
 }finally{
  const item=runner.live.get(service.id);
  if(item)await runner.stop(service)
  await rm(d,{recursive:true,force:true});
 }
});

test('并发保存使用独立临时文件名且可正常重新读取',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'registry.json'));await r.add({root:d});await Promise.all([r.save(),r.save()]);const copy=new Registry(r.file);await copy.load();assert.equal(copy.projects.length,1)}finally{await rm(d,{recursive:true,force:true})}});

test('并发登记相同目录只成功一次且持久化一致',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'registry.json'));const results=await Promise.allSettled([r.add({root:d,name:'first'}),r.add({root:d,name:'second'})]);assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(results.filter(x=>x.status==='rejected'&&x.reason.status===409).length,1);const loaded=new Registry(r.file);await loaded.load();assert.equal(loaded.projects.length,1)}finally{await rm(d,{recursive:true,force:true})}});
test('并发写入失败不误删后续成功的项目',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));const a=path.join(d,'a'),b=path.join(d,'b');await mkdir(a);await mkdir(b);try{const r=new Registry(path.join(d,'registry.json'));const original=r.save.bind(r);let count=0;r.save=async()=>{if(++count===1)throw Error('first write failed');return original()};const result=await Promise.allSettled([r.add({root:a}),r.add({root:b})]);assert.equal(result.filter(x=>x.status==='rejected').length,1);assert.equal(result.filter(x=>x.status==='fulfilled').length,1);const winner=result[0].status==='fulfilled'?a:b;const {realpath}=await import('node:fs/promises');const canonicalWinner=await realpath(winner);assert.deepEqual(r.projects.map(x=>x.root),[canonicalWinner]);const loaded=new Registry(r.file);await loaded.load();assert.deepEqual(loaded.projects.map(x=>x.root),[canonicalWinner])}finally{await rm(d,{recursive:true,force:true})}});
test('同项目并发新增服务不会发生保存覆盖',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});await Promise.all([r.addService(p.id,{name:'a',executable:process.execPath,args:[]}),r.addService(p.id,{name:'b',executable:process.execPath,args:['--version']})]);await assert.rejects(r.addService(p.id,{name:'duplicate',executable:process.execPath,args:[]}));const loaded=new Registry(r.file);await loaded.load();assert.deepEqual(loaded.projects[0].services.map(x=>x.name).sort(),['a','b'])}finally{await rm(d,{recursive:true,force:true})}});

test('递归识别嵌套 Windows 启动脚本和 Node 子项目',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-discovery-'));
 try{
  const nested=path.join(d,'apps','desktop');await mkdir(nested,{recursive:true});
  await writeFile(path.join(nested,'启动.bat'),'@echo off\n');
  await writeFile(path.join(nested,'package.json'),JSON.stringify({name:'desktop',scripts:{'dev:tauri':'tauri dev'}}));
  
  const result=await suggestServices(d);
  assert.ok(result.suggestions.some(s=>s.source.includes('启动.bat')));
  assert.ok(result.suggestions.some(s=>s.source.includes('package.json')&&s.args.includes('dev:tauri')));
 }finally{await rm(d,{recursive:true,force:true})}
});
test('无监听端口的正常运行进程不被误判为启动失败',async()=>{
 
 const r={state:()=>({state:'running',detectedPort:null})};
 const result=await checkService({id:'no-port',port:null},r);
 assert.equal(result.health,'running-no-port');assert.equal(result.webUrl,null);
});

test('子进程环境变量只允许基础运行变量，不继承其他项目秘密',async()=>{
 
 const result=childEnvironment({PATH:'safe',SystemRoot:'C:\\Windows',A_OTHER_PROJECT_TOKEN:'synthetic-secret',AWS_SECRET_ACCESS_KEY:'synthetic-secret',A_MANAGE_DATA_DIR:'private'});
 assert.equal(result.PATH,[path.dirname(process.execPath),'safe'].join(path.delimiter));assert.equal(result.SystemRoot,'C:\\Windows');
 assert.equal(result.A_OTHER_PROJECT_TOKEN,undefined);assert.equal(result.AWS_SECRET_ACCESS_KEY,undefined);assert.equal(result.A_MANAGE_DATA_DIR,undefined);
});
test('未持有句柄的服务显示 unknown，不冒充 stopped',()=>{
 const runner=new Runner();assert.equal(runner.state({id:'untracked'}).state,'unknown');
});
test('强制停止默认拒绝，不允许误杀其他进程',async()=>{
 const runner=new Runner();const service={id:'force-blocked'};
 await assert.rejects(runner.stop(service,{force:true}),{status:409});
});

test('外部端口可达不代表目标服务健康或归属',async()=>{
 const net=await import('node:net');
 const listener=net.createServer();await new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));
 try{const port=listener.address().port;const runner={state:()=>({state:'running'})};const result=await checkService({id:'external',port},runner);assert.equal(result.port.reachable,true);assert.equal(result.port.ownership,'unverified');assert.equal(result.health,'unknown');assert.equal(result.webUrl,null)}finally{await new Promise(resolve=>listener.close(resolve))}
});

test('编辑服务参数验证失败时不得污染内存配置或磁盘',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-edit-'));
 try{
  const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d,name:'project'});
  const s=await r.addService(p.id,{name:'original',cwd:d,executable:process.execPath,args:['--version'],port:4178});
  await assert.rejects(r.updateService(s.id,{name:'changed',args:[42]}),{status:400});
  assert.equal(s.name,'original');assert.deepEqual(s.args,['--version']);
  const loaded=new Registry(r.file);await loaded.load();assert.equal(loaded.find(s.id).service.name,'original');
 }finally{await rm(d,{recursive:true,force:true})}
});
test('服务编辑可持久化全部启动字段，且拒绝跨项目工作目录',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-edit-'));const other=await mkdtemp(path.join(os.tmpdir(),'am-other-'));
 try{
  const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});
  const s=await r.addService(p.id,{name:'old',cwd:d,executable:process.execPath,args:[]});
  await r.updateService(s.id,{name:'new',cwd:d,executable:'node',args:['server.js'],port:8080});
  const loaded=new Registry(r.file);await loaded.load();assert.deepEqual(loaded.find(s.id).service.args,['server.js']);assert.equal(loaded.find(s.id).service.port,8080);
  await assert.rejects(r.updateService(s.id,{name:'bad',cwd:other}),{status:400});assert.equal(s.name,'new');
 }finally{await rm(d,{recursive:true,force:true});await rm(other,{recursive:true,force:true})}
});
test('服务编辑写盘失败恢复原配置',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-edit-'));
 try{const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});const s=await r.addService(p.id,{executable:'node',args:['a']});
 r.save=async()=>{throw Error('disk error')};await assert.rejects(r.updateService(s.id,{name:'changed',args:['b']}),/disk error/);
 assert.deepEqual(s.args,['a']);assert.notEqual(s.name,'changed');
 }finally{await rm(d,{recursive:true,force:true})}
});

test('当前本机开发模式不启用旧会话门禁',async()=>{
 const {readFile}=await import('node:fs/promises');
 const server=await readFile(new URL('../src/server.js',import.meta.url),'utf8');
 assert.doesNotMatch(server,/sessionOK|x-am-bootstrap/);
});

test('扫描入口仅使用单次目录条目预算，截断后不读超额候选',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-budget-'));
 try{
  for(let i=0;i<12;i++)await writeFile(path.join(d,'launch'+i+'.cmd'),'@echo off');
  
  const r=await suggestServices(d,{maxEntries:3,maxDepth:1});
  assert.equal(r.scanned,3);assert.equal(r.truncated,true);
  assert.ok(r.suggestions.length<=3);
  assert.ok(r.suggestions.every(x=>['preferred-candidate','secondary-candidate'].includes(x.classification)));
 }finally{await rm(d,{recursive:true,force:true})}
});

test('未知状态拒绝重启，且不允许凭空启动未持有进程',async()=>{
 const r=new Runner();const s={id:'unknown-restart'};
 await assert.rejects(r.restart(s),{status:409});
 assert.equal(r.restarting.size,0);
});
test('重启占用锁会阻止并发启动、停止及重复重启',async()=>{
 const r=new Runner();const s={id:'locked',cwd:process.cwd(),executable:process.execPath,args:[]};
 r.restarting.add(s.id);
 await assert.rejects(r.start(s),{status:409});
 await assert.rejects(r.stop(s),{status:409});
 await assert.rejects(r.restart(s),{status:409});
 r.restarting.delete(s.id);
});
test('Windows 安全停止不可用时重启必须失败并释放事务锁',async()=>{
 const r=new Runner();const s={id:'fake-win'};
 const child={pid:123456,once(){},removeListener(){}};
 r.live.set(s.id,{child,state:'running'});
 if(process.platform==='win32')await assert.rejects(r.restart(s),{status:409});
 r.live.delete(s.id);
 assert.equal(r.restarting.size,0);
});

test('跨 stdout 分块的敏感日志不应在未拼接完整行时泄露',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-log-'));
 const runner=new Runner();const s={id:'chunked-secret',cwd:d,executable:process.execPath,args:['-e',"process.stdout.write('token=');setTimeout(()=>{process.stdout.write('syntheticsecret\\n');process.exit(0)},1800)"],port:null};
 try{
  await runner.start(s);
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('process close timeout')),4000);const cb=e=>{if(e.type==='state'&&e.serviceId===s.id&&e.state==='stopped'){clearTimeout(timer);runner.subscribers.delete(cb);resolve()}};runner.subscribers.add(cb);if(runner.state(s).state==='stopped')cb({type:'state',serviceId:s.id,state:'stopped'})});
  const lines=runner.logs(s).map(x=>x.line);
  assert.ok(lines.some(x=>x.includes('token=[REDACTED]')));
  assert.ok(lines.every(x=>!x.includes('syntheticsecret')));
 }finally{const item=runner.live.get(s.id);if(item)await runner.stop(s);await rm(d,{recursive:true,force:true})}
});

test('停止仅允许管理器当前持有的子进程，拒绝外部句柄',async()=>{
 const r=new Runner();await assert.rejects(r.stop({id:'external-process',executable:'node.exe'}),{status:409});
});
test('Windows 命令包装器不能用直接进程退出冒充整个服务树已停止',async()=>{
 if(process.platform!=='win32')return;
 const r=new Runner(),s={id:'wrapper',executable:'cmd.exe'};
 const child={pid:12345,exitCode:null,killed:false,kill(){throw Error('should not kill wrapper')}};
 r.live.set(s.id,{child,state:'running'});
 await assert.rejects(r.stop(s),{status:409});assert.equal(r.live.get(s.id).state,'running');
});

 test('Windows generated batch command preserves spaces and rejects shell operators',async()=>{
 
 const file='E:\\A\\Example Project\\启动.cmd';
 const command=launchCommand({executable:'cmd.exe',args:['/d','/c',file]},'win32');
 assert.deepEqual(command.args,['/d','/s','/c','""'+file+'""']);
 assert.equal(command.windowsVerbatimArguments,true);
 assert.throws(()=>launchCommand({executable:'cmd.exe',args:['/d','/c','bad&command']},'win32'));
 });

test('missing executable rejects start instead of reporting success',async()=>{const runner=new Runner();const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{await assert.rejects(runner.start({id:'missing-exe',cwd:d,executable:path.join(d,'missing-executable'),args:[]}),/无法启动/)}finally{await rm(d,{recursive:true,force:true})}});
test('named native launcher takes priority over development scripts',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{await writeFile(path.join(d,'启动.cmd'),'@echo off');await writeFile(path.join(d,'package.json'),JSON.stringify({scripts:{start:'node app.js','dev:tauri':'tauri dev'}}));const result=await suggestServices(d);assert.equal(result.suggestions[0].source,'启动.cmd');assert.equal(result.suggestions.filter(s=>s.classification==='preferred-candidate').length,1)}finally{await rm(d,{recursive:true,force:true})}});

test('project deregistration removes nested service records without deleting source',async()=>{const d=await mkdtemp(path.join(os.tmpdir(),'am-'));try{const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});await r.addService(p.id,{executable:process.execPath,args:['--version']});await assert.rejects(r.removeProject(p.id,()=>{throw Error('busy')}),/busy/);assert.equal(r.projects.length,1);await r.removeProject(p.id);const loaded=new Registry(r.file);await loaded.load();assert.equal(loaded.projects.length,0);await writeFile(path.join(d,'source-still-exists.txt'),'ok')}finally{await rm(d,{recursive:true,force:true})}});

test('direct Windows batch entry matches scanned wrapper',async()=>{for(const executable of ['npm.cmd','C:\\My Project\\启动.bat']){const args=['run','start'];assert.deepEqual(launchCommand({executable,args},'win32'),launchCommand({executable:'cmd.exe',args:['/d','/c',executable,...args]},'win32'))}});

test('web render uses stored check result and delegates batch wrapping to backend',async()=>{const {readFile}=await import('node:fs/promises');const source=await readFile(new URL('../web/app.js',import.meta.url),'utf8');assert.match(source,/if\(prior\.webUrl\)/);assert.doesNotMatch(source,/if\(result\.webUrl\)/);assert.ok(!source.includes(String.raw`if(/\.(cmd|bat)$/i.test(executable))`))});


test('删除服务及项目同步清理组合引用，写入失败恢复原引用',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-group-'));
 try{const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d});const a=await r.addService(p.id,{executable:'node',args:['a']});const b=await r.addService(p.id,{executable:'node',args:['b']});
 await r.updateWorkspace({categories:[],groups:[{name:'group',services:[a.id,b.id]}],assignments:[{id:p.id,category:null}]});
 const save=r.save;r.save=async()=>{throw Error('disk error')};await assert.rejects(r.removeService(a.id),/disk error/);assert.deepEqual(r.groups[0].services,[a.id,b.id]);r.save=save;
 await r.removeService(a.id);assert.deepEqual(r.groups[0].services,[b.id]);await r.removeProject(p.id);const loaded=new Registry(r.file);await loaded.load();assert.deepEqual(loaded.groups[0].services,[]);
 }finally{await rm(d,{recursive:true,force:true})}
});

test('停止超时释放操作锁但保留未知进程归属',async()=>{
 const r=new Runner();const s={id:'stop-timeout',executable:'node.exe'};const child={pid:12345,exitCode:null,killed:false,kill(){this.killed=true;return true}};r.live.set(s.id,{child,state:'running'});r.waitForClose=async()=>{throw Error('timeout')};if(process.platform==='win32'){await assert.rejects(r.stop(s),/未由当前管理器独占/);assert.equal(child.killed,false)}else{await assert.rejects(r.stop(s),/timeout/);assert.equal(r.state(s).state,'unknown')}assert.equal(r.stopping.has(s.id),false);assert.equal(r.live.get(s.id).child,child);
});


test('历史组合悬空引用拒绝加载且保留原文件',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-invalid-group-'));
 try{const file=path.join(d,'registry.json');const raw=JSON.stringify({schema:1,projects:[],categories:[],groups:[{name:'old',services:['missing']}]});await writeFile(file,raw);const r=new Registry(file);await assert.rejects(r.load(),/组合记录无效/);const {readFile}=await import('node:fs/promises');assert.equal(await readFile(file,'utf8'),raw)}finally{await rm(d,{recursive:true,force:true})}
});


test('direct registry saves persist queued snapshots in order and recover from a failed write',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-'));
 try {
  const file=path.join(d,'registry.json'),r=new Registry(file);
  await r.add({root:d,name:'original'});
  r.projects[0].name='first';const first=r.save();
  r.projects[0].name='second';const second=r.save();
  await Promise.all([first,second]);
  const loaded=new Registry(file);await loaded.load();assert.equal(loaded.projects[0].name,'second');
  const blocked=path.join(d,'not-directory');await writeFile(blocked,'blocker');
  r.file=path.join(blocked,'registry.json');const failed=r.save();
  r.file=file;r.projects[0].name='recovered';const recovered=r.save();
  const result=await Promise.allSettled([failed,recovered]);assert.equal(result[0].status,'rejected');assert.equal(result[1].status,'fulfilled');
  const final=new Registry(file);await final.load();assert.equal(final.projects[0].name,'recovered');
  const {readdir}=await import('node:fs/promises');assert.ok(!(await readdir(d)).some(n=>n.endsWith('.tmp')));
 }finally{await rm(d,{recursive:true,force:true})}
});

test('退役根隔离保留历史登记，拒绝同根/子目录并允许外部同名项目',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-retired-'));
 try{
  const retired=path.join(d,'ecosystem','A.Navigation'),external=path.join(d,'external','A.Navigation'),news=path.join(d,'ecosystem','A.News');
  for(const p of [path.join(retired,'project'),external,news])await mkdir(p,{recursive:true});
  const file=path.join(d,'registry.json'),old=new Registry(file);const former=await old.add({root:retired});
  const oldService=await old.addService(former.id,{executable:process.execPath,args:['--version']});
  const current=await old.add({root:news});const good=await old.addService(current.id,{executable:process.execPath,args:['--version']});
  await old.updateWorkspace({categories:[],groups:[{name:'mixed',services:[oldService.id,good.id]}],assignments:old.projects.map(p=>({id:p.id,category:null}))});
  const reg=new Registry(file,{retiredRoots:[retired]});await reg.load();
  assert.deepEqual(reg.activeProjects.map(p=>p.id),[current.id]);assert.deepEqual(reg.activeGroups[0].services,[good.id]);assert.equal(reg.projects.length,2);
  assert.throws(()=>reg.find(oldService.id),{status:410});await assert.rejects(reg.add({root:path.join(retired,'project')}),{status:410});
  await reg.add({root:external});await reg.updateWorkspace({categories:[],groups:reg.activeGroups,assignments:reg.activeProjects.map(p=>({id:p.id,category:null}))});
  const reopened=new Registry(file,{retiredRoots:[retired]});await reopened.load();assert.equal(reopened.projects.length,3);assert.equal(reopened.activeProjects.length,2);assert.equal(reopened.projects.find(p=>p.id===former.id).services[0].id,oldService.id);
 }finally{await rm(d,{recursive:true,force:true})}
});

test('project progress reads fixed local Markdown only, redacts labeled secret rows, is bounded and read-only',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-progress-'));
 try{
  const r=new Registry(path.join(d,'registry.json'));const p=await r.add({root:d,name:'fixture'});
  assert.equal((await r.projectProgress(p.id)).status,'missing');
  await mkdir(path.join(d,'进度'));
  const file=path.join(d,'进度','当前推进.md');const content='# Phase one\n- delivered real fixture\n- API key=synthetic_secret\n- '+('x'.repeat(15000));
  await writeFile(file,content);
  const result=await r.projectProgress(p.id);
  assert.equal(result.status,'recorded');assert.equal(result.relativePath,'进度/当前推进.md');assert.ok(result.updatedAt);assert.equal(result.truncated,true);
  assert.deepEqual(result.preview,['# Phase one','- delivered real fixture']);
  assert.equal((await import('node:fs/promises')).readFile?await (await import('node:fs/promises')).readFile(file,'utf8'):'',content);
  await assert.rejects(r.projectProgress('../outside'),{status:404});
  const fs=await import('node:fs/promises');const dated=path.join(d,'进度','2026-12-17_actual.md');
  await fs.rename(file,dated);await writeFile(path.join(d,'README.md'),'[最新进度](./进度/2026-12-17_actual.md)');
  const alternateResult=await r.projectProgress(p.id);assert.equal(alternateResult.status,'recorded');assert.equal(alternateResult.relativePath,'进度/2026-12-17_actual.md');
  await writeFile(file,'# conflicting current');assert.equal((await r.projectProgress(p.id)).status,'blocked');
  await writeFile(path.join(d,'README.md'),'[最新进度](../outside.md)');assert.equal((await r.projectProgress(p.id)).status,'blocked');
  await writeFile(path.join(d,'README.md'),'[最新进度](https://example.invalid/progress.md)');assert.equal((await r.projectProgress(p.id)).status,'blocked');
  await rm(path.join(d,'README.md'));
  await rm(path.join(d,'进度'),{recursive:true,force:true});const alternate=path.join(d,'alternate');await mkdir(alternate);await writeFile(path.join(alternate,'当前推进.md'),'# should not read');await (await import('node:fs/promises')).symlink(alternate,path.join(d,'进度'),'junction');
  const blocked=await r.projectProgress(p.id);assert.equal(blocked.status,'blocked');assert.deepEqual(blocked.preview,[]);
 }finally{await rm(d,{recursive:true,force:true})}
});

test('runtime revision is a deterministic digest of formal backend sources, not current UI or registry',async()=>{
 const {runtimeRevision}=await import('../src/shared.js');const projectRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
 const a=await runtimeRevision(projectRoot),b=await runtimeRevision(projectRoot);
 assert.match(a,/^[a-f0-9]{64}$/);assert.equal(a,b);
});

test('project progress overview is bounded and metadata-only; pagination and retired isolation apply',async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-progress-overview-'));
 try{
  const r=new Registry(path.join(d,'registry.json')),a=path.join(d,'A'),b=path.join(d,'B');await mkdir(path.join(a,'进度'),{recursive:true});await mkdir(b);
  const one=await r.add({root:a,name:'first'}),two=await r.add({root:b,name:'second'});
  await writeFile(path.join(a,'进度','当前推进.md'),'# fixture body must not appear in metadata');
  const page=await r.progressOverview({offset:0,limit:1});assert.equal(page.total,2);assert.equal(page.items.length,1);assert.equal(page.items[0].id,one.id);assert.equal(page.items[0].status,'recorded');assert.equal(Object.hasOwn(page.items[0],'preview'),false);assert.ok(page.items[0].updatedAt);
  const second=await r.progressOverview({offset:1,limit:1});assert.equal(second.items[0].id,two.id);assert.equal(second.items[0].status,'missing');
  await assert.rejects(r.progressOverview({offset:-1,limit:20}),{status:400});await assert.rejects(r.progressOverview({offset:0,limit:51}),{status:400});
  r.retiredRoots=[b];assert.equal((await r.progressOverview()).total,1);
 }finally{await rm(d,{recursive:true,force:true})}
});
