import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createCodeScan} from '../service.js';
import {rootPath} from '../../../src/shared.js';
import {serviceCommandKey} from '../../service-runtime/service.js';
test('root launch candidates reserve declared or uniquely inferred ports, and Python console declaration stays blocked',async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-discovery-'));
 try{
  await mkdir(path.join(dir,'project'));
  await writeFile(path.join(dir,'启动网站.cmd'),'@echo off\r\nnode scripts/local-start.mjs\r\n');
  await writeFile(path.join(dir,'project','package.json'),JSON.stringify({name:'fixture',scripts:{dev:'next dev --port 3302',start:'next start --port 3302'}}));
  await writeFile(path.join(dir,'project','pyproject.toml'),'[project.scripts]\nfixture = "fixture.cli:main"\nfixture-serve = "fixture.http:main"\n[tool.foo]\nbar = 1\n');
  const scan=createCodeScan({rootPath,serviceCommandKey});
  let r=await scan.suggestServices(dir),root=r.suggestions.find(x=>x.source==='启动网站.cmd'),python=r.suggestions.find(x=>x.executable==='fixture-serve');
  assert.deepEqual(root.expectedPorts,[3302]);assert.equal(root.port,3302);assert.equal(python.available,false);
  await writeFile(path.join(dir,'启动网站.cmd'),'@echo off\r\necho http://127.0.0.1:3102\r\necho http://127.0.0.1:3103\r\n');
  r=await createCodeScan({rootPath,serviceCommandKey}).suggestServices(dir);root=r.suggestions.find(x=>x.source==='启动网站.cmd');assert.deepEqual(root.expectedPorts,[3102,3103]);
  await writeFile(path.join(dir,'启动网站.cmd'),'@echo off\r\necho http://127.0.0.1:3200\r\n');
  r=await createCodeScan({rootPath,serviceCommandKey}).suggestServices(dir);root=r.suggestions.find(x=>x.source==='启动网站.cmd');assert.equal(root.available,false);
 }finally{await rm(dir,{recursive:true,force:true})}
});
