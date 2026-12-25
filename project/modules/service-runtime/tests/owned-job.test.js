import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {Runner,checkService,portBusy} from '../service.js';
test('Windows owned wrapper Job validates descendant HTTP and stops only that Job',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-job-'));
 const socket=net.createServer();await new Promise((resolve,reject)=>{socket.once('error',reject);socket.listen(0,'127.0.0.1',resolve)});const port=socket.address().port;await new Promise(resolve=>socket.close(resolve));
 const js=path.join(dir,'child.cjs'),cmd=path.join(dir,'start.cmd');
 await writeFile(js,'require("node:http").createServer((req,res)=>res.end("fixture")).listen('+port+',"127.0.0.1",()=>console.log("port: '+port+'"));');
 await writeFile(cmd,'@echo off\r\n"'+process.execPath+'" "'+js+'"\r\n');
 const runner=new Runner(),service={id:'wrapped-fixture',cwd:dir,executable:'cmd.exe',args:['/d','/c',cmd],port};
 try{
  try{await runner.start(service)}catch(e){console.log(runner.logs(service));throw e}assert.equal(runner.state(service).ownership,'current-job');
  let health;for(let i=0;i<12;i++){health=await checkService(service,runner);if(health.webUrl)break;await new Promise(r=>setTimeout(r,200))}
  assert.equal(health.webUrl,'http://127.0.0.1:'+port+'/');assert.equal(health.port.ownership,'verified-job');
  const other=new Runner();assert.equal(other.state(service).ownership,undefined);await assert.rejects(other.start(service),{status:409});await assert.rejects(other.stop(service),{status:409});
  assert.equal((await runner.stop(service)).state,'stopped');assert.equal(await portBusy(port),false);
 }finally{if(runner.live.has(service.id))await runner.stop(service);await rm(dir,{recursive:true,force:true})}
});

import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {fileURLToPath} from 'node:url';
test('manager exit does not mean user stopped owned Job; new manager cannot adopt',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-job-exit-'));
 const socket=net.createServer();await new Promise((resolve,reject)=>{socket.once('error',reject);socket.listen(0,'127.0.0.1',resolve)});const port=socket.address().port;await new Promise(resolve=>socket.close(resolve));
 const js=path.join(dir,'child.cjs'),cmd=path.join(dir,'start.cmd'),manager=path.join(dir,'manager.mjs');
 await writeFile(js,'const s=require("node:http").createServer((req,res)=>res.end("fixture"));s.listen('+port+',"127.0.0.1");const log=setInterval(()=>console.log("synthetic heartbeat"),100);setTimeout(()=>{clearInterval(log);s.close()},15000);');
 await writeFile(cmd,'@echo off\r\n"'+process.execPath+'" "'+js+'"\r\n');
 const service={id:'exit-fixture',cwd:dir,executable:'cmd.exe',args:['/d','/c',cmd],port,expectedPorts:[port]};
 const mod=pathToFileURL(fileURLToPath(new URL('../service.js',import.meta.url))).href;
 await writeFile(manager,'import {Runner,checkService} from '+JSON.stringify(mod)+';const r=new Runner(),s='+JSON.stringify(service)+'; await r.start(s);for(let i=0;i<10;i++){if((await checkService(s,r)).webUrl){process.stdout.write("owned-ready\\n",()=>process.exit(0))}await new Promise(v=>setTimeout(v,100))}process.exit(2);');
 try{
  const child=spawnSync(process.execPath,[manager],{encoding:'utf8',timeout:20000,windowsHide:true});assert.equal(child.status,0,child.stderr);assert.match(child.stdout,/owned-ready/);
  const other=new Runner();assert.equal(await portBusy(port),true);assert.equal(other.state(service).state,'unknown');await assert.rejects(other.stop(service),{status:409});await assert.rejects(other.start(service),{status:409});
  // Synthetic service exits itself, not killed by a guessed PID or the new manager.
  for(let i=0;i<80&&await portBusy(port);i++)await new Promise(r=>setTimeout(r,250));
  assert.equal(await portBusy(port),false);
 }finally{for(let i=0;i<80&&await portBusy(port);i++)await new Promise(r=>setTimeout(r,250));await rm(dir,{recursive:true,force:true,maxRetries:20,retryDelay:200})}
});
test('declared secondary port blocks launch when an external listener is present',async()=>{
 const socket=net.createServer();await new Promise((resolve,reject)=>{socket.once('error',reject);socket.listen(0,'127.0.0.1',resolve)});const port=socket.address().port;
 try{const runner=new Runner(),s={id:'occupied-secondary',cwd:process.cwd(),executable:process.execPath,args:['-e','throw new Error("must not start")'],port:null,expectedPorts:[port]};await assert.rejects(runner.start(s),{status:409});assert.equal(runner.live.size,0)}finally{await new Promise(resolve=>socket.close(resolve))}
});

import {EventEmitter} from 'node:events';
import {copyFile} from 'node:fs/promises';
import {relayCompleteLines} from '../win-job-host.mjs';
test('relay drops only whole rows during backpressure and never emits trailing partial secret',()=>{
 const source=new EventEmitter(),target=new EventEmitter(),rows=[];target.writableNeedDrain=false;target.write=v=>rows.push(v);
 relayCompleteLines(source,target);
 source.emit('data',Buffer.from('token='));
 target.writableNeedDrain=true;source.emit('data',Buffer.from('synthetic-secret\n'));
 source.emit('data',Buffer.from('apikey='));
 target.writableNeedDrain=false;source.emit('data',Buffer.from('second-secret\nok\n'));
 source.emit('data',Buffer.from('X'.repeat(70000)));source.emit('data',Buffer.from('hidden-tail\nnext\nunfinished-token=secret'));
 assert.deepEqual(rows,['apikey=second-secret\n','ok\n','next\n']);
 assert.ok(rows.every(v=>!v.includes('synthetic-secret')&&!v.includes('hidden-tail')&&!v.includes('unfinished-token')));
});
test('Windows direct executable uses trusted Job host; same service cannot relaunch pre-listen or portless',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-trusted-job-'));
 // A same-name project executable must not intercept the trusted PowerShell host.
 await copyFile(process.execPath,path.join(dir,'powershell.exe'));
 const service={id:'direct-portless-fixture',cwd:dir,executable:process.execPath,args:['-e','setTimeout(()=>{},12000)'],port:null};
 const runner=new Runner();
 try{
  await runner.start(service);assert.equal(runner.state(service).ownership,'current-job');
  const other=new Runner();await assert.rejects(other.start(service),{status:409});await assert.rejects(other.stop(service),{status:409});
  assert.equal((await runner.stop(service)).state,'stopped');
  await other.start(service);assert.equal(other.state(service).ownership,'current-job');await other.stop(service);
 }finally{if(runner.live.has(service.id))await runner.stop(service);await rm(dir,{recursive:true,force:true,maxRetries:8,retryDelay:200})}
});
test('Windows manager exits before any port is bound; duplicate service remains blocked until old Job empties',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-prelisten-exit-'));const manager=path.join(dir,'manager.mjs');
 const service={id:'prelisten-exit-fixture',cwd:dir,executable:process.execPath,args:['-e','setTimeout(()=>{},9000)'],port:null};
 const mod=pathToFileURL(fileURLToPath(new URL('../service.js',import.meta.url))).href;
 await writeFile(manager,'import {Runner} from '+JSON.stringify(mod)+';const r=new Runner();await r.start('+JSON.stringify(service)+');process.exit(0)');
 try{const child=spawnSync(process.execPath,[manager],{encoding:'utf8',timeout:20000,windowsHide:true});assert.equal(child.status,0,child.stderr);const other=new Runner();await assert.rejects(other.start(service),{status:409});await assert.rejects(other.stop(service),{status:409})}
 finally{await new Promise(r=>setTimeout(r,9500));await rm(dir,{recursive:true,force:true,maxRetries:8,retryDelay:200})}
});

test('Windows timed-out launch cancels and confirms cleanup before same service can run',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'manage-job-timeout-'));
 const service={id:'cancel-fixture',cwd:dir,executable:process.execPath,args:['-e','setTimeout(()=>{},12000)'],port:null};
 const impatient=new Runner({startupTimeoutMs:1}),normal=new Runner();
 try{
  await assert.rejects(impatient.start(service),/取消且已核验清空/);
  assert.equal(impatient.live.has(service.id),false);
  await normal.start(service);assert.equal(normal.state(service).ownership,'current-job');await normal.stop(service);
 }finally{if(normal.live.has(service.id))await normal.stop(service);await rm(dir,{recursive:true,force:true,maxRetries:8,retryDelay:200})}
});

test('actual multiport readiness distinguishes primary HTTP from missing and foreign secondary listener',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const d=await mkdtemp(path.join(os.tmpdir(),'am-expected-port-'));const runner=new Runner();
 async function reserve(){const sk=net.createServer();await new Promise((ok,no)=>{sk.once('error',no);sk.listen(0,'127.0.0.1',ok)});const p=sk.address().port;return {sk,p}}
 const a=await reserve(),b=await reserve();await Promise.all([a,b].map(({sk})=>new Promise(ok=>sk.close(ok))));
 const s={id:'multiport-health-real-fixture',cwd:d,executable:process.execPath,args:['-e','require("node:http").createServer((q,r)=>r.end("fixture")).listen('+a.p+',"127.0.0.1")'],port:a.p,expectedPorts:[a.p,b.p]};let foreign=null;
 try{await runner.start(s);let check;for(let i=0;i<15;i++){check=await checkService(s,runner);if(check.webUrl)break;await new Promise(r=>setTimeout(r,100))}
  assert.equal(check.health,'partial');assert.equal(check.expectedPortChecks[0].http,'verified');assert.equal(check.expectedPortChecks[1].reachable,false);
  foreign=net.createServer();await new Promise((ok,no)=>{foreign.once('error',no);foreign.listen(b.p,'127.0.0.1',ok)});
  check=await checkService(s,runner);assert.equal(check.health,'partial');assert.equal(check.expectedPortChecks[1].reachable,true);assert.equal(check.expectedPortChecks[1].ownership,'unverified');
  await new Promise(ok=>foreign.close(ok));foreign=null;await runner.stop(s);
  s.args=['-e','const h=require("node:http");h.createServer((q,r)=>r.end("fixture")).listen('+a.p+',"127.0.0.1");h.createServer((q,r)=>r.end("secondary")).listen('+b.p+',"127.0.0.1")'];
  await runner.start(s);for(let i=0;i<15;i++){check=await checkService(s,runner);if(check.health==='healthy')break;await new Promise(r=>setTimeout(r,100))}
  assert.equal(check.health,'healthy');assert.deepEqual(check.expectedPortChecks.map(x=>x.ownership),['verified-job','verified-job']);assert.equal(check.expectedPortChecks[1].http,'not-verified');
 }finally{if(foreign)await new Promise(ok=>foreign.close(ok));if(runner.live.has(s.id))await runner.stop(s);await rm(d,{recursive:true,force:true})}
});
