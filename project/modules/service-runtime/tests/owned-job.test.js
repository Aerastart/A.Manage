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
 }finally{const child=runner.live.get(service.id)?.child;if(child&&!child.killed)child.kill();await rm(dir,{recursive:true,force:true})}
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
