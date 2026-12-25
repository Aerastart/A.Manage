import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {Runner,parseWindowsListeners,portBusy,checkService} from '../service.js';
test('Windows listener parser handles both families and excludes peer connections',()=>{
 const rows=parseWindowsListeners('  TCP  0.0.0.0:4178  0.0.0.0:0  LISTENING  123\r\n  TCP [::1]:4184 [::]:0 LISTENING 456\r\n  TCP [::]:4185 [::]:0 LISTENING 789\r\n  TCP 127.0.0.1:4178 127.0.0.1:54000 ESTABLISHED 123');
 assert.deepEqual(rows,[{address:'0.0.0.0',port:4178,pid:123},{address:'[::1]',port:4184,pid:456},{address:'[::]',port:4185,pid:789}]);
});
test('IPv6 external listener is busy but never promoted to a verified project URL',async()=>{
 const s=net.createServer();await new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'::1',resolve)});
 try{const port=s.address().port;assert.equal(await portBusy(port),true);const result=await checkService({id:'external6',port},{state:()=>({state:'running'})});assert.equal(result.port.reachable,true);assert.equal(result.webUrl,null);assert.equal(result.port.ownership,'unverified')}finally{await new Promise(resolve=>s.close(resolve))}
});
test('owned Windows IPv6 service gets an actual bracketed HTTP URL and verified release',{skip:process.platform!=='win32',timeout:30000},async()=>{
 const socket=net.createServer();await new Promise((resolve,reject)=>{socket.once('error',reject);socket.listen(0,'::1',resolve)});
 const port=socket.address().port;await new Promise(resolve=>socket.close(resolve));
 const runner=new Runner();const service={id:'ipv6-contract',cwd:process.cwd(),executable:process.execPath,args:['-e',`require("node:http").createServer((req,res)=>{if(req.method==="HEAD"){res.statusCode=405;res.end()}else res.end("fixture")}).listen(${port},"::1",()=>console.log("port: ${port}"))`],port};
 try{
  await runner.start(service);let result;
  for(let i=0;i<20;i++){result=await checkService(service,runner);if(result.webUrl)break;await new Promise(resolve=>setTimeout(resolve,150))}
  assert.equal(result.webUrl,`http://[::1]:${port}/`);assert.equal(result.port.ownership,'verified-direct');
  assert.equal((await runner.stop(service)).state,'stopped');assert.equal(await portBusy(port),false);
 }finally{const child=runner.live.get(service.id)?.child;if(child&&!child.killed)child.kill()}
});
