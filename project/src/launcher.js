// Lightweight local launcher: refuse occupied ports; never attach to another process.
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
const root=path.dirname(fileURLToPath(import.meta.url));
const host='127.0.0.1';
const port=Number(process.env.A_MANAGE_PORT||4178);
if(!Number.isInteger(port)||port<1||port>65535)throw Error('A_MANAGE_PORT 必须为有效端口');
const url='http://'+host+':'+port+'/';
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const occupied=()=>new Promise(resolve=>{
 const socket=net.connect({host,port});
 socket.setTimeout(400);
 socket.once('connect',()=>{socket.destroy();resolve(true)});
 socket.once('error',()=>resolve(false));
 socket.once('timeout',()=>{socket.destroy();resolve(true)});
});
if(await occupied()){
 console.error('A.Manage 未启动：端口 '+port+' 已被占用。请关闭占用程序或设置 A_MANAGE_PORT。不会接管现有服务。');
 process.exit(1);
}
const launchProof=crypto.randomBytes(32).toString('hex');
const accessKey=crypto.randomBytes(32).toString('hex');
const child=spawn(process.execPath,[path.join(root,'server.js')],{cwd:path.dirname(root),stdio:'inherit',windowsHide:false,env:{...process.env,A_MANAGE_HOST:host,A_MANAGE_LAUNCH_PROOF:launchProof,A_MANAGE_ACCESS_KEY:accessKey}});
let closed=false;
child.once('error',e=>{closed=true;console.error('A.Manage 启动失败:',e.message);process.exitCode=1});
child.once('exit',code=>{closed=true;process.exitCode=code??1});
const probe=()=>new Promise(resolve=>{
 const req=http.get(url+'healthz',{timeout:400,headers:{'x-a-manage-launch-check':launchProof}},res=>{res.resume();resolve(res.statusCode===200&&res.headers['x-a-manage-launch-proof']===launchProof)});
 req.once('error',()=>resolve(false));req.once('timeout',()=>{req.destroy();resolve(false)});
});
let ready=false;
for(let attempt=0;attempt<30&&!closed;attempt++){
 if(await probe()){ready=true;break}
 await sleep(150);
}
if(ready&&!closed){
 console.log('A.Manage 已就绪：'+url);
 if(process.platform==='win32'){
  const browser=spawn('explorer.exe',[url+'#access='+accessKey],{stdio:'ignore',windowsHide:true});
  browser.once('error',e=>console.warn('浏览器未自动打开，请从启动器再次打开，不要使用无凭证的普通地址。('+e.message+')'));
  browser.unref();
 }else console.log('请在浏览器打开：'+url+'#access='+accessKey);
}else if(!closed){
 console.error('等待 Web 就绪超时，已终止本次启动，避免后台遗留进程。');
 child.kill();
 process.exitCode=1;
}
