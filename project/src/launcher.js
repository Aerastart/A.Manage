// Local launcher: reuse a compatible A.Manage HTTP instance without taking ownership.
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import {readFile,realpath} from 'node:fs/promises';
import crypto from 'node:crypto';
const root=path.dirname(fileURLToPath(import.meta.url));
const host='127.0.0.1';
let port=Number(process.env.A_MANAGE_PORT||4178);
if(!Number.isInteger(port)||port<1||port>65535)throw Error('A_MANAGE_PORT 必须为有效端口');
let url='http://'+host+':'+port+'/';
const version=JSON.parse(await readFile(path.join(root,'../package.json'),'utf8')).version;
if(!process.env.A_MANAGE_DATA_DIR)throw Error('启动阶段：缺少 A_MANAGE_DATA_DIR，请使用正式 CMD 入口');
const data=await realpath(process.env.A_MANAGE_DATA_DIR);
const dataIdentity=crypto.createHash('sha256').update(process.platform==='win32'?data.toLowerCase():data).digest('hex');
const occupied=(port)=>new Promise(resolve=>{
 const socket=net.connect({host,port});
 socket.setTimeout(400);
 socket.once('connect',()=>{socket.destroy();resolve(true)});
 socket.once('error',()=>resolve(false));
 socket.once('timeout',()=>{socket.destroy();resolve(true)});
});
function openBrowser(){
 if(process.platform==='win32'){
  const address=url;
  const browser=spawn('powershell.exe',['-NoProfile','-NonInteractive','-Command',"Start-Process '"+address+"'"],{stdio:'ignore',windowsHide:true});
  browser.once('error',e=>console.warn('浏览器未自动打开，请手动打开本机地址。('+e.message+')'));
  browser.once('exit',code=>{if(code!==0)console.warn('默认浏览器打开失败，请使用本机地址。')});
  console.log('本机访问地址：'+address);
  browser.unref();
 }else console.log('请在浏览器打开：'+url);
}
const health=(candidate)=>new Promise(resolve=>{
 const req=http.get('http://'+host+':'+candidate+'/healthz',{timeout:1200},res=>{
  let body='';res.setEncoding('utf8');
  res.on('data',chunk=>{body+=chunk;if(body.length>4096){req.destroy();resolve(null)}});
  res.on('error',()=>resolve(null));
  res.on('end',()=>{try{const info=JSON.parse(body);resolve(res.statusCode===200&&info.application==='A.Manage'&&info.mode==='local-development'&&info.status==='ok'?info:null)}catch{resolve(null)}});
 });
 req.on('error',()=>resolve(null));req.on('timeout',()=>{req.destroy();resolve(null)});
});
const compatible=info=>info?.version===version&&info?.dataIdentity===dataIdentity;
const existing=async()=>compatible(await health(port));
const requestedPort=port;
const candidates=[requestedPort,...Array.from({length:100},(_,i)=>4101+i).filter(n=>n!==requestedPort)];
const results=[];
console.log('正在检查本机 A.Manage 实例及可用端口…');
for(let i=0;i<candidates.length;i+=16){
 const chunk=await Promise.all(candidates.slice(i,i+16).map(async candidate=>{
  const busy=await occupied(candidate);return {candidate,busy,info:busy?await health(candidate):null};
 }));
 results.push(...chunk);
 if(chunk.some(x=>compatible(x.info)))break;
}
const match=results.find(x=>compatible(x.info));
if(match)port=match.candidate;
else{
 const uncertain=results.find(x=>x.info&&(!x.info.dataIdentity||x.info.dataIdentity===dataIdentity));
 if(uncertain)throw Error('发现旧版或不兼容 A.Manage 实例，端口 '+uncertain.candidate+'。请先核对原窗口，不会启动第二个实例或结束进程。');
 const free=results.find(x=>!x.busy);
 if(!free)throw Error('A.Manage 无可用端口');
 port=free.candidate;
 if(port!==requestedPort)console.warn('原端口 '+requestedPort+' 不可用，改用 '+port);
}
url='http://'+host+':'+port+'/';
if(await occupied(port)){
 if(await existing()){
  console.log('A.Manage 已运行，直接打开现有页面。');
  openBrowser();
 }else{
  console.error('端口 '+port+' 已被占用，但未确认是当前 A.Manage 服务。请正常关闭原启动窗口后重试。不会结束其他进程。');
  process.exitCode=1;
 }
}else{
const child=spawn(process.execPath,[path.join(root,'server.js')],{cwd:path.dirname(root),stdio:['inherit','inherit','inherit','ipc'],windowsHide:false,env:{...process.env,A_MANAGE_HOST:host,A_MANAGE_PORT:String(port)}});
let closed=false;
child.once('error',e=>{closed=true;console.error('A.Manage 启动失败:',e.message);process.exitCode=1});
child.once('exit',(code,signal)=>{closed=true;process.exitCode=code??1;if(code!==0)console.error('Web 服务退出：'+String(code??signal))});
const ready=await new Promise(resolve=>{
 const timer=setTimeout(()=>finish(false),20000);
 function finish(value){clearTimeout(timer);child.off('message',onMessage);child.off('exit',onExit);child.off('error',onExit);resolve(value)}
 function onMessage(message){if(message?.type==='am-ready'&&message.port===port)finish(true)}
 function onExit(){finish(false)}
 child.on('message',onMessage);child.once('exit',onExit);child.once('error',onExit);
});
if(child.connected)child.disconnect();
if(ready&&!closed&&await existing()){
 console.log('A.Manage 已就绪：'+url);
 openBrowser();
}else if(!closed){
 console.error('Web 就绪或 HTTP 健康验证失败，已终止本次启动，避免后台遗留进程。');
 child.kill();
 process.exitCode=1;
}
}
