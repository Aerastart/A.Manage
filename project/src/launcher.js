// Windows-first lightweight launcher. No third-party dependencies or background service.
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import http from 'node:http';
const root=path.dirname(fileURLToPath(import.meta.url));
const host='127.0.0.1';
const port=Number(process.env.A_MANAGE_PORT||4178);
if(!Number.isInteger(port)||port<1||port>65535)throw Error('A_MANAGE_PORT 必须为有效端口');
const url='http://'+host+':'+port+'/';
const child=spawn(process.execPath,[path.join(root,'server.js')],{cwd:path.dirname(root),stdio:'inherit',windowsHide:false,env:{...process.env,A_MANAGE_HOST:host}});
let closed=false;
child.on('error',e=>{closed=true;console.error('A.Manage 启动失败:',e.message);process.exitCode=1});
child.on('exit',code=>{closed=true;process.exitCode=code??1});
const probe=()=>new Promise(resolve=>{
 const req=http.get(url+'healthz',{timeout:400},res=>{res.resume();resolve(res.statusCode===200)});
 req.once('error',()=>resolve(false));req.once('timeout',()=>{req.destroy();resolve(false)});
});
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let ready=false;
for(let attempt=0;attempt<30&&!closed;attempt++){
 if(await probe()){ready=true;break}
 await sleep(150);
}
if(ready){
 console.log('A.Manage 已就绪：'+url);
 if(process.platform==='win32'){
  const browser=spawn('explorer.exe',[url],{stdio:'ignore',windowsHide:true});
  browser.once('error',e=>console.warn('浏览器未自动打开，请手动访问 '+url+' ('+e.message+')'));
  browser.unref();
 }else console.log('请在浏览器打开：'+url);
}else if(!closed)console.warn('等待 Web 就绪超时，请检查控制台错误或端口占用');
