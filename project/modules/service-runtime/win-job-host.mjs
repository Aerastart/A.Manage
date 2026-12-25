// Independent Windows-owned Job supervisor, with trusted host and complete-line relay.
import {spawn} from 'node:child_process';
import {StringDecoder} from 'node:string_decoder';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
export function relayCompleteLines(source,target){
  let alive=true,discard=false,buffer='';const decoder=new StringDecoder('utf8');
  target.on('error',()=>{alive=false});
  source.on('data',b=>{
   const str=decoder.write(b);let start=0;
   for(let i=0;i<str.length;i++){
    if(str[i]!=='\n')continue;
    if(!discard){const line=buffer+str.slice(start,i)+'\n';if(line.length<=65536&&alive&&!target.writableNeedDrain)try{target.write(line)}catch{alive=false}}
    buffer='';discard=false;start=i+1;
   }
   if(!discard){const tail=str.slice(start);if(buffer.length+tail.length>65536){discard=true;buffer=''}else buffer+=tail}
  });
  // Deliberately drop partial terminal line. Keep draining even if UI pipe dead.
 }

if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
const [name,payload]=process.argv.slice(2);
if(!/^Local\\AManage-[0-9a-f]{32}$/.test(name||'')||!/^[A-Za-z0-9+/]+={0,2}$/.test(payload||'')){process.exitCode=2}else{
 const script=fileURLToPath(new URL('./win-job.ps1',import.meta.url));
 const systemPowerShell=path.join(process.env.SystemRoot||'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
 const child=spawn(systemPowerShell,['-NoProfile','-NonInteractive','-File',script,'-Mode','launch','-Name',name,'-Payload',payload],{cwd:path.dirname(script),windowsHide:true,shell:false,stdio:['ignore','pipe','pipe']});
 relayCompleteLines(child.stdout,process.stdout);relayCompleteLines(child.stderr,process.stderr);
 let control='';
 process.stdin.setEncoding('utf8');
 process.stdin.on('data',chunk=>{control+=chunk;if(control.length>256){control='';return}const n=control.indexOf('\n');if(n<0)return;
  const command=control.slice(0,n).trim();control=control.slice(n+1);
  if(command==='STOP '+name&&!child.killed)child.kill();
 });
 process.stdin.on('error',()=>{});
 child.on('error',()=>{process.exitCode=1;process.stdin.pause()});
 child.on('close',code=>{process.exitCode=Number.isInteger(code)?code:1;process.stdin.pause()});
 // EOF is never user stop; detached supervisor keeps Job alive and drains output.
}

}
