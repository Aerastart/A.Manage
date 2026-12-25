// Independent Windows-owned Job supervisor; no project code executes before native Job assignment.
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const [name,payload]=process.argv.slice(2);
if(!/^Local\\AManage-[0-9a-f]{32}$/.test(name||'')||!/^[A-Za-z0-9+/]+={0,2}$/.test(payload||'')){process.exitCode=2}else{
 const script=fileURLToPath(new URL('./win-job.ps1',import.meta.url));
 const child=spawn('powershell.exe',['-NoProfile','-NonInteractive','-File',script,'-Mode','launch','-Name',name,'-Payload',payload],{windowsHide:true,shell:false,stdio:['ignore','pipe','pipe']});
 function relay(source,target){
  let alive=true;target.on('error',()=>{alive=false});
  source.on('data',b=>{if(alive&&!target.writableNeedDrain)try{target.write(b)}catch{alive=false}});
 }
 relay(child.stdout,process.stdout);relay(child.stderr,process.stderr);
 let control='';
 process.stdin.setEncoding('utf8');
 process.stdin.on('data',chunk=>{control+=chunk;if(control.length>256){control='';return}const n=control.indexOf('\n');if(n<0)return;
  const command=control.slice(0,n).trim();control=control.slice(n+1);
  if(command==='STOP '+name&&!child.killed)child.kill();
 });
 // EOF means the management process closed. It is never a stop command.
 process.stdin.on('error',()=>{});
 child.on('error',()=>{process.exitCode=1;process.stdin.pause()});
 child.on('close',code=>{process.exitCode=Number.isInteger(code)?code:1;process.stdin.pause()});

 // Parent closure is not an instruction to stop; the detached supervisor continues
 // draining its child streams until their Job completes. Explicit stop targets this
 // actual child handle; Windows closes the supervisor's process containment handles.
}
