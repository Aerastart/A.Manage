import {promises as fs} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
const DAYS=7*24*60*60*1000,LIMIT=500,MAX_BYTES=256*1024;
const ACTIONS=new Set(['start','stop','restart','release']);
const OUTCOMES=new Set(['accepted','stopped','running','failed','rejected']);
const ID=/^[a-f0-9-]{36}$/i,REV=/^[a-f0-9]{64}$/;
function extract(row){
 if(!row||!ID.test(row.operationId)||!ID.test(row.serviceId)||!ID.test(row.projectId)||!ACTIONS.has(row.action)||!OUTCOMES.has(row.outcome)||typeof row.ok!=='boolean'||!REV.test(row.runtimeRevision)||!Number.isFinite(Date.parse(row.at)))throw Error('invalid audit metadata');
 return {operationId:row.operationId,projectId:row.projectId,serviceId:row.serviceId,action:row.action,outcome:row.outcome,ok:row.ok,runtimeRevision:row.runtimeRevision,at:row.at};
}
export class OperationAudit{
 constructor(data,{now=()=>Date.now()}={}){this.file=path.join(data,'operation-audit.json');this.now=now;this.rows=[];this.available=true;this.queue=Promise.resolve()}
 trim(rows){const threshold=this.now()-DAYS;return rows.filter(r=>Date.parse(r.at)>=threshold).slice(-LIMIT)}
 async writeRows(next){
  const payload=JSON.stringify({schema:1,rows:next});if(Buffer.byteLength(payload)>MAX_BYTES)throw Error('audit cap');
  try{const stat=await fs.lstat(this.file);if(!stat.isFile()||stat.isSymbolicLink())throw Error('unsafe audit file')}catch(e){if(e.code!=='ENOENT')throw e}
  let tmp=path.join(path.dirname(this.file),'.operation-audit-'+randomUUID()+'.tmp');
  try{
   const file=await fs.open(tmp,'wx',0o600);try{await file.writeFile(payload,'utf8');await file.sync()}finally{await file.close()}
   for(let i=0;;i++){try{await fs.rename(tmp,this.file);break}catch(e){if(process.platform!=='win32'||!['EPERM','EBUSY','EACCES'].includes(e.code)||i>=3)throw e;await new Promise(r=>setTimeout(r,15*(2**i)))}}
   tmp=undefined;
  }finally{if(tmp)await fs.rm(tmp,{force:true}).catch(()=>{})}
 }
 async load(){
  try{
   const stat=await fs.lstat(this.file);
   if(!stat.isFile()||stat.isSymbolicLink()||stat.size>MAX_BYTES)throw Error('unsafe audit storage');
   const raw=JSON.parse(await fs.readFile(this.file,'utf8'));
   if(raw.schema!==1||!Array.isArray(raw.rows)||raw.rows.length>LIMIT||raw.rows.some(r=>Object.keys(r).sort().join(',')!=='action,at,ok,operationId,outcome,projectId,runtimeRevision,serviceId'))throw Error('invalid audit storage');
   this.rows=this.trim(raw.rows.map(extract));if(this.rows.length!==raw.rows.length)await this.writeRows(this.rows);
  }catch(e){if(e.code!=='ENOENT')this.available=false}
 }
 snapshot(){return {available:this.available,scope:'lifecycle metadata only; no stdout, arguments, passwords or error text',retentionDays:7,limit:LIMIT,rows:[...this.trim(this.rows)].reverse()}}
 record(input){
  const task=this.queue.then(async()=>{
   if(!this.available)return false;
   try{
    const row=extract({...input,at:new Date(this.now()).toISOString()});
    if(this.rows.some(r=>r.operationId===row.operationId))return true;
    const next=this.trim([...this.rows,row]);await this.writeRows(next);this.rows=next;return true;
   }catch{this.available=false;return false}

  });
  this.queue=task.catch(()=>{});return task;
 }
}
