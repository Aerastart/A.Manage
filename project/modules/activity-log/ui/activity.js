export function createActivityLog($){
const output=$('#output');let logQueue=[];let logTimer=null;let activityEntries=[];
const log=x=>{logQueue.push(typeof x==='string'?x:JSON.stringify(x,null,2));if(logQueue.length>200)logQueue.shift();if(logTimer===null)logTimer=setTimeout(()=>{logTimer=null;activityEntries=[...logQueue.reverse(),...activityEntries].slice(0,200);logQueue=[];renderActivity()},100)};
function renderActivity(){const term=$('#activitySearch').value.trim().toLocaleLowerCase();const errors=$('#activityErrors').checked;const rows=activityEntries.filter(x=>(!term||x.toLocaleLowerCase().includes(term))&&(!errors||/错误|失败|error|failed/i.test(x)));output.textContent=rows.join('\n\n')||'暂无匹配记录'}
$('#activitySearch').oninput=renderActivity;$('#activityErrors').onchange=renderActivity;
return {log};
}
