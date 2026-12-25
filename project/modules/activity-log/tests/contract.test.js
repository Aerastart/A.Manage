import test from 'node:test';
import assert from 'node:assert/strict';
import {createActivityLog} from '../ui/activity.js';
test('activity log caps records and preserves text-only filtering',async()=>{
 const nodes={'#output':{},'#activitySearch':{value:''},'#activityErrors':{checked:false}};
 const {log}=createActivityLog(k=>nodes[k]);for(let i=0;i<205;i++)log('entry '+i);
 log('错误 fixture');await new Promise(r=>setTimeout(r,140));
 assert.ok(nodes['#output'].textContent.includes('错误 fixture'));
 assert.ok(!nodes['#output'].textContent.split('\n\n').includes('entry 0'));
 assert.equal(nodes['#output'].textContent.split('\n\n').length,200);
 nodes['#activityErrors'].checked=true;nodes['#activityErrors'].onchange();
 assert.equal(nodes['#output'].textContent,'错误 fixture');
 nodes['#activitySearch'].value='not found';nodes['#activitySearch'].oninput();assert.equal(nodes['#output'].textContent,'暂无匹配记录');
});
