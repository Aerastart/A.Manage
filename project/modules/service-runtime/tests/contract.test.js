import test from 'node:test';
import assert from 'node:assert/strict';
import {Registry} from '../../project-registry/service.js';
import * as runtime from '../service.js';
test('registry and runtime expose the unique formal APIs',()=>{
 assert.equal(typeof Registry,'function');
 for(const key of ['childEnvironment','serviceCommandKey','launchCommand','Runner','portBusy','checkService','projectPortRelease'])assert.equal(typeof runtime[key],'function',key);
 assert.equal(new runtime.Runner().state({id:'never-started'}).state,'unknown');
});
