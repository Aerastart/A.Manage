import test from 'node:test';
import assert from 'node:assert/strict';
import * as legacy from '../../../src/core.js';
import {Registry} from '../../project-registry/service.js';
import * as runtime from '../service.js';
test('registry and runtime keep the original exported class and function identities',()=>{
 assert.equal(legacy.Registry,Registry);
 for(const key of ['childEnvironment','serviceCommandKey','launchCommand','Runner','portBusy','checkService','projectPortRelease'])assert.equal(legacy[key],runtime[key]);
 assert.equal(new legacy.Runner().state({id:'never-started'}).state,'unknown');
});
