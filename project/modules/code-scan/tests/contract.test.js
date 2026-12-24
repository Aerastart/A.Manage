import test from 'node:test';
import assert from 'node:assert/strict';
import {createCodeScan} from '../service.js';
import {inspect,suggestServices} from '../../../src/core.js';
test('code-scan exports factory and compatibility facade',()=>{const scanner=createCodeScan({rootPath:async()=>{throw Error('fixture')},serviceCommandKey:()=>''});assert.equal(typeof scanner.inspect,'function');assert.equal(typeof scanner.suggestServices,'function');assert.equal(typeof inspect,'function');assert.equal(typeof suggestServices,'function');return assert.rejects(scanner.inspect('fixture'),/fixture/)});
