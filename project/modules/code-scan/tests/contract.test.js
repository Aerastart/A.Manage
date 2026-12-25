import test from 'node:test';
import assert from 'node:assert/strict';
import {createCodeScan} from '../service.js';
test('code-scan exports the unique scanner factory',()=>{const scanner=createCodeScan({rootPath:async()=>{throw Error('fixture')},serviceCommandKey:()=>''});assert.equal(typeof scanner.inspect,'function');assert.equal(typeof scanner.suggestServices,'function');return assert.rejects(scanner.inspect('fixture'),/fixture/)});
