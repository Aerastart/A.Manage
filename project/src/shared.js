import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
export const id = () => crypto.randomUUID();
export const sanitize = s => String(s).replace(/(bearer\s+)[^\s]+/ig,'$1[REDACTED]').replace(/((?:password|token|api[_-]?key|secret)\s*[=:]\s*)[^\s,;]+/ig,'$1[REDACTED]');
export const fail = (status,message) => Object.assign(new Error(message),{status});
export async function rootPath(p) { if(typeof p!=='string'||!path.isAbsolute(p)) throw fail(400,'必须提供绝对目录');const root=await fs.realpath(p).catch(()=>{throw fail(400,'目录不存在或不可访问')});if(!(await fs.stat(root)).isDirectory())throw fail(400,'不是目录');return root; }

// Single source edition fingerprint for startup diagnostics. The running server captures
// its loaded backend edition on startup; later file edits cannot update this stamp.
export async function runtimeRevision(projectRoot){
 const files=['package.json','src/server.js','src/shared.js','src/module-loader.js','modules/project-registry/service.js','modules/service-runtime/service.js','modules/service-runtime/win-job-host.mjs','modules/service-runtime/win-job.ps1','modules/service-runtime/win-job.cs','modules/code-scan/service.js','modules/activity-log/service.js'];
 const hash=crypto.createHash('sha256');
 for(const name of files){const content=await fs.readFile(path.join(projectRoot,...name.split('/')));hash.update(name+'\0'+content.length+'\0');hash.update(content)}
 return hash.digest('hex');
}
