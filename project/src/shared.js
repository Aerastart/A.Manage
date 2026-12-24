import {promises as fs} from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
export const id = () => crypto.randomUUID();
export const sanitize = s => String(s).replace(/(bearer\s+)[^\s]+/ig,'$1[REDACTED]').replace(/((?:password|token|api[_-]?key|secret)\s*[=:]\s*)[^\s,;]+/ig,'$1[REDACTED]');
export const fail = (status,message) => Object.assign(new Error(message),{status});
export async function rootPath(p) { if(typeof p!=='string'||!path.isAbsolute(p)) throw fail(400,'必须提供绝对目录');const root=await fs.realpath(p).catch(()=>{throw fail(400,'目录不存在或不可访问')});if(!(await fs.stat(root)).isDirectory())throw fail(400,'不是目录');return root; }
