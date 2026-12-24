// Stable public compatibility facade for the host and established callers.
import {createCodeScan} from '../modules/code-scan/service.js';
import {rootPath} from './shared.js';
import {serviceCommandKey} from '../modules/service-runtime/service.js';
export {id,sanitize,fail,rootPath} from './shared.js';
export {Registry} from '../modules/project-registry/service.js';
export {childEnvironment,serviceCommandKey,launchCommand,Runner,portBusy,checkService,projectPortRelease} from '../modules/service-runtime/service.js';
export const {inspect,suggestServices}=createCodeScan({rootPath,serviceCommandKey});
