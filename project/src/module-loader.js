import {promises as fs} from 'node:fs';
import path from 'node:path';

export const CORE_MODULES = Object.freeze([
 'project-registry',
 'service-runtime',
 'code-scan',
 'activity-log'
]);
const RELEASE_SCOPES = new Set(['unassigned','core','commercial']);
const inside = (base,target) => {
 const relative=path.relative(base,target);
 return relative===''||(!path.isAbsolute(relative)&&relative!=='..'&&!relative.startsWith('..'+path.sep));
};
async function existingFile(projectRoot,base,relative,label){
 if(typeof relative!=='string'||!relative.trim()||path.isAbsolute(relative))throw Error(label+' must be a relative file path');
 const candidate=path.resolve(base,relative);
 if(!inside(projectRoot,candidate))throw Error(label+' escapes project root');
 const actual=await fs.realpath(candidate);
 if(!inside(projectRoot,actual))throw Error(label+' resolves outside project root');
 const info=await fs.stat(actual);
 if(!info.isFile())throw Error(label+' is not a file');
 return actual;
}
export async function loadModuleCatalog(projectRoot,{moduleNames=CORE_MODULES}={}){
 const root=await fs.realpath(projectRoot);
 const modulesRoot=await fs.realpath(path.join(root,'modules'));
 if(!inside(root,modulesRoot))throw Error('modules directory resolves outside project root');
 if(!Array.isArray(moduleNames)||!moduleNames.length||new Set(moduleNames).size!==moduleNames.length)throw Error('module name list is invalid');
 const catalog=Object.create(null),assets=new Set();
 for(const name of moduleNames){
  if(typeof name!=='string'||!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(name))throw Error('invalid module name');
  const moduleRoot=await fs.realpath(path.join(modulesRoot,name));
  if(!inside(modulesRoot,moduleRoot))throw Error('module '+name+' resolves outside modules directory');
  const manifestPath=await existingFile(root,moduleRoot,'module.json','module '+name+' manifest');
  let manifest;
  try{manifest=JSON.parse(await fs.readFile(manifestPath,'utf8'))}catch(e){throw Error('module '+name+' manifest is invalid: '+e.message,{cause:e})}
  if(!manifest||typeof manifest!=='object'||Array.isArray(manifest)||manifest.name!==name)throw Error('module '+name+' identity mismatch');
  if(typeof manifest.version!=='string'||!/^\d+\.\d+\.\d+$/.test(manifest.version))throw Error('module '+name+' version is invalid');
  if(typeof manifest.contractVersion!=='string'||!/^\d+\.\d+\.\d+$/.test(manifest.contractVersion))throw Error('module '+name+' contractVersion is invalid');
  if(!['planned','disabled','enabled'].includes(manifest.status))throw Error('module '+name+' status is invalid');
  if(typeof manifest.required!=='boolean'||typeof manifest.dynamicToggle!=='boolean')throw Error('module '+name+' lifecycle flags are invalid');
  if(manifest.required&&manifest.status!=='enabled')throw Error('required module '+name+' is not enabled');
  if(manifest.required&&manifest.dynamicToggle)throw Error('required module '+name+' cannot be dynamically disabled');
  if(!RELEASE_SCOPES.has(manifest.releaseScope))throw Error('module '+name+' releaseScope is not assigned or valid');
  if(!Array.isArray(manifest.exports)||!manifest.exports.length||manifest.exports.some(x=>typeof x!=='string'||!x.trim())||new Set(manifest.exports).size!==manifest.exports.length)throw Error('module '+name+' exports are invalid');
  const entryPath=await existingFile(root,moduleRoot,manifest.entry,'module '+name+' entry');
  const dependencies=manifest.dependencies??[];
  if(!Array.isArray(dependencies)||dependencies.some(x=>typeof x!=='string'||!x.trim()))throw Error('module '+name+' dependencies are invalid');
  for(const dependency of dependencies)if(dependency.startsWith('.')||path.isAbsolute(dependency))await existingFile(root,moduleRoot,dependency,'module '+name+' dependency');
  const verification=manifest.verification??manifest.tests??[];
  if(!Array.isArray(verification)||verification.some(x=>typeof x!=='string'||!x.trim()))throw Error('module '+name+' verification paths are invalid');
  for(const file of verification)await existingFile(root,moduleRoot,file,'module '+name+' verification');
  if(manifest.hostAsset!==undefined){
   if(typeof manifest.hostAsset!=='string'||!manifest.hostAsset.startsWith('/modules/')||manifest.hostAsset.slice(1).split('/').some(part=>part==='..'||part===''))throw Error('module '+name+' hostAsset is invalid');
   if(assets.has(manifest.hostAsset))throw Error('duplicate module hostAsset: '+manifest.hostAsset);
   assets.add(manifest.hostAsset);
  }
  catalog[name]=Object.freeze({manifest:Object.freeze(manifest),moduleRoot,manifestPath,entryPath});
 }
 return Object.freeze(catalog);
}
