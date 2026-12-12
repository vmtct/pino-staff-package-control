import {safePackagePath} from './package-path-policy.mjs';
// PAP-2676 source-only package producer; never builds, deploys, invokes a provider,
// or grants admission. Future trusted producer must establish single-build lineage.
import {createHash} from 'node:crypto';
import {lstatSync,readdirSync,readFileSync,writeFileSync,mkdirSync,realpathSync,openSync,closeSync,fstatSync,constants} from 'node:fs';
import {join,resolve,dirname,sep} from 'node:path';
import {PIN} from './staff-preview-preparation.mjs';
import {qualifyCandidateCI} from './candidate-ci-integration.mjs';
import {validateSplitPolicy,splitManifestIdentity,verifySplitProductCI} from './split-identity.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const fail=s=>{throw Error('HOLD_'+s)};
const h40=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x)&&!/^0+$/.test(x);
const h64=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const id=x=>Number.isSafeInteger(x)&&x>0;
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(x,keys)=>{if(!obj(x)||Object.keys(x).sort().join('|')!==keys.slice().sort().join('|'))fail('SCHEMA')};
const safe=safePackagePath;
const secret=p=>p.split('/').some(x=>/^(?:\.env(?:\.|$)|\.git$|\.npmrc$|\.dev\.vars(?:\.|$)|credentials(?:\.|$)|secrets(?:\.|$)|id_rsa(?:\.|$)|id_ed25519(?:\.|$))|(?:\.pem|\.p12|\.pfx|\.key)$/i.test(x));
const MAX_FILE=128*1024*1024,MAX_TOTAL=500*1024*1024,MAX_COUNT=11999;
function statDir(p){const s=lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())fail('DIRECTORY');if(resolve(realpathSync(p))!==resolve(p))fail('DIRECTORY_ALIAS')}
function stableRead(p){
 const l=lstatSync(p,{bigint:true});if(!l.isFile()||l.isSymbolicLink()||l.nlink!==1n||l.size>BigInt(MAX_FILE))fail('NONREGULAR_OR_SIZE');
 const fd=openSync(p,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
 try{const a=fstatSync(fd,{bigint:true});const key=s=>[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs,s.nlink].join(':');if(key(l)!==key(a)||!a.isFile())fail('FILE_CHANGED');const b=readFileSync(fd);const z=fstatSync(fd,{bigint:true});const t=lstatSync(p,{bigint:true});if(key(a)!==key(z)||key(a)!==key(t)||BigInt(b.length)!==a.size)fail('FILE_CHANGED');return b}finally{closeSync(fd)}
}
function scan(openRoot,nextRoot){
 statDir(openRoot);statDir(nextRoot);const out=new Map(),casefold=new Set();let total=0;
 function add(name,path){
  if(!safe(name)||secret(name)||casefold.has(name.toLowerCase()))fail('PATH');
  const b=stableRead(path);total+=b.length;if(total>MAX_TOTAL||out.size>=MAX_COUNT)fail('PACKAGE_LIMIT');
  out.set(name,b);casefold.add(name.toLowerCase());
 }
 function walk(dir,rel,depth){
  if(depth>48)fail('DEPTH');statDir(dir);
  for(const entry of readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){
   const name=rel+'/'+entry.name,p=join(dir,entry.name);
   if(!safe(name)||secret(name)||entry.isSymbolicLink())fail('PATH');
   if(entry.isDirectory())walk(p,name,depth+1);
   else if(entry.isFile())add(name,p);else fail('NONREGULAR');
  }
 }
 walk(openRoot,'open-next',0);
 for(const name of ['build-manifest.json','pap659-build-provenance.json'])add('next/'+name,join(nextRoot,name));
 return out;
}
const inventory=files=>[...files].map(([path,b])=>({path,size:b.length,sha256:hash(b)})).sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
function proof(b){let x;try{x=JSON.parse(b.toString('utf8'))}catch{fail('PAP659_JSON')}exact(x,['schemaVersion','kind','digest']);if(x.schemaVersion!==1||x.kind!=='NEXT_BUILD_MANIFEST_SHA256'||!h64(x.digest))fail('PAP659');return x.digest}
export function prepareImmutablePackage({ci,build,control,openNextRoot,nextRoot,splitPolicy}){
 const checked=qualifyCandidateCI(ci);
 exact(build,['repository','candidate','tree','nextBuildCount','openNextPackageCount','sameBuildReceiptDigest','toolchainLockDigest']);
 if(build.repository!==PIN.repository||build.candidate!==PIN.candidate||build.tree!==PIN.tree||build.nextBuildCount!==1||build.openNextPackageCount!==1||!h64(build.sameBuildReceiptDigest)||build.toolchainLockDigest!=='a38635b725e3e9d56fa0332725f59eacd7b086094289e9534b7a010626aca1e3')fail('BUILD_LINEAGE');
 exact(control,['head','workflowDigest','runId','attempt','approvalDigest']);
 if(!h40(control.head)||control.head===PIN.candidate||!h64(control.workflowDigest)||!id(control.runId)||!id(control.attempt)||!h64(control.approvalDigest))fail('CONTROL');
 const o=resolve(openNextRoot),n=resolve(nextRoot);
 if(o===n||o.startsWith(n+sep)||n.startsWith(o+sep))fail('ROOT_OVERLAP');
 const files=scan(o,n),first=inventory(files),required=['open-next/worker.js','open-next/assets/pap659-build-provenance.json','next/build-manifest.json','next/pap659-build-provenance.json'];
 if(!required.every(k=>files.has(k)&&files.get(k).length>0))fail('REQUIRED_FILE');
 const buildDigest=hash(files.get('next/build-manifest.json'));
 if(proof(files.get('next/pap659-build-provenance.json'))!==buildDigest||proof(files.get('open-next/assets/pap659-build-provenance.json'))!==buildDigest)fail('BUILD_PROOF');
 const second=inventory(scan(o,n));if(JSON.stringify(first)!==JSON.stringify(second))fail('INVENTORY_DRIFT');
 const split=splitPolicy===undefined?null:validateSplitPolicy(splitPolicy);
 if(split){if(control.approvalDigest!==split.authorityDigest)fail('SPLIT_AUTHORITY_BINDING');verifySplitProductCI(split,ci,checked)}
 const manifest={schema:split?'PAP2676_IMMUTABLE_PACKAGE_V2_SPLIT':'PAP2676_IMMUTABLE_PACKAGE_V1',...(split?splitManifestIdentity(split,control):{}),repository:PIN.repository,candidate:PIN.candidate,tree:PIN.tree,controlHead:control.head,controlWorkflowDigest:control.workflowDigest,runId:control.runId,attempt:control.attempt,candidateCIReceiptDigest:checked.receiptDigest,buildDigest,files:first};
 // Counts and source lineage are declarations; independent protected execution must
 // verify them from actual build events and sealed producer context, not trust this object.
 return {state:'HOLD_INDEPENDENT_EXECUTION_ADMISSION',executable:false,ci:checked,manifest,manifestBytes:Buffer.from(JSON.stringify(manifest)+'\n'),files,sourceRoots:[o,n]};
}
// Stage once in a previously absent, distinct directory. No overwrite/cleanup
// on uncertainty; future executor must treat incomplete output as non-admitted.
export function stagePackage(snapshot,output){
 if(snapshot.state!=='HOLD_INDEPENDENT_EXECUTION_ADMISSION'||snapshot.executable!==false||!(snapshot.files instanceof Map)||!Buffer.isBuffer(snapshot.manifestBytes)||!Array.isArray(snapshot.sourceRoots)||snapshot.sourceRoots.length!==2)fail('SNAPSHOT');
 const dst=resolve(output);
 if(snapshot.sourceRoots.some(root=>dst===root||dst.startsWith(root+sep)||root.startsWith(dst+sep)))fail('OUTPUT_OVERLAP');
 if(JSON.stringify(inventory(snapshot.files))!==JSON.stringify(snapshot.manifest.files)||!snapshot.manifestBytes.equals(Buffer.from(JSON.stringify(snapshot.manifest)+'\n')))fail('SNAPSHOT_DRIFT');
 statDir(dirname(dst));mkdirSync(dst,{recursive:false});
 for(const [path,b] of snapshot.files){if(!safe(path)||secret(path))fail('PATH');const target=join(dst,...path.split('/'));mkdirSync(dirname(target),{recursive:true});writeFileSync(target,b,{flag:'wx'})}
 writeFileSync(join(dst,'package-manifest.json'),snapshot.manifestBytes,{flag:'wx'});
 const actual=inventory(scan(join(dst,'open-next'),join(dst,'next')));
 if(JSON.stringify(actual)!==JSON.stringify(snapshot.manifest.files)||!stableRead(join(dst,'package-manifest.json')).equals(snapshot.manifestBytes))fail('STAGED_DRIFT');
 return Object.freeze({state:'HOLD_STAGED_PACKAGE_NOT_ADMITTED',executable:false,manifestDigest:hash(snapshot.manifestBytes),fileCount:actual.length,buildDigest:snapshot.manifest.buildDigest,root:dst});
}
// Local evidence only; never synthesize a hosted control run or admission.
export function inventoryLocalPackage(openRoot,nextRoot){
 const a=inventory(scan(resolve(openRoot),resolve(nextRoot))),b=inventory(scan(resolve(openRoot),resolve(nextRoot)));
 if(JSON.stringify(a)!==JSON.stringify(b))fail('INVENTORY_DRIFT');
 return Object.freeze({state:'HOLD_PROTECTED_EXECUTION_ADMISSION',executable:false,files:a});
}
