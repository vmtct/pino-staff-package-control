import {safePackagePath,safePackageArchivePath} from './package-path-policy.mjs';
// Offline-only candidate CI and package admission integration. Not a deploy operator.
// Raw metadata in the tests is synthetic. A future protected executor must obtain
// and authenticate provider responses itself, bind a separately approved run and
// transport, and independently verify actual writer exclusion and actor admission.
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
import {PIN,prepareStaffPreview} from './staff-preview-preparation.mjs';
import {validateSplitPolicy,splitManifestIdentity,verifySplitControlRun,verifySplitArtifactIdentity,verifySplitProductCI} from './split-identity.mjs';
export const CI=Object.freeze({path:'.github/workflows/pr-validation.yml',workflowDigest:'d4199dbe4e8119e858f1f46da75c3f83b77154cd8e8a3d661ec25c2fa8ab202a',event:'workflow_dispatch',ref:'refs/heads/'+PIN.branch,artifact:'pap659-build-provenance'});
const fail=s=>{throw Error('HOLD_'+s)};
const sha=b=>createHash('sha256').update(b).digest('hex');
const h64=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const h40=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x)&&!/^0+$/.test(x);
const id=x=>Number.isSafeInteger(x)&&x>0;
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(o,keys)=>{if(!obj(o)||Object.keys(o).sort().join('|')!==keys.slice().sort().join('|'))fail('SCHEMA')};
const canonical=x=>Array.isArray(x)?x.map(canonical):obj(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
const digest=x=>sha(Buffer.from(JSON.stringify(canonical(x))));
const safePath=p=>typeof p==='string'&&p.length>0&&p.length<=300&&/^[A-Za-z0-9_.@+() -]+(?:\/[A-Za-z0-9_.@+() -]+)*$/.test(p)&&p.split('/').every(x=>x!=='.'&&x!=='..'&&!x.endsWith('.')&&!x.endsWith(' '));
const parse=b=>{try{return JSON.parse(b.toString('utf8'))}catch{fail('JSON')}};
const crcTable=Array.from({length:256},(_,n)=>{for(let i=0;i<8;i++)n=(n&1)?(0xedb88320^(n>>>1)):(n>>>1);return n>>>0});
const crc=b=>{let n=0xffffffff;for(const v of b)n=crcTable[(n^v)&255]^(n>>>8);return (n^0xffffffff)>>>0};
// Strict, bounded single-disk ZIP reader. Reject unsupported format; never extract
// files to disk, follow symlinks, or trust separate caller-provided extraction.
export function readArtifactZip(bytes,{packageArchive=false}={}){
 if(!Buffer.isBuffer(bytes)||bytes.length<22||bytes.length>512*1024*1024)fail('ZIP_SIZE');
 const u16=o=>{if(o<0||o+2>bytes.length)fail('ZIP_BOUNDS');return bytes.readUInt16LE(o)};
 const u32=o=>{if(o<0||o+4>bytes.length)fail('ZIP_BOUNDS');return bytes.readUInt32LE(o)};
 const end=bytes.length-22;
 if(u32(end)!==0x06054b50||u16(end+4)!==0||u16(end+6)!==0||u16(end+20)!==0)fail('ZIP_EOCD');
 const count=u16(end+10),cs=u32(end+12),co=u32(end+16);
 if(!count||count>12000||u16(end+8)!==count||co+cs!==end)fail('ZIP_DIRECTORY');
 const out=new Map(),names=new Set(),spans=[];let p=co,total=0;
 for(let i=0;i<count;i++){
  if(p+46>end||u32(p)!==0x02014b50)fail('ZIP_CENTRAL');
  const flags=u16(p+8),method=u16(p+10),checksum=u32(p+16),compressed=u32(p+20),size=u32(p+24),nl=u16(p+28),el=u16(p+30),cl=u16(p+32),disk=u16(p+34),ext=u32(p+38),off=u32(p+42),stop=p+46+nl+el+cl;
  // Only UTF8 flag plus data descriptor allowed; no ZIP64, encryption, split files or symlinks.
  if((flags&~0x0808)!==0||![0,8].includes(method)||disk||((ext>>>16)&0xf000)===0xa000||size>128*1024*1024||compressed>bytes.length||stop>end||!nl||off+30>co)fail('ZIP_ENTRY');
  const raw=bytes.subarray(p+46,p+46+nl),name=raw.toString('utf8');
  if(!Buffer.from(name).equals(raw)||!(packageArchive?safePackageArchivePath(name):safePath(name))||names.has(name.toLowerCase()))fail('ZIP_PATH');
  names.add(name.toLowerCase());
  // Reject arbitrary extra fields: allow only standard timestamp and Unix UID/GID metadata.
  function extras(start,len){let x=start;while(x<start+len){if(x+4>start+len)fail('ZIP_EXTRA');const k=u16(x),n=u16(x+2);if(![0x5455,0x7875,0x000a].includes(k)||x+4+n>start+len)fail('ZIP_EXTRA');x+=4+n}}
  extras(p+46+nl,el);
  if(u32(off)!==0x04034b50||u16(off+6)!==flags||u16(off+8)!==method)fail('ZIP_LOCAL');
  const ln=u16(off+26),le=u16(off+28),start=off+30+ln+le,finish=start+compressed;
  if(ln!==nl||!bytes.subarray(off+30,off+30+ln).equals(raw)||start>co||finish>co)fail('ZIP_LOCAL_NAME');
  extras(off+30+ln,le);
  let last=finish;
  if(flags&8){const hasSig=u32(last)===0x08074b50;if(hasSig)last+=4;if(last+12>co||u32(last)!==checksum||u32(last+4)!==compressed||u32(last+8)!==size)fail('ZIP_DESCRIPTOR');last+=12}
  else if(u32(off+14)!==checksum||u32(off+18)!==compressed||u32(off+22)!==size)fail('ZIP_LOCAL_SIZE');
  spans.push([off,last]);
  total+=size;if(total>768*1024*1024)fail('ZIP_EXPANSION');
  let body;try{body=method===0?Buffer.from(bytes.subarray(start,finish)):inflateRawSync(bytes.subarray(start,finish),{maxOutputLength:Math.max(1,size)})}catch{fail('ZIP_DEFLATE')}
  if(body.length!==size||crc(body)!==checksum)fail('ZIP_CONTENT');
  out.set(name,body);p=stop;
 }
 if(p!==end)fail('ZIP_DIRECTORY_SIZE');
 spans.sort((a,b)=>a[0]-b[0]);let pos=0;for(const [a,b] of spans){if(a!==pos||b<a||b>co)fail('ZIP_OVERLAP_OR_GAP');pos=b}if(pos!==co)fail('ZIP_GAP');
 return out;
}
function checkRun(run,expected){
 if(!obj(run)||!id(run.id)||run.id!==expected.runId||run.run_attempt!==expected.attempt||run.event!=='workflow_dispatch'||run.status!=='completed'||run.conclusion!=='success'||run.head_sha!==expected.head||run.head_branch!==expected.branch||run.path!==expected.path||run.repository?.full_name!==PIN.repository||run.head_repository?.full_name!==PIN.repository||run.actor?.login!==expected.actor||run.triggering_actor?.login!==expected.actor||!Array.isArray(run.pull_requests)||run.pull_requests.length)fail('RUN');
}
function checkArtifact(meta,run,name,bytes){
 if(!obj(meta)||!id(meta.id)||meta.name!==name||meta.expired!==false||meta.workflow_run?.id!==run.id||meta.workflow_run?.head_sha!==run.head_sha||!Buffer.isBuffer(bytes)||meta.size_in_bytes!==bytes.length||meta.digest!=='sha256:'+sha(bytes))fail('ARTIFACT');
 return readArtifactZip(bytes,{packageArchive:name==='pap2676-staff-candidate-package'});
}
function checkProof(p){exact(p,['schemaVersion','kind','digest']);if(p.schemaVersion!==1||p.kind!=='NEXT_BUILD_MANIFEST_SHA256'||!h64(p.digest))fail('PAP659');return p.digest}
export function qualifyCandidateCI(input){
 exact(input,['run','artifact','archive','workflowBytes','admission']);
 const a=input.admission;exact(a,['runId','attempt','actor','approvalDigest']);
 if(!id(a.runId)||!id(a.attempt)||a.actor!=='vmtct'||!h64(a.approvalDigest)||!Buffer.isBuffer(input.workflowBytes)||sha(input.workflowBytes)!==CI.workflowDigest)fail('CI_ADMISSION');
 checkRun(input.run,{runId:a.runId,attempt:a.attempt,actor:a.actor,head:PIN.candidate,branch:PIN.branch,path:CI.path});
 const files=checkArtifact(input.artifact,input.run,CI.artifact,input.archive);
 if(files.size!==1||!files.has('pap659-build-provenance.json'))fail('CI_ARTIFACT_CONTENT');
 const buildDigest=checkProof(parse(files.get('pap659-build-provenance.json')));
 const record={kind:'CANDIDATE_CI_EVIDENCE',candidate:PIN.candidate,tree:PIN.tree,runId:input.run.id,attempt:input.run.run_attempt,actor:a.actor,workflowDigest:CI.workflowDigest,artifactId:input.artifact.id,artifactDigest:sha(input.archive),buildDigest,approvalDigest:a.approvalDigest};
 return Object.freeze({...record,receiptDigest:digest(record),state:'HOLD_PACKAGE_NOT_PROVIDED',executable:false});
}
// A future separately approved package producer must provide an exact control
// workflow revision; current PR Validation uploads provenance JSON ONLY. Do not
// pretend this qualifies its existing artifact as an immutable OpenNext package.
export function integrateStaffPreview(input,splitPolicy){
 const split=splitPolicy===undefined?null:validateSplitPolicy(splitPolicy);
 exact(input,['ci','package','plan','baseConfigBytes']);
 const ci=qualifyCandidateCI(input.ci),p=input.package;
 if(split)verifySplitProductCI(split,input.ci,ci);
 exact(p,['run','artifact','archive','workflowBytes','admission']);
 const a=p.admission;
 exact(a,['runId','attempt','actor','controlHead','controlBranch','workflowPath','workflowDigest','approvalDigest']);
 if(!id(a.runId)||!id(a.attempt)||a.actor!=='vmtct'||!h40(a.controlHead)||a.controlHead===PIN.candidate||typeof a.controlBranch!=='string'||!/^pap2676-[a-z0-9-]+$/.test(a.controlBranch)||a.controlBranch===PIN.branch||a.workflowPath!=='.github/workflows/pap2676-staff-candidate-package.yml'||!h64(a.workflowDigest)||!h64(a.approvalDigest)||!Buffer.isBuffer(p.workflowBytes)||sha(p.workflowBytes)!==a.workflowDigest)fail('PACKAGE_ADMISSION');
 const control={head:a.controlHead,workflowDigest:a.workflowDigest,runId:a.runId,attempt:a.attempt,approvalDigest:a.approvalDigest};
 const splitIdentity=split?splitManifestIdentity(split,control):null;
 if(split){if(a.controlBranch!==split.control.defaultBranch||a.workflowPath!==split.control.workflowPath||a.approvalDigest!==split.authorityDigest)fail('SPLIT_PACKAGE_ADMISSION');verifySplitControlRun(split,p.run,control);verifySplitArtifactIdentity(split,p.run,p.artifact)}else checkRun(p.run,{runId:a.runId,attempt:a.attempt,actor:a.actor,head:a.controlHead,branch:a.controlBranch,path:a.workflowPath});
 const files=checkArtifact(p.artifact,p.run,'pap2676-staff-candidate-package',p.archive);
 if(!files.has('package-manifest.json'))fail('PACKAGE_MANIFEST_MISSING');
 const m=parse(files.get('package-manifest.json'));
 exact(m,['schema','repository','candidate','tree','controlHead','controlWorkflowDigest','runId','attempt','candidateCIReceiptDigest','buildDigest','files',...Object.keys(splitIdentity||{})]);
 if(splitIdentity&&Object.entries(splitIdentity).some(([k,v])=>m[k]!==v))fail('SPLIT_MANIFEST_IDENTITY');
 if(m.schema!==(split?'PAP2676_IMMUTABLE_PACKAGE_V2_SPLIT':'PAP2676_IMMUTABLE_PACKAGE_V1')||m.repository!==PIN.repository||m.candidate!==PIN.candidate||m.tree!==PIN.tree||m.controlHead!==a.controlHead||m.controlWorkflowDigest!==a.workflowDigest||m.runId!==a.runId||m.attempt!==a.attempt||m.candidateCIReceiptDigest!==ci.receiptDigest||!h64(m.buildDigest)||!Array.isArray(m.files)||!m.files.length||m.files.length!==files.size-1)fail('PACKAGE_MANIFEST');
 const seen=new Set();let previous='';
 for(const f of m.files){exact(f,['path','size','sha256']);if(!safePackagePath(f.path)||f.path<=previous||seen.has(f.path)||!(f.path.startsWith('open-next/')||['next/build-manifest.json','next/pap659-build-provenance.json'].includes(f.path))||!h64(f.sha256)||!Number.isSafeInteger(f.size)||f.size<0||!files.has(f.path))fail('PACKAGE_FILE');const b=files.get(f.path);if(b.length!==f.size||sha(b)!==f.sha256)fail('PACKAGE_BYTES');seen.add(f.path);previous=f.path}
 const need=['open-next/worker.js','open-next/assets/pap659-build-provenance.json','next/build-manifest.json','next/pap659-build-provenance.json'];
 if(!need.every(x=>seen.has(x)&&files.get(x).length>0))fail('PACKAGE_REQUIRED_FILES');
 // The new build's actual manifest digest is not assumed equal to the earlier
 // local build or candidate CI build. The sealed deployment package must be
 // produced once and retain these exact bytes; future upload must not rebuild.
 const manifestHash=sha(files.get('next/build-manifest.json'));
 if(manifestHash!==m.buildDigest||checkProof(parse(files.get('next/pap659-build-provenance.json')))!==manifestHash||checkProof(parse(files.get('open-next/assets/pap659-build-provenance.json')))!==manifestHash)fail('PACKAGE_PAP659_MISMATCH');
 const plan=structuredClone(input.plan);
 // Bind the actual computed CI receipt and exact archive digest, never allow
 // a caller's arbitrary strings to replace these relationships.
 if(!obj(plan.ci)||plan.ci.candidate!==PIN.candidate||plan.ci.workflowDigest!==ci.workflowDigest||plan.ci.runId!==String(ci.runId)||plan.ci.artifactDigest!==sha(p.archive)||plan.ci.receiptDigest!==ci.receiptDigest)fail('PLAN_CI_BINDING');
 const preview=prepareStaffPreview(plan,input.baseConfigBytes);
 return Object.freeze({state:'HOLD_INDEPENDENT_EXECUTION_ADMISSION',executable:false,ci,package:{id:p.artifact.id,archiveDigest:sha(p.archive),manifestDigest:sha(files.get('package-manifest.json')),buildDigest:manifestHash,fileCount:m.files.length,producerRunId:p.run.id},preview,remaining:['trusted provider raw response acquisition and validation','review and separate approval of exact control workflow and package producer','actual complete OpenNext inventory and build-once upload adapter','independent approved authenticated HO session and fixture','P0 writer exclusion, CAS rollback and separate hosted admission']});
}
