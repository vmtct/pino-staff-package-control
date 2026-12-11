// PAP2676 trusted control preparation. This file is not an admission authority.
// Install only under a separately reviewed exact control SHA and disabled workflow.
// The native GitHub dispatch/environment admission must be independently authorized.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,lstatSync,existsSync,realpathSync} from 'node:fs';
import {resolve,join,dirname,sep} from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {PIN} from './staff-preview-preparation.mjs';
import {CI,qualifyCandidateCI} from './candidate-ci-integration.mjs';
import {prepareImmutablePackage,stagePackage} from './immutable-package-producer.mjs';
import {validateSplitPolicy,splitManifestIdentity} from './split-identity.mjs';
export const TOOLCHAIN=Object.freeze({node:'24.19.0',npm:'11.17.0',next:'16.4.5',openNext:'1.20.12',lock:'a38635b725e3e9d56fa0332725f59eacd7b086094289e9534b7a010626aca1e3',cli:'ad3ffaabc5b0015734387d08a5669ae5a749367aa7d258d041454e8a3f15012f',build:'8122ea213b15375ac7ba25290965d059989ef16f33bdeba117d77aeb2260b2bd',runnerLabel:'ubuntu-24.04',imageOS:'ubuntu24',repositoryId:1330753990});
const fail=x=>{throw Error('HOLD_'+x)};
const h40=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x)&&!/^0+$/.test(x);
const h64=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const id=x=>Number.isSafeInteger(x)&&x>0;
const hash=b=>createHash('sha256').update(b).digest('hex');
const json=b=>{try{return JSON.parse(b.toString('utf8'))}catch{fail('JSON')}};
const obj=x=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(x,keys)=>{if(!obj(x)||Object.keys(x).sort().join('|')!==keys.slice().sort().join('|'))fail('SCHEMA')};
const canonical=x=>Array.isArray(x)?x.map(canonical):obj(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
const digest=x=>hash(Buffer.from(JSON.stringify(canonical(x))));
const same=(a,b)=>digest(a)===digest(b);
const CONTROL_PATH='.github/workflows/pap2676-staff-candidate-package.yml';
// Real entrypoint only: exact provider evidence. Synthetic generic test adapters remain non-authoritative.
export const SUCCESSOR_CI=Object.freeze({"runId":48789973888,"attempt":1,"workflowId":338354422,"artifactId":16524983763,"archiveDigest":"e457ded8056e02959fd742b0849ebb481f208921f850a38cb4c945b066a3a645","archiveSize":294,"buildDigest":"e18af56fe0b05560d8fb15d0ac2b58f5ea61f3471c3c54b867c32d8b1702ad10"});
export function validateSuccessorCIAdmission(a){
 const checked=validateAdmission(a);
 if(checked.candidateCIRun!==SUCCESSOR_CI.runId||checked.candidateCIAttempt!==SUCCESSOR_CI.attempt||checked.candidateCIArtifactId!==SUCCESSOR_CI.artifactId)fail('SUCCESSOR_CI_ADMISSION');
 return checked;
}
export function verifyExactSuccessorEvidence(a,ci){
 validateSuccessorCIAdmission(a);
 const checked=qualifyCandidateCI(ci);verifyNativeIdentity(ci.run,ci.artifact,a);
 if(ci.run.workflow_id!==SUCCESSOR_CI.workflowId||checked.runId!==SUCCESSOR_CI.runId||checked.attempt!==SUCCESSOR_CI.attempt||checked.artifactId!==SUCCESSOR_CI.artifactId||ci.archive.length!==SUCCESSOR_CI.archiveSize||checked.artifactDigest!==SUCCESSOR_CI.archiveDigest||checked.buildDigest!==SUCCESSOR_CI.buildDigest||checked.approvalDigest!==a.candidateCIApprovalDigest)fail('SUCCESSOR_CI_EVIDENCE');
 return checked;
}
// Require exact approved storage origin from the provider readback, not a
// signed URL or arbitrary host from an untrusted dispatch argument.
// Unsupported GitHub artifact backend is a HOLD, never a redirect workaround.
export function validateAdmission(a){
 exact(a,['schema','candidate','tree','controlHead','controlBranch','workflowDigest','runnerImageVersion','candidateCIRun','candidateCIAttempt','candidateCIArtifactId','candidateCIApprovalDigest','packageApprovalDigest','artifactOrigin']);
 if(a.schema!=='PAP2676_PACKAGE_CONTROL_ADMISSION_V1'||a.candidate!==PIN.candidate||a.tree!==PIN.tree||!h40(a.controlHead)||a.controlHead===PIN.candidate||typeof a.controlBranch!=='string'||!/^pap2676-[a-z0-9-]{1,100}$/.test(a.controlBranch)||a.controlBranch===PIN.branch||!h64(a.workflowDigest)||typeof a.runnerImageVersion!=='string'||!/^[0-9]{8}\.[0-9]+\.[0-9]+$/.test(a.runnerImageVersion)||![a.candidateCIRun,a.candidateCIAttempt,a.candidateCIArtifactId].every(id)||![a.candidateCIApprovalDigest,a.packageApprovalDigest].every(h64)||typeof a.artifactOrigin!=='string'||!/^https:\/\/[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(a.artifactOrigin))fail('ADMISSION');
 return Object.freeze({...a});
}
export function validateRunner(a,e,actual){
 if(e.GITHUB_ACTIONS!=='true'||e.GITHUB_REPOSITORY!==PIN.repository||e.GITHUB_REPOSITORY_ID!==String(TOOLCHAIN.repositoryId)||e.GITHUB_EVENT_NAME!=='workflow_dispatch'||e.GITHUB_SHA!==a.controlHead||e.GITHUB_REF!=='refs/heads/'+a.controlBranch||e.GITHUB_WORKFLOW_REF!==PIN.repository+'/'+CONTROL_PATH+'@refs/heads/'+a.controlBranch||e.GITHUB_WORKFLOW_SHA!==a.controlHead||e.GITHUB_ACTOR!=='vmtct'||e.GITHUB_TRIGGERING_ACTOR!=='vmtct'||e.RUNNER_ENVIRONMENT!=='github-hosted'||e.RUNNER_OS!=='Linux'||e.RUNNER_ARCH!=='X64'||e.ImageOS!==TOOLCHAIN.imageOS||e.ImageVersion!==a.runnerImageVersion||!id(Number(e.GITHUB_RUN_ID))||String(Number(e.GITHUB_RUN_ID))!==e.GITHUB_RUN_ID||!id(Number(e.GITHUB_RUN_ATTEMPT))||String(Number(e.GITHUB_RUN_ATTEMPT))!==e.GITHUB_RUN_ATTEMPT||actual.node!==TOOLCHAIN.node||actual.npm!==TOOLCHAIN.npm||actual.platform!=='linux'||actual.arch!=='x64')fail('RUNNER');
 return Object.freeze({head:a.controlHead,workflowDigest:a.workflowDigest,runId:Number(e.GITHUB_RUN_ID),attempt:Number(e.GITHUB_RUN_ATTEMPT),approvalDigest:a.packageApprovalDigest});
}
async function bounded(response,max){
 const declared=response.headers.get('content-length');
 if(declared!==null&&(!/^[0-9]+$/.test(declared)||Number(declared)>max))fail('HTTP_SIZE');
 if(!response.body)fail('HTTP_BODY');
 const reader=response.body.getReader(),chunks=[];let size=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>max){await reader.cancel();fail('HTTP_SIZE')}chunks.push(Buffer.from(value))}}finally{reader.releaseLock()}
 return Buffer.concat(chunks,size);
}
export function readOnlyGitHubTransport(token,origin,fetcher=fetch){
 if(typeof token!=='string'||!token||token.length>8192||/[\r\n]/.test(token)||!/^https:\/\/[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(origin))fail('TRANSPORT');
 const base='https://api.github.com/repos/'+PIN.repository;
 const headers={authorization:'Bearer '+token,accept:'application/vnd.github+json','x-github-api-version':'2022-11-28','user-agent':'pino-pap2676-package-control'};
 const request=async(url,options)=>{try{return await fetcher(url,{...options,method:'GET',redirect:'manual',signal:AbortSignal.timeout(45000)})}catch{fail('HTTP_TRANSPORT')}};
 const metadata=async(path)=>{const r=await request(base+path,{headers});if(r.status!==200)fail('HTTP_METADATA_'+r.status);return json(await bounded(r,2*1024*1024))};
 return Object.freeze({
  run:runId=>{if(!id(runId))fail('RUN_ID');return metadata('/actions/runs/'+runId)},
  list:runId=>{if(!id(runId))fail('RUN_ID');return metadata('/actions/runs/'+runId+'/artifacts?name=pap659-build-provenance&per_page=2')},
  artifact:artifactId=>{if(!id(artifactId))fail('ARTIFACT_ID');return metadata('/actions/artifacts/'+artifactId)},
  async download(artifactId){
   if(!id(artifactId))fail('ARTIFACT_ID');
   const r=await request(base+'/actions/artifacts/'+artifactId+'/zip',{headers});
   if(r.status!==302)fail('HTTP_ARTIFACT_REDIRECT_'+r.status);
   let url;try{url=new URL(r.headers.get('location')||'')}catch{fail('HTTP_LOCATION')}
   if(url.origin!==origin||url.username||url.password||url.hash||!url.pathname||!url.search)fail('HTTP_ORIGIN');
   // A signed provider URL is sensitive. Never log it or forward credentials.
   const bytes=await request(url.href,{headers:{accept:'application/zip'}});
   if(bytes.status!==200)fail('HTTP_ARTIFACT_'+bytes.status);
   return bounded(bytes,8*1024*1024);
  }
 });
}
const artifactFields=a=>({id:a.id,name:a.name,size_in_bytes:a.size_in_bytes,digest:a.digest,expired:a.expired,created_at:a.created_at,updated_at:a.updated_at,workflow_run:a.workflow_run});
const runFields=r=>({id:r.id,run_attempt:r.run_attempt,event:r.event,head_sha:r.head_sha,head_branch:r.head_branch,path:r.path,status:r.status,conclusion:r.conclusion,actor:r.actor?.login,triggering_actor:r.triggering_actor?.login,repository:r.repository?.id,head_repository:r.head_repository?.id,pull_requests:r.pull_requests});
function verifyNativeIdentity(run,meta,a){
 if(run.repository?.id!==TOOLCHAIN.repositoryId||run.head_repository?.id!==TOOLCHAIN.repositoryId||meta.workflow_run?.repository_id!==TOOLCHAIN.repositoryId||meta.workflow_run?.head_repository_id!==TOOLCHAIN.repositoryId||meta.workflow_run?.head_branch!==PIN.branch||meta.id!==a.candidateCIArtifactId)fail('NATIVE_IDENTITY');
}
export async function collectCandidateEvidence(admission,workflowBytes,transport){
 const a=validateAdmission(admission);
 const run=await transport.run(a.candidateCIRun),list=await transport.list(a.candidateCIRun);
 if(list.total_count!==1||!Array.isArray(list.artifacts)||list.artifacts.length!==1||list.artifacts[0].id!==a.candidateCIArtifactId)fail('ARTIFACT_CARDINALITY');
 const artifact=await transport.artifact(a.candidateCIArtifactId);
 if(!same(artifactFields(artifact),artifactFields(list.artifacts[0])))fail('ARTIFACT_LIST_DRIFT');
 verifyNativeIdentity(run,artifact,a);
 if(artifact.size_in_bytes>8*1024*1024)fail('CI_ARTIFACT_LIMIT');
 const archive=await transport.download(a.candidateCIArtifactId);
 const ci={run,artifact,archive,workflowBytes,admission:{runId:a.candidateCIRun,attempt:a.candidateCIAttempt,actor:'vmtct',approvalDigest:a.candidateCIApprovalDigest}};
 const checked=qualifyCandidateCI(ci);
 const again=await transport.run(a.candidateCIRun),after=await transport.artifact(a.candidateCIArtifactId);
 if(!same(runFields(run),runFields(again))||!same(artifactFields(artifact),artifactFields(after)))fail('PROVIDER_DRIFT');
 return {ci,checked};
}
function put(dir,name,bytes){writeFileSync(join(dir,name),bytes,{flag:'wx'})}
export function writeEvidence(dir,a,ci){
 const checked=qualifyCandidateCI(ci);verifyNativeIdentity(ci.run,ci.artifact,a);
 mkdirSync(dir,{recursive:false});
 const files={'admission.json':Buffer.from(JSON.stringify(a)),'run.json':Buffer.from(JSON.stringify(ci.run)),'artifact.json':Buffer.from(JSON.stringify(ci.artifact)),'artifact.zip':ci.archive,'workflow.yml':ci.workflowBytes};
 // Persist only native source/run/artifact metadata, never tokens or signed URLs.
 for(const [name,bytes] of Object.entries(files))put(dir,name,bytes);
 const m={receiptDigest:checked.receiptDigest,files:Object.fromEntries(Object.entries(files).map(([n,b])=>[n,hash(b)]))};
 put(dir,'evidence-manifest.json',Buffer.from(JSON.stringify(m)));
 return m.receiptDigest;
}
export function readEvidence(dir,a){
 const m=json(readFileSync(join(dir,'evidence-manifest.json')));
 exact(m,['receiptDigest','files']);exact(m.files,['admission.json','run.json','artifact.json','artifact.zip','workflow.yml']);
 const files=Object.fromEntries(Object.keys(m.files).map(n=>{const b=readFileSync(join(dir,n));if(hash(b)!==m.files[n])fail('EVIDENCE_BYTES');return [n,b]}));
 if(!same(json(files['admission.json']),a))fail('EVIDENCE_ADMISSION');
 const ci={run:json(files['run.json']),artifact:json(files['artifact.json']),archive:files['artifact.zip'],workflowBytes:files['workflow.yml'],admission:{runId:a.candidateCIRun,attempt:a.candidateCIAttempt,actor:'vmtct',approvalDigest:a.candidateCIApprovalDigest}};
 verifyNativeIdentity(ci.run,ci.artifact,a);
 if(qualifyCandidateCI(ci).receiptDigest!==m.receiptDigest)fail('EVIDENCE_RECEIPT');
 return ci;
}
const noAlias=p=>{const s=lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink()||resolve(realpathSync(p))!==resolve(p))fail('ROOT_ALIAS')};
const childEnv=(base,home)=>({PATH:base.PATH,HOME:home,USERPROFILE:home,TMPDIR:home,TMP:home,TEMP:home,CI:'true',LANG:'C.UTF-8',LC_ALL:'C.UTF-8',NEXT_TELEMETRY_DISABLED:'1',NPM_CONFIG_USERCONFIG:join(home,'npmrc-empty'),NPM_CONFIG_GLOBALCONFIG:join(home,'npmrc-global-empty'),NPM_CONFIG_CACHE:join(home,'npm-cache'),NPM_CONFIG_AUDIT:'false',NPM_CONFIG_FUND:'false'});
export function cleanChildEnv(base,home){
 if(typeof base.PATH!=='string'||!base.PATH||!home)fail('CHILD_ENV');
 return childEnv(base,home);
}
function checkedExec(cmd,args,options){
 try{return execFileSync(cmd,args,{...options,encoding:'utf8',maxBuffer:32*1024*1024,stdio:['ignore','pipe','pipe']})}catch{fail('SUBPROCESS_'+cmd.split(/[\\/]/).pop())}
}
export function verifyCheckout(dir,expectedHead,expectedTree,exec=checkedExec,env=process.env){
 noAlias(dir);
 const opt={cwd:dir,env};
 if(exec('git',['rev-parse','HEAD'],opt).trim()!==expectedHead||exec('git',['rev-parse','HEAD^{tree}'],opt).trim()!==expectedTree||exec('git',['status','--porcelain','--untracked-files=no'],opt).trim()!=='')fail('CHECKOUT');
}
export function runBuildOnce({candidate,controlDir,workDir,output,admission,control,ci,env,exec=checkedExec,nodeExec=process.execPath,splitPolicy}){
 const a=validateAdmission(admission),verifiedCI=qualifyCandidateCI(ci);
 verifyNativeIdentity(ci.run,ci.artifact,a);
 if(ci.run.id!==a.candidateCIRun||ci.run.run_attempt!==a.candidateCIAttempt||ci.admission.approvalDigest!==a.candidateCIApprovalDigest)fail('CI_BINDING');
 exact(control,['head','workflowDigest','runId','attempt','approvalDigest']);
 if(control.head!==a.controlHead||control.workflowDigest!==a.workflowDigest||control.approvalDigest!==a.packageApprovalDigest||!id(control.runId)||!id(control.attempt))fail('CONTROL_BINDING');
 const split=splitPolicy===undefined?null:validateSplitPolicy(splitPolicy);
 if(split&&(exec===checkedExec||a.controlBranch!==split.control.defaultBranch||a.packageApprovalDigest!==split.authorityDigest))fail('SPLIT_OFFLINE_ONLY');
 const splitIdentity=split?splitManifestIdentity(split,control):null;
 const src=resolve(candidate),ctrl=resolve(controlDir),work=resolve(workDir),out=resolve(output);
 for(const [x,y] of [[src,ctrl],[src,work],[src,out],[ctrl,work],[ctrl,out],[work,out]])if(x===y||x.startsWith(y+sep)||y.startsWith(x+sep))fail('ROOT_OVERLAP');
 noAlias(src);noAlias(ctrl);noAlias(dirname(work));noAlias(dirname(out));
 if([work,out,join(src,'node_modules'),join(src,'.next'),join(src,'.open-next')].some(existsSync))fail('FRESH_BUILD');
 if(hash(readFileSync(join(src,'package-lock.json')))!==TOOLCHAIN.lock||hash(readFileSync(join(src,CI.path)))!==CI.workflowDigest||hash(readFileSync(join(ctrl,CONTROL_PATH)))!==a.workflowDigest)fail('PIN_BYTES');
 const p=json(readFileSync(join(src,'package.json')));
 if(p.scripts?.build!=='node scripts/build-bo-public-views.mjs && next build && node scripts/pap659-build-provenance.mjs .next'||p.dependencies?.next!==TOOLCHAIN.next||p.dependencies?.['@opennextjs/cloudflare']!==TOOLCHAIN.openNext)fail('BUILD_SCRIPT');
 mkdirSync(work,{recursive:false});
 put(work,'npmrc-empty',Buffer.alloc(0));put(work,'npmrc-global-empty',Buffer.alloc(0));
 const child=cleanChildEnv(env,work),opt={cwd:src,env:child};
 verifyCheckout(src,PIN.candidate,PIN.tree,exec,child);
 if(exec(nodeExec,['--version'],opt).trim()!=='v'+TOOLCHAIN.node||exec('npm',['--version'],opt).trim()!==TOOLCHAIN.npm)fail('TOOLCHAIN');
 const entries=[];
 const invoke=(cmd,args)=>{const out=exec(cmd,args,opt);entries.push({program:cmd===nodeExec?'node':cmd,args:[...args],outputDigest:hash(Buffer.from(out))});return out};
 invoke('npm',['ci','--no-audit','--no-fund']);
 const cli='node_modules/@opennextjs/cloudflare/dist/cli/commands/build.js',impl='node_modules/@opennextjs/cloudflare/dist/cli/build/build.js';
 if(hash(readFileSync(join(src,cli)))!==TOOLCHAIN.cli||hash(readFileSync(join(src,impl)))!==TOOLCHAIN.build||json(readFileSync(join(src,'node_modules/next/package.json'))).version!==TOOLCHAIN.next||json(readFileSync(join(src,'node_modules/@opennextjs/cloudflare/package.json'))).version!==TOOLCHAIN.openNext)fail('INSTALLED_TOOLCHAIN');
 // One OpenNext invocation uses native standalone preparation and exactly one Next build.
 // The build command output is retained as hashed native evidence; never print raw logs here.
 const buildLog=invoke(nodeExec,['node_modules/@opennextjs/cloudflare/dist/cli/index.js','build']);
 if((buildLog.match(/Building Next\.js app/g)||[]).length!==1||!/NEXT_BUILD_MANIFEST_SHA256: [a-f0-9]{64}/.test(buildLog)||!existsSync(join(src,'.next','standalone'))||!existsSync(join(src,'.open-next','worker.js')))fail('BUILD_ONCE_EVIDENCE');
 invoke(nodeExec,['scripts/pap659-package-provenance.mjs','.next','.open-next/assets']);
 verifyCheckout(src,PIN.candidate,PIN.tree,exec,child);
 if(hash(readFileSync(join(src,'package-lock.json')))!==TOOLCHAIN.lock||hash(readFileSync(join(ctrl,CONTROL_PATH)))!==a.workflowDigest)fail('POST_BUILD_DRIFT');
 const actual=hash(readFileSync(join(src,'.next','build-manifest.json')));
 if(!buildLog.includes('NEXT_BUILD_MANIFEST_SHA256: '+actual))fail('BUILD_LOG_DIGEST');
 const build={repository:PIN.repository,candidate:PIN.candidate,tree:PIN.tree,nextBuildCount:1,openNextPackageCount:1,sameBuildReceiptDigest:digest({candidate:PIN.candidate,control,ci:verifiedCI.receiptDigest,entries,actual,...(splitIdentity?{splitIdentity}:{})}),toolchainLockDigest:TOOLCHAIN.lock};
 // This local receipt digest binds native subprocess events to the snapshot; the
 // provider-backed external admission still verifies the real job and artifact.
 const snapshot=prepareImmutablePackage({ci,build,control,openNextRoot:join(src,'.open-next'),nextRoot:join(src,'.next'),...(split?{splitPolicy:split}:{})});
 const staged=stagePackage(snapshot,out);
 return {staged,build,events:entries,ciReceipt:verifiedCI.receiptDigest,executable:false,state:'HOLD_EXTERNAL_ARTIFACT_VERIFICATION'};
}
async function main(){
 const [mode,candidate,controlDir,evidence,work,output]=process.argv.slice(2);
 if(!['collect','build'].includes(mode)||![candidate,controlDir,evidence].every(x=>typeof x==='string'&&x))fail('CLI');
 const a=validateSuccessorCIAdmission(json(Buffer.from(process.env.PAP2676_ADMISSION||'')));
 const env=process.env;
 const npm=checkedExec('npm',['--version'],{env}).trim();
 const control=validateRunner(a,env,{node:process.versions.node,npm,platform:process.platform,arch:process.arch});
 if(hash(readFileSync(join(controlDir,CONTROL_PATH)))!==a.workflowDigest||checkedExec('git',['rev-parse','HEAD'],{cwd:controlDir,env}).trim()!==a.controlHead||checkedExec('git',['status','--porcelain','--untracked-files=no'],{cwd:controlDir,env}).trim()!=='')fail('CONTROL_CHECKOUT');
 verifyCheckout(candidate,PIN.candidate,PIN.tree,checkedExec,env);
 if(mode==='collect'){
  const c=await collectCandidateEvidence(a,readFileSync(join(candidate,CI.path)),readOnlyGitHubTransport(env.PAP2676_READ_TOKEN,a.artifactOrigin));
  verifyExactSuccessorEvidence(a,c.ci);
  console.log('CI_EVIDENCE_VERIFIED '+writeEvidence(evidence,a,c.ci));
 }else{
  if(env.PAP2676_READ_TOKEN||env.GH_TOKEN||env.GITHUB_TOKEN||env.CLOUDFLARE_API_TOKEN)fail('BUILD_TOKEN_PRESENT');
  if(!work||!output)fail('CLI_PATH');
  const ci=readEvidence(evidence,a);
  verifyExactSuccessorEvidence(a,ci);
  const r=runBuildOnce({candidate,controlDir,workDir:work,output,admission:a,control,ci,env});
  // No deployment; actual artifact upload and independent readback are separate.
  console.log(JSON.stringify({state:r.state,manifestDigest:r.staged.manifestDigest,fileCount:r.staged.fileCount,buildDigest:r.staged.buildDigest,buildReceiptDigest:r.build.sameBuildReceiptDigest,events:r.events.map(x=>({program:x.program,args:x.args,outputDigest:x.outputDigest})),ciReceipt:r.ciReceipt}));
 }
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 main().catch(e=>{console.error(typeof e?.message==='string'&&/^HOLD_[A-Za-z0-9_.-]+$/.test(e.message)?e.message:'HOLD_CONTROL_ERROR');process.exitCode=1});
}
