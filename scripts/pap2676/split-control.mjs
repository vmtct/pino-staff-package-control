// Split producer admission: no credentials, provider calls, or hosted CLI.
import {PIN} from './staff-preview-preparation.mjs';
import {TOOLCHAIN,validateSuccessorCIAdmission,verifyExactSuccessorEvidence,verifyCheckout,runBuildOnce} from './package-control.mjs';
import {validateSplitPolicy,verifySplitRepos,verifySplitControlRun,policyDigest,splitManifestIdentity} from './split-identity.mjs';
const fail=x=>{throw Error('HOLD_SPLIT_'+x)};
const id=x=>Number.isSafeInteger(x)&&x>0;
const exact=(o,k)=>{if(!o||typeof o!=='object'||Array.isArray(o)||Object.getPrototypeOf(o)!==Object.prototype||Object.keys(o).sort().join('|')!==k.slice().sort().join('|'))fail('SCHEMA')};
export function validateSplitAdmission(policy,input){
 const p=validateSplitPolicy(policy);exact(input,['schema','policyDigest','native']);
 if(input.schema!=='PAP2676_SPLIT_ADMISSION_V1'||input.policyDigest!==policyDigest(p))fail('POLICY_BINDING');
 const a=validateSuccessorCIAdmission(input.native),c=p.control;
 if(a.controlHead!==c.head||a.controlBranch!==c.defaultBranch||a.workflowDigest!==c.workflowDigest||a.packageApprovalDigest!==p.authorityDigest||a.candidateCIApprovalDigest!==p.productCIApprovalDigest)fail('ADMISSION_BINDING');
 return a;
}
export function validateSplitRunner(policy,input,e,actual){
 const p=validateSplitPolicy(policy),a=validateSplitAdmission(p,input),c=p.control;
 const runId=Number(e.GITHUB_RUN_ID),attempt=Number(e.GITHUB_RUN_ATTEMPT);
 if(e.GITHUB_ACTIONS!=='true'||e.GITHUB_REPOSITORY!==c.repository||e.GITHUB_REPOSITORY_ID!==String(c.repositoryId)||e.GITHUB_EVENT_NAME!=='workflow_dispatch'||e.GITHUB_SHA!==c.head||e.GITHUB_REF!=='refs/heads/'+c.defaultBranch||e.GITHUB_WORKFLOW_REF!==c.repository+'/'+c.workflowPath+'@refs/heads/'+c.defaultBranch||e.GITHUB_WORKFLOW_SHA!==c.head||e.GITHUB_ACTOR!=='vmtct'||e.GITHUB_TRIGGERING_ACTOR!=='vmtct'||e.RUNNER_ENVIRONMENT!=='github-hosted'||e.RUNNER_OS!=='Linux'||e.RUNNER_ARCH!=='X64'||e.ImageOS!==TOOLCHAIN.imageOS||e.ImageVersion!==a.runnerImageVersion||!id(runId)||String(runId)!==e.GITHUB_RUN_ID||!id(attempt)||String(attempt)!==e.GITHUB_RUN_ATTEMPT||actual.node!==TOOLCHAIN.node||actual.npm!==TOOLCHAIN.npm||actual.platform!=='linux'||actual.arch!=='x64')fail('RUNNER');
 return Object.freeze({head:c.head,workflowDigest:c.workflowDigest,runId,attempt,approvalDigest:a.packageApprovalDigest});
}
export function prepareSplitProducer({policy,admission,env,actual,productRepo,controlRepo,controlRun,ci}){
 const p=validateSplitPolicy(policy),native=validateSplitAdmission(p,admission),control=validateSplitRunner(p,admission,env,actual);
 verifySplitRepos(p,productRepo,controlRepo);verifySplitControlRun(p,controlRun,control,{terminal:false});
 const checked=verifyExactSuccessorEvidence(native,ci);
 const identity=splitManifestIdentity(p,control);
 return Object.freeze({state:'HOLD_INDEPENDENT_HOSTED_ADMISSION',executable:false,native,control,identity,ciReceiptDigest:checked.receiptDigest});
}
// Offline integration exercise only: caller supplies a synthetic executor.
// No default real subprocess, no automatic hosted dispatch, no token handling.
export function exerciseSplitBuildOnce(input){
 const {policy,admission,env,actual,productRepo,controlRepo,controlRun,ci,candidate,controlDir,workDir,output,exec,nodeExec}=input;
 if(typeof exec!=='function')fail('OFFLINE_EXECUTOR_REQUIRED');
 const p=validateSplitPolicy(policy),d=prepareSplitProducer({policy:p,admission,env,actual,productRepo,controlRepo,controlRun,ci});
 verifyCheckout(controlDir,p.control.head,p.control.tree,exec,{PATH:env.PATH});
 return runBuildOnce({candidate,controlDir,workDir,output,admission:d.native,control:d.control,ci,env,exec,nodeExec,splitPolicy:p});
}
