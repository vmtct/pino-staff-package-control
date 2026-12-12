// Source-only protected read qualification. No secret acquisition, network default,
// hosted entrypoint, activation, deployment, or admission authority in this module.
import {createHash} from 'node:crypto';
import {PIN} from './staff-preview-preparation.mjs';
import {requireBoundControlPolicy} from './bootstrap-identity.mjs';
import {validateSplitRunner} from './split-control.mjs';
import {policyDigest,verifySplitRepos,verifySplitControlRun,verifySplitProductCI} from './split-identity.mjs';
import {CI} from './candidate-ci-integration.mjs';
import {collectCandidateEvidence,verifyExactSuccessorEvidence} from './package-control.mjs';
export const PROTECTED_READ_TARGET=Object.freeze({
 repositoryId:1492808654,workflowId:450529673,environmentId:30487826758,
 environment:'pap2676-staff-package-protected',branchRuleId:70595760,
 branch:'pap2676-control-main',secretName:'PAP2676_READ_TOKEN'
});
const fail=x=>{throw Error('HOLD_PROTECTED_READ_'+x)};
const hash=b=>createHash('sha256').update(b).digest('hex');
const h64=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const exact=(x,k)=>{if(!x||typeof x!=='object'||Array.isArray(x)||Object.getPrototypeOf(x)!==Object.prototype||Object.keys(x).sort().join('|')!==k.slice().sort().join('|'))fail('SCHEMA')};
const utc=x=>{if(typeof x!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(x))fail('TIME');const n=Date.parse(x);if(!Number.isFinite(n)||new Date(n).toISOString().replace('.000Z','Z')!==x)fail('TIME');return n};
export function verifyProtectedMetadata({controlRepo,nativeEnvironment,branchPolicies,secretMetadata}){
 const t=PROTECTED_READ_TARGET,e=nativeEnvironment,r=branchPolicies,s=secretMetadata;
 if(controlRepo?.id!==t.repositoryId||controlRepo.full_name!=='vmtct/pino-staff-package-control'||controlRepo.owner?.login!=='vmtct'||controlRepo.private!==true||controlRepo.visibility!=='private'||controlRepo.default_branch!==t.branch||controlRepo.archived!==false||controlRepo.disabled!==false)fail('REPO');
 if(e?.id!==t.environmentId||e.name!==t.environment||e.can_admins_bypass!==false||e.deployment_branch_policy?.protected_branches!==false||e.deployment_branch_policy?.custom_branch_policies!==true)fail('ENVIRONMENT');
 const p=r?.branch_policies;
 if(r?.total_count!==1||!Array.isArray(p)||p.length!==1||p[0].id!==t.branchRuleId||p[0].name!==t.branch||p[0].type!=='branch')fail('BRANCH_RULE');
 const a=s?.secrets;
 if(s?.total_count!==1||!Array.isArray(a)||a.length!==1||a[0].name!==t.secretName||Object.hasOwn(a[0],'value'))fail('SECRET_METADATA');
 utc(a[0].updated_at);
 return Object.freeze({state:'METADATA_ONLY_NOT_CREDENTIAL_PROOF',executable:false,secretUpdatedAt:a[0].updated_at});
}
// trustedDigest is an independent exact-admission input, NOT a caller's
// self-approval. A real protected execution boundary must supply and consume
// it using native run-bound authority. This pure validator cannot establish that.
export function prepareProtectedRead(input){
 const {policy,admission,binding,trustedDigest,now,env,actual,productRepo,controlRepo,controlRun,workflowBytes}=input;
 const t=PROTECTED_READ_TARGET;
 const p=requireBoundControlPolicy(policy,controlRepo).policy;
 const meta=verifyProtectedMetadata(input);
 if(p.control.workflowId!==t.workflowId)fail('WORKFLOW_ID');
 verifySplitRepos(p,productRepo,controlRepo);
 const c=validateSplitRunner(p,admission,env,actual);
 verifySplitControlRun(p,controlRun,c,{terminal:false});
 exact(binding,['schema','purpose','environmentId','branchRuleId','secretUpdatedAt','policyDigest','runId','attempt','notBefore','expiresAt']);
 if(binding.schema!=='PAP2676_PROTECTED_READ_BINDING_V1'||binding.purpose!=='READ_PINNED_PRODUCT_CI_ONLY'||binding.environmentId!==t.environmentId||binding.branchRuleId!==t.branchRuleId||binding.secretUpdatedAt!==meta.secretUpdatedAt||binding.policyDigest!==policyDigest(p)||binding.runId!==c.runId||binding.attempt!==1||c.attempt!==1||!h64(trustedDigest)||policyDigest(binding)!==trustedDigest)fail('BINDING');
 const start=utc(binding.notBefore),end=utc(binding.expiresAt),at=utc(now);
 if(end<=start||end-start>15*60*1000||at<start||at>=end)fail('WINDOW');
 if(!Buffer.isBuffer(workflowBytes)||hash(workflowBytes)!==CI.workflowDigest)fail('PRODUCT_WORKFLOW');
 return Object.freeze({state:'HOLD_INDEPENDENT_READ_ADMISSION',executable:false,control:c,bindingDigest:trustedDigest,secretUpdatedAt:meta.secretUpdatedAt});
}
// Offline exercise using injected test transport only. No credential parameter,
// real runner dispatch, actual build, or deployment; no native authority inferred.
export async function exerciseProtectedRead(input){
 const p=prepareProtectedRead(input),t=input.transport;
 if(!t||!['run','list','artifact','download'].every(k=>typeof t[k]==='function'))fail('OFFLINE_TRANSPORT_REQUIRED');
 const {ci}=await collectCandidateEvidence(input.admission.native,input.workflowBytes,t);
 const checked=verifyExactSuccessorEvidence(input.admission.native,ci);
 verifySplitProductCI(input.policy,ci,checked);
 return Object.freeze({state:'HOLD_INDEPENDENT_HOSTED_ADMISSION',executable:false,bindingDigest:p.bindingDigest,runId:checked.runId,artifactId:checked.artifactId,artifactDigest:checked.artifactDigest,ciReceiptDigest:checked.receiptDigest});
}