import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {PIN} from './staff-preview-preparation.mjs';
import {CI} from './candidate-ci-integration.mjs';
import {TOOLCHAIN,SUCCESSOR_CI} from './package-control.mjs';
import {CONTROL_PATH,PRODUCT_ID,policyDigest} from './split-identity.mjs';
import {PROTECTED_READ_TARGET as T,verifyProtectedMetadata,prepareProtectedRead,exerciseProtectedRead} from './protected-read-preparation.mjs';
// Exact historical product CI bytes; all runtime/grant/authority values synthetic.
const prior='D:/tmp/PAP-2671-WP04-SUCCESSOR-CONTROL-20261211';
const nativeRun=JSON.parse(readFileSync(prior+'/native-run.json','utf8'));
const artifact=JSON.parse(readFileSync(prior+'/native-artifact.json','utf8'));
const archive=readFileSync(prior+'/candidate-pap659.zip');
const workflowBytes=readFileSync(prior+'/build-team/'+CI.path);
const D='a'.repeat(64),E='b'.repeat(64),updated='2026-12-12T02:53:32Z';
function fixture(){
 const policy={schema:'PAP2676_SPLIT_POLICY_V1',mode:'OFFLINE_PREPARATION_ONLY',product:{repository:PIN.repository,repositoryId:PRODUCT_ID,candidate:PIN.candidate,tree:PIN.tree},control:{repository:'vmtct/pino-staff-package-control',repositoryId:T.repositoryId,private:true,defaultBranch:T.branch,workflowId:T.workflowId,workflowPath:CONTROL_PATH,head:'d'.repeat(40),tree:'e'.repeat(40),workflowDigest:'c'.repeat(64)},productRead:{repository:PIN.repository,repositoryId:PRODUCT_ID,credentialIdentityDigest:D,grantDigest:E,permissions:['actions:read','contents:read']},productCIApprovalDigest:D,authorityDigest:E};
 const c=policy.control,admission={schema:'PAP2676_SPLIT_ADMISSION_V1',policyDigest:policyDigest(policy),native:{schema:'PAP2676_PACKAGE_CONTROL_ADMISSION_V1',candidate:PIN.candidate,tree:PIN.tree,controlHead:c.head,controlBranch:c.defaultBranch,workflowDigest:c.workflowDigest,runnerImageVersion:'20261211.1.0',candidateCIRun:SUCCESSOR_CI.runId,candidateCIAttempt:1,candidateCIArtifactId:SUCCESSOR_CI.artifactId,candidateCIApprovalDigest:D,packageApprovalDigest:E,artifactOrigin:'https://syntheticstore.blob.core.windows.net'}};
 const env={GITHUB_ACTIONS:'true',GITHUB_REPOSITORY:c.repository,GITHUB_REPOSITORY_ID:String(c.repositoryId),GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_SHA:c.head,GITHUB_REF:'refs/heads/'+c.defaultBranch,GITHUB_WORKFLOW_REF:c.repository+'/'+c.workflowPath+'@refs/heads/'+c.defaultBranch,GITHUB_WORKFLOW_SHA:c.head,GITHUB_ACTOR:'vmtct',GITHUB_TRIGGERING_ACTOR:'vmtct',RUNNER_ENVIRONMENT:'github-hosted',RUNNER_OS:'Linux',RUNNER_ARCH:'X64',ImageOS:'ubuntu24',ImageVersion:admission.native.runnerImageVersion,GITHUB_RUN_ID:'456',GITHUB_RUN_ATTEMPT:'1'};
 const binding={schema:'PAP2676_PROTECTED_READ_BINDING_V1',purpose:'READ_PINNED_PRODUCT_CI_ONLY',environmentId:T.environmentId,branchRuleId:T.branchRuleId,secretUpdatedAt:updated,policyDigest:policyDigest(policy),runId:456,attempt:1,notBefore:'2026-12-12T02:54:00Z',expiresAt:'2026-12-12T03:09:00Z'};
 const productRepo={id:PRODUCT_ID,full_name:PIN.repository,default_branch:'main',archived:false,disabled:false},controlRepo={id:c.repositoryId,full_name:c.repository,owner:{login:'vmtct'},default_branch:c.defaultBranch,private:true,visibility:'private',archived:false,disabled:false};
 const controlRun={id:456,run_attempt:1,workflow_id:c.workflowId,event:'workflow_dispatch',status:'in_progress',conclusion:null,head_sha:c.head,head_branch:c.defaultBranch,path:c.workflowPath,repository:{id:c.repositoryId,full_name:c.repository},head_repository:{id:c.repositoryId,full_name:c.repository},actor:{login:'vmtct'},triggering_actor:{login:'vmtct'},pull_requests:[]};
 const nativeEnvironment={id:T.environmentId,name:T.environment,can_admins_bypass:false,deployment_branch_policy:{protected_branches:false,custom_branch_policies:true}};
 const branchPolicies={total_count:1,branch_policies:[{id:T.branchRuleId,name:T.branch,type:'branch'}]};
 const secretMetadata={total_count:1,secrets:[{name:T.secretName,updated_at:updated}]};
 const calls=[],transport={run:async id=>{assert.equal(id,SUCCESSOR_CI.runId);calls.push('run');return structuredClone(nativeRun)},list:async id=>{assert.equal(id,SUCCESSOR_CI.runId);calls.push('list');return {total_count:1,artifacts:[structuredClone(artifact)]}},artifact:async id=>{assert.equal(id,SUCCESSOR_CI.artifactId);calls.push('artifact');return structuredClone(artifact)},download:async id=>{assert.equal(id,SUCCESSOR_CI.artifactId);calls.push('download');return Buffer.from(archive)}};
 return {policy,admission,binding,trustedDigest:policyDigest(binding),now:'2026-12-12T02:55:00Z',env,actual:{node:TOOLCHAIN.node,npm:TOOLCHAIN.npm,platform:'linux',arch:'x64'},productRepo,controlRepo,controlRun,nativeEnvironment,branchPolicies,secretMetadata,workflowBytes:Buffer.from(workflowBytes),calls,transport};
}
test('metadata cannot establish credential validity',()=>assert.equal(verifyProtectedMetadata(fixture()).executable,false));
test('fully bound synthetic native context remains HOLD',()=>assert.equal(prepareProtectedRead(fixture()).executable,false));
test('real sealed product archive replay via synthetic transport remains HOLD',async()=>{const f=fixture(),r=await exerciseProtectedRead(f);assert.equal(r.executable,false);assert.equal(r.artifactDigest,SUCCESSOR_CI.archiveDigest);assert.equal(r.artifactId,SUCCESSOR_CI.artifactId);assert.deepEqual(f.calls,['run','list','artifact','download','run','artifact'])});
for(const [n,m] of [
 ['wrong environment',f=>f.nativeEnvironment.id++],
 ['admin bypass enabled',f=>f.nativeEnvironment.can_admins_bypass=true],
 ['branch wildcard',f=>f.branchPolicies.branch_policies[0].name='*'],
 ['tag rule',f=>f.branchPolicies.branch_policies[0].type='tag'],
 ['extra branch',f=>f.branchPolicies.total_count=2],
 ['missing token metadata',f=>f.secretMetadata.total_count=0],
 ['secret value must never be supplied',f=>f.secretMetadata.secrets[0].value='synthetic'],
 ['rotated secret',f=>f.secretMetadata.secrets[0].updated_at='2026-12-12T02:54:01Z'],
 ['wrong workflow id',f=>f.policy.control.workflowId--],
 ['widened grant',f=>f.policy.productRead.permissions=['actions:write','contents:read']],
 ['wrong actor',f=>f.env.GITHUB_TRIGGERING_ACTOR='other'],
 ['wrong run',f=>f.binding.runId++],
 ['rerun',f=>{f.binding.attempt=2;f.env.GITHUB_RUN_ATTEMPT='2';f.controlRun.run_attempt=2}],
 ['expired',f=>f.now=f.binding.expiresAt],
 ['not yet valid',f=>f.now='2026-12-12T02:53:59Z'],
 ['overlong window',f=>f.binding.expiresAt='2026-12-12T03:10:00Z'],
 ['wrong purpose',f=>f.binding.purpose='BUILD_AND_DEPLOY'],
 ['workflow bytes drift',f=>f.workflowBytes[0]^=1]
])test('reject '+n+' before any evidence read',async()=>{const f=fixture();m(f);f.trustedDigest=policyDigest(f.binding);await assert.rejects(exerciseProtectedRead(f),/HOLD_/);assert.deepEqual(f.calls,[])});
test('reject untrusted admission digest',async()=>{const f=fixture();f.trustedDigest=E;await assert.rejects(exerciseProtectedRead(f),/HOLD_PROTECTED_READ_BINDING/);assert.deepEqual(f.calls,[])});
test('reject absent injected transport',async()=>{const f=fixture();delete f.transport;await assert.rejects(exerciseProtectedRead(f),/HOLD_PROTECTED_READ_OFFLINE_TRANSPORT_REQUIRED/)});
test('reject archive corruption without retry',async()=>{const f=fixture();f.transport.download=async()=>{f.calls.push('download');const b=Buffer.from(archive);b[0]^=1;return b};await assert.rejects(exerciseProtectedRead(f),/HOLD_/);assert.equal(f.calls.filter(x=>x==='download').length,1)});