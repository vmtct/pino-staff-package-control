import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {BOOTSTRAP_TARGET,verifyBootstrapTarget,requireBoundControlPolicy} from './bootstrap-identity.mjs';
import {PIN} from './staff-preview-preparation.mjs';
import {PRODUCT_ID,CONTROL_PATH} from './split-identity.mjs';
// The target repository ID was observed from the actual provider. Workflow/head,
// grants and authority below are deliberately synthetic fixtures, never admission.
const fixture=()=>({full_name:BOOTSTRAP_TARGET.repository,id:BOOTSTRAP_TARGET.repositoryId,owner:{login:'vmtct'},private:true,visibility:'private',archived:false,disabled:false,default_branch:BOOTSTRAP_TARGET.defaultBranch});
const policy=()=>({schema:'PAP2676_SPLIT_POLICY_V1',mode:'OFFLINE_PREPARATION_ONLY',product:{repository:PIN.repository,repositoryId:PRODUCT_ID,candidate:PIN.candidate,tree:PIN.tree},control:{repository:BOOTSTRAP_TARGET.repository,repositoryId:BOOTSTRAP_TARGET.repositoryId,private:true,defaultBranch:BOOTSTRAP_TARGET.defaultBranch,workflowId:9999999,workflowPath:CONTROL_PATH,head:'a'.repeat(40),tree:'b'.repeat(40),workflowDigest:'c'.repeat(64)},productRead:{repository:PIN.repository,repositoryId:PRODUCT_ID,credentialIdentityDigest:'d'.repeat(64),grantDigest:'e'.repeat(64),permissions:['actions:read','contents:read']},productCIApprovalDigest:'f'.repeat(64),authorityDigest:'a'.repeat(64)});
test('observed target identity gives HOLD only',()=>assert.equal(verifyBootstrapTarget(fixture()).executable,false));
test('future synthetic bound policy still grants no authority',()=>assert.equal(requireBoundControlPolicy(policy(),fixture()).executable,false));
for(const [n,m] of [['different id',r=>r.id++],['different name',r=>r.full_name='vmtct/pino-release-control'],['public',r=>r.private=false],['visibility drift',r=>r.visibility='public'],['wrong owner',r=>r.owner.login='other'],['archived',r=>r.archived=true],['disabled',r=>r.disabled=true]])test('reject '+n,()=>{const r=fixture();m(r);assert.throws(()=>verifyBootstrapTarget(r),/HOLD_BOOTSTRAP/);});
test('reject provider default branch mismatch',()=>{const r=fixture();r.default_branch='main';assert.throws(()=>requireBoundControlPolicy(policy(),r),/HOLD_BOOTSTRAP/);});
test('reject policy control repo drift',()=>{const p=policy();p.control.repository='vmtct/pino-other';assert.throws(()=>requireBoundControlPolicy(p,fixture()),/HOLD_BOOTSTRAP/);});
test('reject policy repo ID drift',()=>{const p=policy();p.control.repositoryId++;assert.throws(()=>requireBoundControlPolicy(p,fixture()),/HOLD_BOOTSTRAP/);});
test('reject widened product permission',()=>{const p=policy();p.productRead.permissions=['actions:write','contents:read'];assert.throws(()=>requireBoundControlPolicy(p,fixture()),/HOLD_/);});
test('unbound policy cannot authorize',()=>assert.throws(()=>requireBoundControlPolicy(JSON.parse(readFileSync(new URL('./split-policy.unbound.json',import.meta.url))),fixture()),/HOLD_/));
test('bootstrap workflow is inert manual-only, read-only, no secrets',()=>{const s=readFileSync(new URL('../../.github/workflows/pap2676-staff-candidate-package.yml',import.meta.url),'utf8');assert.match(s,/if: \$\{\{ false \}\}/);assert.match(s,/workflow_dispatch:/);assert.doesNotMatch(s,/^\s+(push|pull_request|workflow_run|issues|schedule):/m);assert.doesNotMatch(s,/^\s+(contents|actions|deployments|id-token|pull-requests): write/m);assert.doesNotMatch(s,/secrets\./);});
test('bootstrap target manifest retains unbound execution identity',()=>{const x=JSON.parse(readFileSync(new URL('./bootstrap-target.json',import.meta.url)));assert.deepEqual(x.controlTarget,BOOTSTRAP_TARGET);assert.equal(x.state,'HOLD_UNBOUND');for(const k of ['controlHead','controlTree','workflowId','productRead','authorityDigest'])assert.equal(x[k],null);assert.equal(x.product.repositoryId,PRODUCT_ID);assert.equal(x.product.candidate,PIN.candidate);});
