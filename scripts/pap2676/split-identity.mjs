// Split repository identity contract. Offline preparation only, not an authority.
import {createHash} from 'node:crypto';
import {PIN} from './staff-preview-preparation.mjs';
export const PRODUCT_ID=1330753990;
export const CONTROL_PATH='.github/workflows/pap2676-staff-candidate-package.yml';
const fail=x=>{throw Error('HOLD_SPLIT_'+x)};
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(o,k)=>{if(!obj(o)||Object.keys(o).sort().join('|')!==k.slice().sort().join('|'))fail('SCHEMA')};
const id=x=>Number.isSafeInteger(x)&&x>0;
const hex=(x,n)=>typeof x==='string'&&new RegExp('^[a-f0-9]{'+n+'}$').test(x)&&!/^0+$/.test(x);
const canonical=x=>Array.isArray(x)?x.map(canonical):obj(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
export const policyDigest=p=>createHash('sha256').update(JSON.stringify(canonical(p))).digest('hex');
// Policy must be independently pinned by an authorized executor; caller-supplied
// strings, synthetic fixtures and hashes do not confer actual admission.
export function validateSplitPolicy(p){
 exact(p,['schema','mode','product','control','productRead','productCIApprovalDigest','authorityDigest']);
 if(p.schema!=='PAP2676_SPLIT_POLICY_V1'||p.mode!=='OFFLINE_PREPARATION_ONLY'||(!hex(p.authorityDigest,64)||!hex(p.productCIApprovalDigest,64)))fail('POLICY');
 exact(p.product,['repository','repositoryId','candidate','tree']);
 if(p.product.repository!==PIN.repository||p.product.repositoryId!==PRODUCT_ID||p.product.candidate!==PIN.candidate||p.product.tree!==PIN.tree)fail('PRODUCT_IDENTITY');
 const c=p.control;
 exact(c,['repository','repositoryId','private','defaultBranch','workflowId','workflowPath','head','tree','workflowDigest']);
 if(typeof c.repository!=='string'||!/^vmtct\/[a-z0-9][a-z0-9-]{1,99}$/.test(c.repository)||c.repository===PIN.repository||!id(c.repositoryId)||c.repositoryId===PRODUCT_ID||c.private!==true||c.defaultBranch!=='pap2676-control-main'||!id(c.workflowId)||c.workflowId===338354422||c.workflowPath!==CONTROL_PATH||!hex(c.head,40)||c.head===PIN.candidate||!hex(c.tree,40)||c.tree===PIN.tree||!hex(c.workflowDigest,64))fail('CONTROL_IDENTITY');
 const g=p.productRead;exact(g,['repository','repositoryId','credentialIdentityDigest','grantDigest','permissions']);
 if(g.repository!==PIN.repository||g.repositoryId!==PRODUCT_ID||!hex(g.credentialIdentityDigest,64)||!hex(g.grantDigest,64)||!Array.isArray(g.permissions)||g.permissions.length!==2||[...g.permissions].sort().join('|')!=='actions:read|contents:read')fail('READ_GRANT');
 return structuredClone(p);
}
export function verifySplitRepos(p,product,control){
 const x=validateSplitPolicy(p),c=x.control;
 if(product?.id!==PRODUCT_ID||product?.full_name!==PIN.repository||product?.default_branch!=='main'||product?.archived!==false||product?.disabled!==false)fail('PRODUCT_PROVIDER');
 if(control?.id!==c.repositoryId||control?.full_name!==c.repository||control?.private!==true||control?.default_branch!==c.defaultBranch||control?.archived!==false||control?.disabled!==false)fail('CONTROL_PROVIDER');
 return Object.freeze({state:'HOLD_INDEPENDENT_ADMISSION',executable:false,policyDigest:policyDigest(x)});
}
export function splitManifestIdentity(p,control){
 const x=validateSplitPolicy(p),c=x.control;
 if(control.head!==c.head||control.workflowDigest!==c.workflowDigest||!id(control.runId)||!id(control.attempt))fail('CONTROL_BINDING');
 return Object.freeze({controlRepository:c.repository,controlRepositoryId:c.repositoryId,controlBranch:c.defaultBranch,controlWorkflowId:c.workflowId,controlTree:c.tree,splitPolicyDigest:policyDigest(x)});
}
export function verifySplitControlRun(p,run,control,{terminal=true}={}){
 const x=validateSplitPolicy(p),c=x.control;
 splitManifestIdentity(x,control);
 if(run?.id!==control.runId||run?.run_attempt!==control.attempt||run?.workflow_id!==c.workflowId||run?.head_sha!==c.head||run?.head_branch!==c.defaultBranch||run?.path!==c.workflowPath||run?.event!=='workflow_dispatch'||run?.actor?.login!=='vmtct'||run?.triggering_actor?.login!=='vmtct'||run?.repository?.id!==c.repositoryId||run?.repository?.full_name!==c.repository||run?.head_repository?.id!==c.repositoryId||run?.head_repository?.full_name!==c.repository||!Array.isArray(run?.pull_requests)||run.pull_requests.length!==0||(terminal?(run.status!=='completed'||run.conclusion!=='success'):(run.status!=='in_progress'||run.conclusion!==null)))fail('CONTROL_RUN');
 return true;
}
export function verifySplitArtifactIdentity(p,run,artifact){
 const c=validateSplitPolicy(p).control,r=artifact?.workflow_run;
 if(r?.id!==run.id||r?.repository_id!==c.repositoryId||r?.head_repository_id!==c.repositoryId||r?.head_branch!==c.defaultBranch||r?.head_sha!==c.head)fail('ARTIFACT_REPOSITORY');
 return true;
}

// Distinct immutable product CI admission; never qualify control-run metadata as product CI.
export function verifySplitProductCI(p,raw,checked){
 const x=validateSplitPolicy(p);
 if(raw.run?.workflow_id!==338354422||raw.run?.repository?.id!==PRODUCT_ID||raw.run?.head_repository?.id!==PRODUCT_ID||raw.artifact?.workflow_run?.repository_id!==PRODUCT_ID||raw.artifact?.workflow_run?.head_repository_id!==PRODUCT_ID||raw.artifact?.workflow_run?.head_branch!==PIN.branch||checked.runId!==48789973888||checked.attempt!==1||checked.artifactId!==16524983763||raw.archive?.length!==294||checked.artifactDigest!=='e457ded8056e02959fd742b0849ebb481f208921f850a38cb4c945b066a3a645'||checked.buildDigest!=='e18af56fe0b05560d8fb15d0ac2b58f5ea61f3471c3c54b867c32d8b1702ad10'||checked.approvalDigest!==x.productCIApprovalDigest)fail('PRODUCT_CI');
 return true;
}
