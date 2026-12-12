// PAP-2676: public control-plane qualification only.
// This is not a credential-bearing runner, artifact producer, or release authority.
// Keep all existing private split-repository validators unchanged.
import {createHash} from 'node:crypto';
export const PUBLIC_CONTROL=Object.freeze({
 repository:'vmtct/pino-staff-package-control',repositoryId:1492808654,
 branch:'pap2676-control-main',defaultHead:'920a22917ff93a4a1a51e7969a26f4dc33100527',
 workflowId:450529673,workflowPath:'.github/workflows/pap2676-staff-candidate-package.yml',
 workflowDigest:'6073e267e8d1dae2e9eff06f83fad063c1f7e6336c5029db51f49c00f0af5497',
 rulesetId:29345676,environmentId:30487826758,branchRuleId:70595760
});
const fail=x=>{throw Error('HOLD_PUBLIC_CONTROL_'+x)};
const array=x=>Array.isArray(x);
const hash=b=>createHash('sha256').update(b).digest('hex');
export function verifyPublicControlBoundary(input){
 const t=PUBLIC_CONTROL,{repo,defaultRef,ruleset,workflows,workflowBytes,runCount,artifactCount,environment,branchPolicies,workflowPermissions}=input;
 if(repo?.id!==t.repositoryId||repo.full_name!==t.repository||repo.owner?.login!=='vmtct'||repo.private!==false||repo.visibility!=='public'||repo.default_branch!==t.branch||repo.archived!==false||repo.disabled!==false)fail('REPOSITORY');
 if(defaultRef?.ref!=='refs/heads/'+t.branch||defaultRef.object?.type!=='commit'||defaultRef.object?.sha!==t.defaultHead)fail('DEFAULT_REF');
 const c=ruleset?.conditions?.ref_name,rs=ruleset?.rules;
 if(ruleset?.id!==t.rulesetId||ruleset.target!=='branch'||ruleset.enforcement!=='active'||!array(ruleset.bypass_actors)||ruleset.bypass_actors.length!==0||
    !array(c?.include)||c.include.length!==1||c.include[0]!=='refs/heads/'+t.branch||!array(c.exclude)||c.exclude.length!==0||
    !array(rs)||rs.length!==3||rs.map(r=>r?.type).sort().join('|')!=='deletion|non_fast_forward|required_linear_history')fail('RULESET');
 const w=workflows?.workflows;
 if(workflows?.total_count!==1||!array(w)||w.length!==1||w[0]?.id!==t.workflowId||w[0].path!==t.workflowPath||w[0].state!=='active'||
    !Buffer.isBuffer(workflowBytes)||hash(workflowBytes)!==t.workflowDigest)fail('WORKFLOW');
 // The exact existing workflow is job-disabled; active is registration only.
 // Any hosted run or uploaded artifact requires a different separately qualified contract.
 if(runCount!==0||artifactCount!==0)fail('PUBLIC_EXECUTION_OR_ARTIFACT');
 if(workflowPermissions?.default_workflow_permissions!=='read'||workflowPermissions.can_approve_pull_request_reviews!==false)fail('WORKFLOW_PERMISSIONS');
 const p=branchPolicies?.branch_policies,e=environment;
 if(e?.id!==t.environmentId||e.can_admins_bypass!==false||e.deployment_branch_policy?.custom_branch_policies!==true||e.deployment_branch_policy?.protected_branches!==false||
    branchPolicies?.total_count!==1||!array(p)||p.length!==1||p[0]?.id!==t.branchRuleId||p[0].name!==t.branch||p[0].type!=='branch')fail('ENVIRONMENT');
 return Object.freeze({state:'PUBLIC_CONTROL_METADATA_ONLY',executable:false,credentialUse:false,privateArtifactEgress:false,privateExecutionRequired:true,repositoryId:t.repositoryId,rulesetId:t.rulesetId,defaultHead:t.defaultHead});
}
