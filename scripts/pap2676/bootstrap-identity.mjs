// Source-only binding to the observed private control repository.
// Not an authorization source. No provider access or real executor here.
import {validateSplitPolicy} from './split-identity.mjs';
export const BOOTSTRAP_TARGET=Object.freeze({repository:'vmtct/pino-staff-package-control',repositoryId:1492808654,private:true,defaultBranch:'pap2676-control-main'});
const fail=x=>{throw Error('HOLD_BOOTSTRAP_'+x)};
export function verifyBootstrapTarget(repo){
 if(repo?.full_name!==BOOTSTRAP_TARGET.repository||repo?.id!==BOOTSTRAP_TARGET.repositoryId||repo?.owner?.login!=='vmtct'||repo?.private!==true||repo?.visibility!=='private'||repo?.archived!==false||repo?.disabled!==false)fail('REPO_IDENTITY');
 return Object.freeze({state:'HOLD_REGISTRATION_OR_ADMISSION',executable:false});
}
export function requireBoundControlPolicy(policy,repo){
 verifyBootstrapTarget(repo);
 const p=validateSplitPolicy(policy),c=p.control;
 if(c.repository!==BOOTSTRAP_TARGET.repository||c.repositoryId!==BOOTSTRAP_TARGET.repositoryId||c.private!==true||c.defaultBranch!==BOOTSTRAP_TARGET.defaultBranch||repo.default_branch!==c.defaultBranch)fail('CONTROL_BINDING');
 return Object.freeze({state:'HOLD_INDEPENDENT_HOSTED_ADMISSION',executable:false,policy:p});
}
