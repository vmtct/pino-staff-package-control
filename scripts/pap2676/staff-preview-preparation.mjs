// PAP-2676/PAP-2418. Offline PREPARATION ONLY; no provider, network, CLI or auth adapter.
// This module cannot admit execution. All evidence is declarative and must be independently
// verified by a future protected orchestrator before any actual effect.
import {createHash} from 'node:crypto';
export const PIN=Object.freeze({
 repository:'vmtct/pino-team-os',
 candidate:'0d52c530b383a1c37c4e8bce1d2ac77c22e5ba94',
 parent:'48483eb02b309cd839b83c454fdb4b840bae83e5',
 mainBase:'cac3bda8a2648f4b5134c84241e0034ea5b1b9e2',
 tree:'05e8555cd761b5a559ac41cbc55e6cb437ed45d7',
 branch:'pap2676-combined-staff-m1b-tdd-0d52c53',
 preparation:'9f1490087c04a65d175ead60f53e7364eecd7fe00f6ce5590bd713db1df141e4',
 baseConfig:'f83b61a89086265a1fc02a1a8ce8c2a87e7050f5aa4beac846e6617eb9eed100',
 localBuild:'63c5009e1b103039803b12c668b5e92b8022bd24ef81beb6e2dcda8e5245bbbf',
 worker:'pino-team-os-staging',
 entry:'worker.ho-staging.mjs',
 origin:'https://ho.staging.pinohouse.art',
 path:'/ho/staff',
 fixture:'STAFF-MOCK-001',
 trigger:'c53ef8a0-d035-4536-9393-aac1fcf1d40e'
});
const fail=(reason)=>{throw new Error('HOLD_'+reason)};
const object=(x)=>!!x&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(o,keys)=>{if(!object(o)||Object.keys(o).sort().join('|')!==[...keys].sort().join('|'))fail('SCHEMA')};
const issha=(x)=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isuuid=(x)=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x);
const evidence=(s)=>issha(s)&&!/^0+$/.test(s);
const hash=(b)=>createHash('sha256').update(b).digest('hex');
const canonical=(x)=>Array.isArray(x)?x.map(canonical):object(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
// The supplied plan is deliberately non-executable. No authorization booleans accepted.
export function prepareStaffPreview(plan,baseConfigBytes){
 exact(plan,['mode','repository','candidate','parent','tree','branch','preparation','worker','origin','path','fixture','baseConfig','localBuild','registration','ci','coordination','actor','baseline','rollback']);
 for(const k of ['repository','candidate','parent','tree','branch','preparation','worker','origin','path','fixture','baseConfig','localBuild'])if(plan[k]!==PIN[k])fail('PIN_'+k);
 if(plan.mode!=='OFFLINE_PREPARATION_ONLY')fail('MODE');
 exact(plan.registration,['refSha','refTree','triggerId','exclusion','receiptDigest']);
 if(plan.registration.refSha!==PIN.candidate||plan.registration.refTree!==PIN.tree||plan.registration.triggerId!==PIN.trigger||plan.registration.exclusion!==PIN.branch||!evidence(plan.registration.receiptDigest))fail('REGISTRATION');
 exact(plan.ci,['candidate','workflowDigest','runId','artifactDigest','receiptDigest']);
 if(plan.ci.candidate!==PIN.candidate||typeof plan.ci.runId!=='string'||!/^[1-9][0-9]{0,19}$/.test(plan.ci.runId)||![plan.ci.workflowDigest,plan.ci.artifactDigest,plan.ci.receiptDigest].every(evidence))fail('CI');
 exact(plan.coordination,['writerLeaseDigest','trainClearanceDigest','environmentProtectionDigest','separateAdmissionDigest']);
 if(!Object.values(plan.coordination).every(evidence))fail('COORDINATION');
 exact(plan.actor,['identityDigest','sessionProofDigest','surface','permissions','fixture']);
 if(plan.actor.surface!=='HO'||plan.actor.fixture!==PIN.fixture||!evidence(plan.actor.identityDigest)||!evidence(plan.actor.sessionProofDigest)||!Array.isArray(plan.actor.permissions)||plan.actor.permissions.length!==2||[...plan.actor.permissions].sort().join('|')!=='staff.compensation.manage|team.bo.access')fail('ACTOR');
 exact(plan.baseline,['teamStaging','coreStaging','teamProduction','coreProduction','providerReadbackDigest']);
 if(!['teamStaging','coreStaging','teamProduction','coreProduction'].every(k=>isuuid(plan.baseline[k]))||new Set(['teamStaging','coreStaging','teamProduction','coreProduction'].map(k=>plan.baseline[k])).size!==4||!evidence(plan.baseline.providerReadbackDigest))fail('BASELINE');
 exact(plan.rollback,['worker','previousVersion','flagRestoration','cleanupAuthorityDigest']);
 if(plan.rollback.worker!==PIN.worker||plan.rollback.previousVersion!==plan.baseline.teamStaging||plan.rollback.flagRestoration!=='REMOVE_COMBINED_FLAG'||!evidence(plan.rollback.cleanupAuthorityDigest))fail('ROLLBACK');
 if(!(baseConfigBytes instanceof Uint8Array)||hash(baseConfigBytes)!==PIN.baseConfig)fail('CONFIG_BYTES');
 let cfg;try{cfg=JSON.parse(Buffer.from(baseConfigBytes).toString('utf8'))}catch{fail('CONFIG_PARSE')}
 if(!object(cfg)||cfg.name!==PIN.worker||cfg.main!==PIN.entry||!object(cfg.vars)||cfg.vars.APP_ENV!=='staging'||cfg.vars.STAFF_M1_REVIEW!=='enabled'||Object.hasOwn(cfg.vars,'STAFF_COMBINED_M1B_REVIEW'))fail('CONFIG_SCOPE');
 // A diff descriptor, not a runnable config, command, workflow or provider payload.
 // A future orchestrator must independently read/validate every claimed evidence digest,
 // prove candidate CI + artifact provenance, enforce actual locks and exact admission,
 // verify a new provider baseline immediately before effects, and perform cleanup.
 return Object.freeze({
  kind:'STAFF_PREVIEW_PREPARATION',
  state:'HOLD_NO_EXECUTION_AUTHORITY',
  executable:false,
  planDigest:hash(Buffer.from(JSON.stringify(canonical(plan)))),
  baseConfigDigest:PIN.baseConfig,
  target:PIN.worker,
  route:PIN.origin+PIN.path,
  fixture:PIN.fixture,
  proposedOnly:{path:['vars','STAFF_COMBINED_M1B_REVIEW'],before:'ABSENT',after:'enabled',restore:'REMOVE'},
  priorServingVersion:plan.baseline.teamStaging,
  independentlyVerify:['exact registered ref/tree','actual trigger exclusion and no unexpected runs','protected candidate CI and artifact bytes','global writer exclusion and P0 clearance','real authorized HO principal and client recheck','fresh provider baseline/CAS and rollback','separate exact Founder hosted execution admission'],
  forbidden:['PR','merge','Production','live ACL','real Staff writes','auth bypass','new public ingress','automatic workflow dispatch']
 });
}
