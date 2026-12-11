# PINO Staff package control — source review only

PAP-2676 + PAP-2418. This repository is an isolated control-source lane, not a product repository or deployment operator. It contains no product Git history, source checkout, credentials, real Staff data, or executable hosted workflow.

- Observed private control repository: vmtct/pino-staff-package-control (1492808654).
- Proposed default branch: pap2676-control-main. The actual remote branch and workflow identity are not yet registered.
- Product candidate and verified native CI provenance are pinned by the inherited source; the package must be built once and independently verified. The existing CI artifact is provenance only, not a deployment package.
- `scripts/pap2676/bootstrap-target.json` records the observed identity but leaves execution pins and credentials unbound. Synthetic test fixtures are not authority.
- The only workflow is manual, read-only and job-disabled. Do not activate, dispatch, or add secrets without separate exact admission.
- Any future real entrypoint must independently verify the native control repository, actual branch/workflow/run/attempt, source and artifact provenance, trusted product read-only grant, protected execution, and external package readback. It must use the exact target binding rather than treat arbitrary policy inputs as authority. No live Staging, ACL, Core, or Production effects are admitted.

Run portable bootstrap tests locally: node --test scripts/pap2676/bootstrap-identity.test.mjs

The preceding 196-test split source qualification uses isolated local fixtures and real product CI metadata/ZIP. Those fixtures, artifacts, and product checkout remain outside this repository. The bootstrap tests exercise the new repository identity boundary, not a real hosted build.
