# PR #19 Protected-Effect Evidence Record — 2026-11-30

**Evidence class:** repository CI observation  
**Claim scope:** first local protected-effect reference only  
**Source revision:** `b3f138f533fb9d7f8adbe1a243c582faf0a9c5b4`  
**Workflow:** CI run #112, run id `46328064363`  
**Workflow result:** PASS  
**Witness status:** W0 — same repository/origin administrative domain; independent reproduction absent  
**Operational authority:** O0 / HOLD

## Observed results on the bound source revision

The following jobs completed successfully in CI run #112:

- `authority-spine (3.11)`
- `authority-spine (3.12)`
- `authority-spine (3.13)`
- `linux-protected-effect-isolation`
- `claim-audit`
- `bundle-determinism`

Across the Python matrix, the repository observed:

1. the full pytest suite completed successfully;
2. the existing authority-spine demonstration completed successfully;
3. the existing authority evidence bundle built and verified;
4. `protected_effect_001` built and verified;
5. the protected-effect artifacts were reproduced across Python 3.11, 3.12 and 3.13;
6. cross-version byte comparison completed successfully for the declared deterministic protected-effect files;
7. fresh-process crash checkpoints at `after_grant`, `after_state`, `after_journal` and `after_outbox` returned through the expected abrupt-process path, after which reopening the SQLite owner showed no partial protected state, consumed grant, journal, outbox or idempotency record;
8. the Linux isolation specimen completed using distinct proposer, issuer and owner UIDs;
9. under that specimen, direct attempts by the proposer to write the protected database or read the issuer private seed were denied, the issuer could not directly write the protected database, and the owner could not read the issuer private seed;
10. the repository claim audit completed successfully.

## Scoped gate interpretation

### C-MVP-01 — SCOPED_PASS

Observed for the declared Linux unprivileged-UID model. This does not cover root, kernel, firmware or privileged-host compromise.

### C-MVP-02 — SCOPED_PASS

The resource owner accepts only the configured issuer/key pair and verifies an Ed25519 signature over an exact grant that binds the proposal digest, resource, verb, operation, principal, owner, epochs, nonce and validity window. Forged signatures, unknown issuers, unknown keys and changed proposals are negative tests.

Key provisioning, rotation and deployment custody remain future work.

### C-MVP-03 — SCOPED_PASS

For the SQLite reference owner, protected state, grant consumption, journal, outbox and idempotent result are one transaction. Both exception injection and abrupt fresh-process termination were exercised at four checkpoints before commit without an observed partial transaction.

This does not establish guarantees outside the declared SQLite/host/storage assumptions.

## Gates not promoted by this record

- C-MVP-04 remains PARTIAL: expiry and epoch mismatch paths are exercised, but a dedicated concurrent revocation-vs-commit race specification and campaign remain.
- C-MVP-05 remains OPEN: external effect reconciliation is not implemented beyond PREPARED outbox state.
- C-MVP-06 remains PARTIAL: assurance-bearing receipt authenticity remains a separate contract.
- C-MVP-07 remains PARTIAL: strict ProposalV1/schema/canonicalization checks exist, but broader property/fuzz coverage remains.
- C-MVP-08 remains OPEN: no distinct external operator has reproduced the pinned package.
- C-MVP-09 remains OPEN unless and until a physical claim is made and measured.
- C-MVP-10 remains PARTIAL: claim audit exists, but protected-effect promotion still requires an explicit governance decision.

## Evidence boundary

This record binds observed repository CI results to the exact source revision above. Later documentation commits do not retroactively change the bytes that run #112 exercised. This record does not promote the portfolio beyond its current R4 / E2 / W0 / O0 / HOLD posture.
