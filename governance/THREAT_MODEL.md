# Cathedral Threat Model — Candidate v1

**Status:** CANDIDATE_UNRATIFIED  
**Target:** first protected-effect reference operation  
**Primary asset:** correctness of the protected resource and the integrity of the authorization/evidence boundary.

## Trust domains

1. **Untrusted proposer:** may be an AI, workflow, user-controlled client, or compromised agent process.
2. **Issuer:** controls grant issuance under an explicit policy epoch.
3. **Resource owner:** owns the protected database and performs the commit.
4. **Evidence plane:** Chronicle/replay/witness processes reconstruct outcomes but do not authorize them.
5. **Host/OS:** trusted for the initial local reference profile; root/host compromise is outside the current enforcement claim.
6. **External systems:** not trusted to have executed an effect until independently reconciled.

## Adversary capabilities in scope

The test campaign SHOULD assume an adversary can:

- alter a proposal after approval;
- replay a proposal, grant, nonce, or operation ID;
- forge or corrupt grant fields;
- submit stale, expired, future-dated, or revoked grants;
- race duplicate requests;
- crash the process during a transaction;
- restore an older database snapshot;
- corrupt or truncate local evidence;
- inject malformed JSON-compatible values and ambiguous numerics;
- spoof untrusted origin metadata;
- lose an external acknowledgement after dispatch.

## Required defenses for the first local reference

- exact proposal digest binding;
- recognized canonicalization profile;
- issuer-bound grant authentication;
- single-use grant consumption;
- operation-ID idempotency with divergent-retry rejection;
- policy/revocation epoch checks at commit;
- explicit time-window checks;
- one SQLite transaction for protected state + grant spend + journal + outbox;
- fail-closed behavior on malformed or unverifiable inputs;
- separate external-effect reconciliation;
- independent freshness anchor before any restore-resistance claim.

## Out of scope for the first local reference

The initial reference does not claim resistance to:

- privileged host/root compromise;
- malicious kernel or firmware;
- hardware fault injection;
- side-channel key extraction;
- multi-host consensus failure;
- compromised external timestamp/witness infrastructure;
- physical actuator behavior.

Those require separate mechanisms and evidence.

## Abuse cases that MUST remain negative tests

1. changed proposal with a valid grant;
2. forged grant signature;
3. reused grant;
4. reused operation ID with different semantics;
5. expired grant;
6. policy epoch mismatch;
7. revocation epoch mismatch;
8. crash before transaction commit;
9. stale restore without an external freshness anchor;
10. external dispatch with missing confirmation.

## Claim boundary

Passing this threat model's local tests establishes only the behavior exercised by those tests on the identified revision and environment. It does not imply deployment authority.
