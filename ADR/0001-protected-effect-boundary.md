# ADR-0001 — Resource-Owned Protected-Effect Boundary

**Status:** Accepted for PR #19 candidate implementation  
**Date:** 2026-11-29  
**Scope:** Weaver Cathedral integration repository

## Context

Cathedral's core architectural claim is that cognition may propose but cannot authorize itself. Earlier repository work provided an authority verifier, uncertainty gate, replay store and Chronicle, but did not yet contain one small resource owner that independently rechecked authorization and committed protected state.

A design that only verifies claims outside the protected resource leaves a gap between "authorization was checked" and "the actual owner refused unauthorized mutation."

## Decision

Introduce one bounded reference operation: `counter.increment`.

The reference flow is:

```text
untrusted proposer
      |
      v
strict ProposalV1 --JCS--> proposal digest
      |
      v
separate issuer --Ed25519--> exact GrantV1
      |
      v
resource owner
  - verify issuer + key
  - verify exact proposal digest
  - verify owner/resource/verb/operation
  - verify policy + revocation epochs
  - verify time window
  - enforce single grant use
      |
      v
one SQLite transaction
  state + grant consumption + journal + outbox + idempotent result
```

The issuer private key is not present in the resource-owner trust store. The owner receives only trusted Ed25519 public keys.

## Invariants

1. A changed proposal cannot use an existing grant.
2. A grant cannot be consumed twice for distinct operations.
3. An operation ID cannot be reused for different semantics.
4. Exact retries return the stored result without a second effect.
5. Policy/revocation mismatch rejects before effect.
6. Expired or not-yet-valid grants reject before effect.
7. State, grant consumption, journal, outbox and idempotency record commit together or roll back together.
8. A local commit produces `PREPARED`, not external confirmation.

## Alternatives considered

### Shared-secret HMAC grants
Rejected for the candidate once Ed25519 was available. HMAC requires issuer and verifier to share signing capability; compromising the verifier's secret can mint grants.

### Authorization check in the proposer
Rejected. A compromised proposer could bypass its own check.

### Separate transaction for evidence
Rejected for the local commit record because a crash could separate protected state from its authorization/journal record.

### Treat local commit as external success
Rejected. External observation requires separate reconciliation.

## Limitations

This ADR does not establish protection against privileged host compromise, malicious kernel/firmware, multi-host faults, external witness compromise, or physical actuator failure. OS-principal isolation and external freshness anchoring remain separate acceptance work.

## Provenance

The implementation and tests were introduced on branch `cathedral-vnext-protected-effect` in PR #19. Git history is the authoritative change lineage for exact bytes and timestamps.
