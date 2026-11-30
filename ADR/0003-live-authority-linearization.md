# ADR-0003 — Live Authority Linearization for TX-AUTH-001

**Status:** Candidate implementation decision  
**Date:** 2026-11-30  
**Scope:** Cathedral protected-effect reference profile  
**Portfolio posture:** R4 / E2 / W0 / O0 / HOLD unchanged

## Context

The protected-effect reference already binds a signed grant to an exact proposal and commits protected state, grant consumption, journal, outbox, and idempotent result in one SQLite transaction.

A remaining race exists if the resource owner accepts a caller-supplied view of policy or revocation state. A grant can be valid at an earlier check while authority changes before the protected effect linearizes.

TX-AUTH-001 therefore requires the resource owner to own the authority state used by the commit.

## Decision

For the governed profile, the resource owner stores:

- policy epoch;
- revocation epoch;
- current environment hash.

The owner reads those values after `BEGIN IMMEDIATE` in the same transaction that may commit the protected effect.

Once resource-owned authority state is configured, caller-supplied epoch values do not control the decision.

The ordering contract is:

```text
revocation transaction commits first
    -> later protected transaction reads the new epoch
    -> stale grant is refused

protected transaction obtains the serialization order first
    -> it reads the still-current epoch
    -> it may commit exactly once
    -> a later revocation is non-retroactive
```

This defines ordering rather than claiming that revocation has absolute priority over an effect that already linearized.

## Governing invariant

For any new protected effect at resource-owner linearization point L:

```text
grant.policy_epoch       == owner.policy_epoch(L)
grant.revocation_epoch   == owner.revocation_epoch(L)
proposal.environment_hash == owner.environment_hash(L)
```

together with the existing issuer, signature, proposal digest, resource, verb, operation, validity-window, single-use, and idempotency checks.

If any required predicate is false, no new protected effect commits.

## Evidence binding

Authority-state changes are recorded in a separate append-ordered `authority_events` table in the same SQLite store. The event records:

- event sequence;
- owner identity;
- change kind;
- resulting policy epoch;
- resulting revocation epoch;
- resulting environment hash;
- actor identity;
- reason;
- recorded time.

This makes revocation a first-class durable state transition rather than an unrecorded mutable flag.

It is still local evidence. External freshness and independently controlled custody remain separate work.

## Deterministic race campaign

The TX-AUTH-001 test campaign requires both schedules:

1. **Revocation-first.** The revocation transaction holds the SQLite writer serialization point while the effect waits. After revocation commits, the waiting effect must refuse.
2. **Effect-first.** The protected transaction holds the serialization point after reading live authority while revocation waits. The effect may commit once; revocation then advances the epoch and cannot retroactively erase that committed history.

The campaign also checks:

- stale caller epoch values cannot override owner state;
- a changed owner environment hash refuses an old proposal;
- authority epoch rollback is refused;
- revocation survives reopen;
- exact retry after a prior commit returns the stored result without a second effect.

## Time semantics not closed by this ADR

This ADR freezes **revocation ordering**, not a stronger wall-clock guarantee.

The current reference evaluates grant validity against the supplied `now` during the protected transaction. It does not prove that a grant remains unexpired until storage hardware reports the final durable commit.

Therefore this ADR does not claim:

```text
grant valid continuously through durable-commit acknowledgement
```

A stronger expiry contract requires a separately defined trusted clock and temporal linearization rule.

## Limits

This candidate does not establish:

- external freshness across full database rollback;
- resistance to a privileged host that can rewrite the database or process;
- multi-host transaction ordering;
- trusted-clock semantics;
- external-effect observation authenticity;
- authenticated authority-state updater identity (the current `actor_id` is recorded metadata, not cryptographic proof of revoker authority);
- distinct-operator reproduction;
- deployment authority.

No evidence or authority promotion follows from this ADR alone.
