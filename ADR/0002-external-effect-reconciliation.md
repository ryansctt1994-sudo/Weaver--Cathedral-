# ADR-0002 — External-Effect Reconciliation

**Status:** Candidate implementation decision  
**Date:** 2026-11-30  
**Scope:** Weaver Cathedral protected-effect reference

## Context

A successful local protected transaction proves only that Cathedral committed its own state. It does not prove that a remote service, actuator, API, queue consumer, or other external system received or applied the intended effect.

Treating a local commit as external success would collapse two different facts:

```text
COMMITTED_LOCAL != OBSERVED_EXTERNAL
```

The ambiguity is most important when a remote system may apply an operation but the acknowledgement is lost.

## Decision

External effects use an explicit state machine:

```text
PREPARED
   |
   v
DISPATCHED
   |
   +---------------------+
   |          |          |
   v          v          v
CONFIRMED  REJECTED  UNKNOWN_EFFECT
                         |
                         +------> CONFIRMED
                         |
                         +------> REJECTED
```

### PREPARED

The local protected transaction created a durable outbox item. Nothing about the remote world is inferred.

### DISPATCHED

A durable dispatch identifier has been assigned and the outbox transition has been journaled. This records dispatch intent, not remote receipt.

### UNKNOWN_EFFECT

A transport loss, missing acknowledgement, or inconclusive observation prevents Cathedral from deciding whether the remote effect occurred. The state remains unresolved.

### CONFIRMED / REJECTED

These are terminal states for this reference profile. They require an explicit recorded observation with an evidence digest.

## Idempotency rule

A single outbox item binds exactly one `dispatch_id`.

An exact retry returns the same dispatch identity and payload. A different dispatch ID for the same outbox item is rejected.

The remote adapter is still required to honor that dispatch ID as an idempotency key or provide an independently queryable status. Cathedral does not claim general exactly-once external effects.

## Observation rule

Every observation binds:

- `outbox_id`
- `observation_id`
- observed status
- evidence digest
- observation time

Observation IDs are immutable. Reusing one with different status or evidence is rejected.

An `UNKNOWN_EFFECT` may later resolve through a new observation. A terminal `CONFIRMED` or `REJECTED` cannot be rewritten by a later conflicting observation.

## Atomicity boundary

Local protected commit atomicity remains separate from external-effect state.

Dispatch and observation transitions are themselves durable SQLite transactions and append journal records, but no database transaction can atomically encompass an arbitrary remote system.

## Claim boundary

This mechanism provides explicit state accounting under the reference profile. It does not establish that an observation source is independent or truthful; evidence authentication and custody remain separate assurance requirements.
