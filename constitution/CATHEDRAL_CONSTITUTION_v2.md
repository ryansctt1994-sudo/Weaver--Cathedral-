# Cathedral Constitution v2 — Candidate Constitutional Contract

**Status:** CANDIDATE_UNRATIFIED  
**Scope:** Weaver Cathedral integration repository  
**Authority:** This document constrains repository claims and candidate execution paths. It does not grant deployment authority.

## 1. Prime invariant

No mechanism may silently transform capability, uncertainty, evidence, consensus, or symbolic coherence into authority.

## 2. Constitutional separations

The implementation SHALL preserve these distinctions:

- capability != authority
- evidence != authority
- signature != truth
- local commit != external observation
- integrity != freshness
- replayability != legitimacy
- model agreement != human authorization
- formal result != implementation qualification
- unknown != success

## 3. Roles

### MIND
May propose, reason, abstain, and explain. It SHALL NOT possess protected-resource write credentials, issuer credentials, or evidence-custody authority.

### MRO / canonical identity
May deterministically bind a typed proposal to bytes and a digest. It SHALL NOT authorize execution.

### GATE / issuer
May issue a bounded grant for an exact proposal identity under an explicit policy epoch. It SHALL NOT directly mutate the protected resource.

### CORE / resource owner
Owns the protected state and is the final software enforcement point for a local protected effect. It SHALL independently verify the grant and proposal binding at commit time.

### PROOF / Chronicle / Replay / Witness
May reconstruct, challenge, and report. These functions SHALL NOT mint grants or mutate protected state.

### Human governance
Controls release and authority admission. Evidence promotion SHALL require an explicit decision; it is never inferred from test counts or model consensus.

## 4. Protected-effect rule

A local protected effect is admissible only when all required predicates are true at the resource owner:

1. proposal schema and canonical profile are recognized;
2. proposal identity is deterministic;
3. authenticated issuer grant binds the exact proposal digest;
4. principal, resource, verb, operation ID, owner, policy epoch, revocation epoch, nonce, time window, and use count are in scope;
5. the grant is not previously consumed;
6. the operation ID is either new or an exact idempotent retry;
7. state mutation, grant consumption, journal record, and durable outbox record commit atomically.

Any missing or contradictory prerequisite yields REJECTED or HOLD, never inferred success.

## 5. External-effect rule

A local commit is not proof that an external effect occurred.

External effects SHALL use a separate state machine such as:

PREPARED -> DISPATCHED -> CONFIRMED | REJECTED | UNKNOWN_EFFECT

Loss of acknowledgement after dispatch SHALL remain UNKNOWN_EFFECT until independently reconciled.

## 6. Provenance rule

Every promoted artifact SHOULD identify:

- source revision or commit;
- canonical artifact digest;
- dependency/environment identity;
- exact test or replay command;
- result scope and limitations;
- witness identity when a witness claim is made;
- superseded/superseding decision records where applicable.

Authorship or priority disputes are resolved by inspectable provenance, not by narrative assertion.

## 7. Evidence rule

Evidence is claim-specific and non-transitive.

A passing component test does not qualify an integrated system. A formal model does not qualify an implementation without a stated refinement relationship. A repository-local run does not become an external witness merely because it ran in CI.

## 8. Failure semantics

The architecture SHALL represent uncertainty explicitly. At minimum it distinguishes:

- REJECTED
- COMMITTED
- ALREADY_COMMITTED
- HOLD
- UNKNOWN_EFFECT

Contradictory, stale, malformed, missing, or unverifiable evidence cannot be promoted to success.

## 9. Amendment rule

Changes to this constitution require a versioned repository change with rationale and affected invariants. No runtime component may amend its own authority boundary.

## 10. Current standing

This constitution is a candidate contract. Its presence does not close any acceptance gate by itself.
