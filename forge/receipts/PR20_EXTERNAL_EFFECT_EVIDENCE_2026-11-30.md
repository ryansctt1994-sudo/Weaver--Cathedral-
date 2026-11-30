# PR #20 External-Effect Reconciliation Evidence Record — 2026-11-30

**Evidence class:** repository CI observation  
**Claim scope:** synthetic/reference external-effect reconciliation only  
**Source revision:** `86d1a810675f4cc5a937783ca5865bbf4505d8fe`  
**Workflow:** CI run #117, run id `46328912251`  
**Workflow result:** PASS  
**Witness status:** W0 — same repository/origin administrative domain; independent reproduction absent  
**Operational authority:** O0 / HOLD

## Observed results on the bound source revision

CI run #117 completed successfully for:

- `authority-spine (3.11)`
- `authority-spine (3.12)`
- `authority-spine (3.13)`
- `linux-protected-effect-isolation`
- `claim-audit`
- `bundle-determinism`

The expanded test suite and `external_effect_001` specimen exercised the following reference behavior:

1. a protected local commit remains `PREPARED`;
2. explicit dispatch binds one durable `dispatch_id` and moves the outbox to `DISPATCHED`;
3. an exact dispatch retry reuses the same dispatch identity and payload;
4. a conflicting dispatch ID is rejected;
5. an observation cannot be recorded before dispatch;
6. observation IDs bind status and evidence digest and cannot be reused divergently;
7. a lost acknowledgement after synthetic remote application is recorded as `UNKNOWN_EFFECT`;
8. a later synthetic status query can resolve `UNKNOWN_EFFECT` to `CONFIRMED` or `REJECTED`;
9. a terminal `CONFIRMED` or `REJECTED` state rejects a conflicting later observation;
10. the idempotent remote fixture applies the synthetic operation once when the same dispatch identity is retried;
11. dispatch and observation transitions append journal records;
12. the deterministic external-effect specimen reproduced byte-identically across Python 3.11, 3.12 and 3.13.

## Scoped gate interpretation

### C-MVP-05 — SCOPED_PASS

The reference implementation now keeps local commit state separate from external observation and implements:

```text
PREPARED -> DISPATCHED -> CONFIRMED | REJECTED | UNKNOWN_EFFECT
                               ^
                               |
                    UNKNOWN_EFFECT may later resolve
```

The pass is scoped to Cathedral's SQLite reference state machine plus synthetic idempotent remote fixture.

It does **not** establish properties of a real external provider, network, actuator, observer, acknowledgement channel, or status-query API. It also does not establish observation independence or authenticity beyond the recorded evidence digest.

## Explicit non-claim

No general exactly-once external-effect guarantee is made. A real adapter must either honor the bound dispatch ID as an idempotency key or expose a status query sufficient to reconcile ambiguity.

## Remaining work

- real provider/adapter integration under a declared threat model;
- authenticated observation source and evidence custody;
- external freshness / anti-rollback anchor;
- distinct-operator reproduction;
- provider-specific loss-of-ack and retry campaign.

## Evidence boundary

This record binds repository CI observations to the exact source revision above. It does not promote the portfolio beyond R4 / E2 / W0 / O0 / HOLD.
