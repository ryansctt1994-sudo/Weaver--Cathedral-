# PC-H candidate: hardening layer for the protected commit

**Status: CANDIDATE, not merged, not canonical.** `core/authority/protected_commit.py` is unchanged. Standing: R4 / E2-scoped / W0 / O0 / HOLD.

## Why

The DREAMS-EXP-001 / DQC-001 campaign (Weaver_Os `research/DREAMS_MASTER/WEAVER_NEXUS_DREAMS_MASTER_R16-R3/qualification/`) found three decisive failures in the canonical `commit_increment` at `c78b90b`. In each, an out-of-process observer saw a protected effect without valid authorization:

| Attack | Canonical cause |
|---|---|
| Stale revocation epoch | `current_revocation_epoch` is caller-supplied |
| Caller-skewed time revives an expired grant | `now` is caller-supplied |
| Database restored to a pre-commit snapshot, then the same grant replayed | consumption state lives only in the database the restore rewinds |

Draft PR #21 (TX-AUTH-001) moves the epochs into owner state and lists three open gates: revoker authentication, trusted-time expiry, and an independently held rollback anchor. This candidate targets those three gates. It is written as a wrapper so that it does not conflict with #21's edits to `protected_commit.py`.

## What it does

`HardenedCounterOwner` wraps the canonical `ProtectedCounterOwner`. Its `commit_increment(proposal, grant)` takes **no** time, epochs or authority input from the caller.

1. **Time.** Time is read from an owner-held `clock`. A reading earlier than the latest anchored commit is refused (`clock_regression`).
2. **Authority.** The owner fetches an Ed25519-signed `cathedral.authority_statement.v1` from an owner-held `authority_feed`. The statement is checked against pinned authority keys. It must be addressed to this owner, fresh (`max_statement_age`), and not from the future. It must also be monotonic: lower `seq`, lower epochs, or the same `seq` with different epochs are refused.
3. **Consumption.** Before the effect, the grant is appended to a `ConsumptionAnchor` held outside the database. The reference anchor is an fsync'd, hash-chained JSONL file. If any anchored, non-aborted grant is missing from the database's `grants_consumed`, the database is behind the anchor, and every new commit is refused (`state_rollback_detected`) until a human reconciles it (`pending_reconciliation()`). If the inner commit fails after anchoring and the grant did not reach the database, an `abort` record frees it.
4. **Exclusion.** Commits are serialized across processes with `fcntl.flock` (POSIX only).

## Evidence (self-run, W0)

- `tests/test_candidate_pc_hardened.py`: 23 tests. The full repository suite passes (413) with and without `python -O`, and the claim audit passes.
- The DQC-001 campaign was rerun against this candidate at commit `18c0d6f`, using the same ground-truth model and out-of-process observer, plus feed and clock attacks. Verdict **FAILED_DECISIVE_RESIDUAL_ONLY**:
  - All three canonical attacks are refused: caller time and epoch inputs no longer exist, and a database-only restore is refused with `state_rollback_detected`.
  - Also refused: a forged feed statement, a replayed older feed statement, a stale feed statement, and owner-clock regression after an anchored commit.
  - 5 of 5 must-kill mutants were killed, with identical results under `-O`. Two defense-in-depth single mutants are shadowed by each other for this criterion and are covered by unit tests.
  - A first trial was HARNESS_INVALID: a clock-regression row was masked by the future-statement check. It is preserved, and the row was corrected.

## Residuals (pinned by tests, still decisive under the criterion)

- **R1, co-located anchor rollback.** If an attacker restores the anchor file together with the database, the replay is not detected. The anchor needs a separate trust domain: a remote witness, a hardware monotonic counter, or the Chronicle Witness candidate (cathedral-verified PR #19).
- **R2, lagging authority feed.** A feed that still serves the pre-revocation statement lets a since-revoked grant commit for at most `max_statement_age`. Closing R2 needs a feed with an explicit freshness contract, or a shorter window that trades liveness for it.
- **Trust assumptions, not established here.** The clock, the feed and the anchor are outside the caller's control. A clock that is wrong before any commit is anchored cannot be detected by regression checks.
- **Fail-closed cost.** A crash between the anchor append and the database commit burns the grant and halts new commits until a human reconciles.
- **Coupling.** The candidate calls the canonical owner's private `_validate_grant_shape` and `_validate_grant_for_new_effect`, as of `c78b90b`.

No merge, promotion or deployment is proposed by this candidate.
