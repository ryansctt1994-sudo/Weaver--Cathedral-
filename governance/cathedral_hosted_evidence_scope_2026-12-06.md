# Cathedral hosted qualification — scope, 2026-12-06

**E2-SCOPED · W0 · O0 · HOLD.** This is a cross-reference to evidence in cathedral-verified, not a transfer of qualification to Weaver--Cathedral-. No production authorization or independent reproduction is claimed.

Runtime pin: [d327a700af44288e9ed889bbe471a6e3cbf31946](https://github.com/ryansctt1994-sudo/cathedral-verified/commit/d327a700af44288e9ed889bbe471a6e3cbf31946). Cargo.lock Git blob c9dadd0ed46234966ae255e732f746514b41095e. Hosted Ubuntu CI; Rust 1.97.0. Qualification branches add tests/workflows, not canonical runtime modifications.

| Campaign | Qualification revision | Observed evidence | GitHub artifact ZIP SHA-256 |
|---|---|---|---|
| [Gate controls](https://github.com/ryansctt1994-sudo/cathedral-verified/actions/runs/47623960535) | 8094fbdae3a2212134d6958d720d2ba56e7fc68c | G03/G04 pass normal; fail deliberately defective build for expected veto/revocation assertions | 08ad1ea5775bdf58d9eca6f1aa48182c56cf4e8ebd28bf2ed614de576e45c54f |
| [State effect](https://github.com/ryansctt1994-sudo/cathedral-verified/actions/runs/47624071538) | a7c0f3ae5fa7fb579384ec682b10a504b535568c | Q01 detects deliberate actual SQL write omission; distinct from M03 | c55d1c527cb95ceffb079e55f0408a54cbc3cfc3d0adce0eb6ab6796fcb7e29e |
| [Survivors-002](https://github.com/ryansctt1994-sudo/cathedral-verified/actions/runs/47624638409) | d4950f7da5bfee51208bbdfeccaf4640966f953e | M02/M04/M05 detected; both witness tests pass in parallel without externally supplied flags | e528cf7cbc1e6fcf020f21453408d2d0ab7fbf7e77c348ac5ccd4ea901dd28e9 |
| [Restore-002](https://github.com/ryansctt1994-sudo/cathedral-verified/actions/runs/47625102454) | 23102c035dd1f40115546b82371bd8b5b05dc444 | Actual rollback refusal on original and C13; M01 detected with instrumented schema; M03 compile-fail privacy test unchanged | fbd26267de1ed18bc46d148395538feb022c7fa15566a94c48149a4c3cfbfbf2 |

## Residual disposition (engineering candidate)

Historical Run 4 survivor register blob fd08fe0b6496694398c405c4431164fd049957a0; source core blob 11cf2393aa51fcc493bf72db37236ccd93d3c643. The [source-bound rationale](https://github.com/ryansctt1994-sudo/cathedral-verified/blob/qualification/restore-002/cathedral-runtime/qualification/RESIDUAL_MUTANTS.md) was written before the run and must be read with the completed CI results above.

- M02/M04/M05: exact mutations detected by new regression tests; no aggregate mutation score is implied.
- M01: exact COUNT comparison mutation detected with an instrumented BEFORE INSERT trigger. Not an authority bypass or demonstrated stock-schema security failure.
- M03: private unused helper body mutation leaves external privacy compile-fail behavior unchanged. Scoped equivalence candidate for reachable production code; not a global equivalence proof.
- C13: removing the explicit anchor-ahead check preserves rollback refusal for the actual older valid snapshot and retained newer anchor scenario, via the subsequent missing checkpoint consistency check. Scoped redundancy, not equivalence of error text or combined-fault resistance.

Open: independent operator execution and custody, formal reviewer acceptance of residual dispositions, integration of unmerged qualification tests, full restore/combined-fault coverage, PostgreSQL boundary, real external-effect qualification, and hardware. Previously recorded custody findings remain open. Hosted CI remains in the same administrative domain. No silent promotion.
