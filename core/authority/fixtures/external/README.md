# External fixtures

Test data copied from other portfolio repositories. **These files carry no authority here.** They exist so tests can check whether Cathedral's verification code can reproduce hashes that other repos have already sealed.

| File | Source | How it was produced |
|---|---|---|
| `zorel_authorship_receipt_body.json` | `ryansctt1994-sudo/zorel-kernel` @ `368184f6027cbc70f6f49be6899004b81ec69ce3` | `build_receipt()` from `AUTHORSHIP_RECEIPT_E3_SEALED.py`, with `certificate_hash` set to `null` (the body the sealed hash is computed over) |

Sealed hash for that body: `5baf6526f367f75ad2c02678d88219b09d4f914a0fd0996ed0003a45fb9675c0`.

If the source repo changes its receipt, this copy goes stale on purpose. Refresh it deliberately, and don't edit it by hand.
