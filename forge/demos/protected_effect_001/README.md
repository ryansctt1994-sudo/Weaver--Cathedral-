# protected_effect_001

A bounded reproducibility specimen for Cathedral's first resource-owned protected effect.

## What it exercises

- strict ProposalV1 canonical identity;
- Ed25519 GrantV1 bound to issuer/key, principal, owner, proposal, resource, operation, epochs, nonce and time window;
- one SQLite transaction for counter state, consumed grant, journal, outbox and stored idempotent result;
- exact retry without a second increment;
- selected negative cases: forged signature, changed proposal, expired grant and injected transaction failure.

The key material in this demo is fixed synthetic fixture material. It is intentionally public and MUST NOT be used outside tests or demonstrations.

## Run

```bash
python forge/demos/protected_effect_001/run.py /tmp/cathedral-protected-effect
python forge/demos/protected_effect_001/verify.py /tmp/cathedral-protected-effect
```

## Evidence boundary

A passing run demonstrates only the behavior exercised by this specimen on the identified revision and environment. It does not establish OS-principal isolation, independent reproduction, external freshness, physical enforcement, or deployment authority.
