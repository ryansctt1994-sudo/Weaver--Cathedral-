# external_effect_001

Deterministic Cathedral specimen for the rule:

```text
local commit != external observation
```

The specimen exercises:

1. local protected commit -> `PREPARED`;
2. durable dispatch -> `DISPATCHED`;
3. simulated lost acknowledgement -> `UNKNOWN_EFFECT`;
4. exact dispatch retry with the same idempotency key;
5. simulated remote query -> `CONFIRMED`;
6. no second remote application in the idempotent fixture.

This is a synthetic local specimen. It does not establish properties of any real remote provider.

## Run

```bash
python forge/demos/external_effect_001/run.py /tmp/cathedral-external-effect
python forge/demos/external_effect_001/verify.py /tmp/cathedral-external-effect
```
