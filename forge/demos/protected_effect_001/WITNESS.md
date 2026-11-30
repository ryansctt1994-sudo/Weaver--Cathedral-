# Witness Protocol — protected_effect_001

This protocol defines how a separate operator can attempt reproduction. Completing it is required before this repository may claim an independent witness for this specimen.

## Independence requirement

The witness should operate under a separate administrative account or environment and should not rely on generated artifacts supplied by the originating run. They may use the repository and this protocol.

## Record before execution

Record:

- repository URL;
- exact commit SHA;
- UTC start time;
- operating system and architecture;
- Python implementation and version;
- `pip freeze` after installation;
- identity or pseudonymous witness identifier;
- whether the environment or account is controlled by the originating operator.

If the last answer is yes, the result is a reproduction exercise but not an independent witness.

## Reproduction

From a fresh checkout of the exact commit:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

pytest -q core/authority/tests/test_protected_commit.py

rm -rf /tmp/protected-effect-a /tmp/protected-effect-b
python forge/demos/protected_effect_001/run.py /tmp/protected-effect-a
python forge/demos/protected_effect_001/verify.py /tmp/protected-effect-a

python forge/demos/protected_effect_001/run.py /tmp/protected-effect-b
python forge/demos/protected_effect_001/verify.py /tmp/protected-effect-b

diff -ru /tmp/protected-effect-a /tmp/protected-effect-b
sha256sum /tmp/protected-effect-a/*
```

## Required transcript

Preserve:

- commands;
- stdout and stderr;
- exit codes;
- commit SHA;
- environment details;
- resulting SHA-256 values;
- any divergence, failure or manual intervention.

## Verdicts

Use only:

- `MATCH`: required commands completed and deterministic artifact bytes matched;
- `BOUNDED_MISMATCH`: a difference occurred and its cause/scope is identified;
- `FAIL`: required behavior did not reproduce;
- `BLOCKED`: the protocol could not be completed.

A witness result does not grant deployment authority.

## Signature

If the witness has a separately controlled signing key, they should sign a digest of the complete transcript and state the key identifier. The key-custody relationship must be disclosed.
