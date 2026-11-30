from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

from core.authority.protected_commit import issue_grant

SCHEMAS = Path("core/authority/schemas")
NOW = datetime(2026, 11, 29, 23, 0, tzinfo=timezone.utc)
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x41" * 32)


def validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def proposal() -> dict:
    return {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": "jcs.rfc8785",
        "environment_hash": "c" * 64,
        "operation_id": "schema-op-001",
        "resource_id": "counter:schema",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "schema-test"},
    }


def test_protected_effect_schemas_are_valid_draft_2020_12():
    validator("proposal_v1.schema.json")
    validator("grant_v1.schema.json")


def test_generated_proposal_and_grant_match_machine_readable_schemas():
    p = proposal()
    g = issue_grant(
        PRIVATE_KEY,
        grant_id="schema-grant-001",
        issuer_id="issuer:schema",
        issuer_key_id="key:schema-1",
        principal_id="principal:schema",
        owner_id="owner:schema",
        proposal=p,
        policy_epoch=1,
        revocation_epoch=0,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=1),
        nonce="nonce-schema-001",
    )

    assert list(validator("proposal_v1.schema.json").iter_errors(p)) == []
    assert list(validator("grant_v1.schema.json").iter_errors(g)) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(signature_alg="hmac-sha256"),
        lambda d: d.update(max_uses=2),
        lambda d: d.update(signature="00"),
        lambda d: d.update(extra="field"),
    ],
)
def test_grant_schema_rejects_invalid_shapes(mutate):
    p = proposal()
    g = issue_grant(
        PRIVATE_KEY,
        grant_id="schema-grant-001",
        issuer_id="issuer:schema",
        issuer_key_id="key:schema-1",
        principal_id="principal:schema",
        owner_id="owner:schema",
        proposal=p,
        policy_epoch=1,
        revocation_epoch=0,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=1),
        nonce="nonce-schema-001",
    )
    mutate(g)
    assert list(validator("grant_v1.schema.json").iter_errors(g))
