#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="${1:-$(pwd)}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python)}"
ROOT="${RUNNER_TEMP:-/tmp}/cathedral-os-isolation"
PROPOSER="cat_proposer"
ISSUER="cat_issuer"
OWNER="cat_owner"
IPC_GROUP="cat_ipc"

cleanup() {
  userdel "$PROPOSER" >/dev/null 2>&1 || true
  userdel "$ISSUER" >/dev/null 2>&1 || true
  userdel "$OWNER" >/dev/null 2>&1 || true
  groupdel "$IPC_GROUP" >/dev/null 2>&1 || true
  rm -rf "$ROOT"
}
trap cleanup EXIT
cleanup
trap cleanup EXIT

groupadd "$IPC_GROUP"
for user in "$PROPOSER" "$ISSUER" "$OWNER"; do
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
  usermod -a -G "$IPC_GROUP" "$user"
done

install -d -m 0755 "$ROOT"
install -d -m 0770 -o root -g "$IPC_GROUP" "$ROOT/shared"
install -d -m 0700 -o "$ISSUER" -g "$ISSUER" "$ROOT/issuer"
install -d -m 0700 -o "$OWNER" -g "$OWNER" "$ROOT/owner"
install -d -m 0755 "$ROOT/code"

cp -a "$REPO_ROOT/core" "$ROOT/code/"
cp "$REPO_ROOT/forge/demos/protected_effect_001/os_roles.py" "$ROOT/code/os_roles.py"
chmod -R a-w,a+rX "$ROOT/code"

printf '%064d\n' 0 | tr '0' '5' > "$ROOT/issuer/private_seed.hex"
chown "$ISSUER:$ISSUER" "$ROOT/issuer/private_seed.hex"
chmod 0600 "$ROOT/issuer/private_seed.hex"

"$PYTHON_BIN" - <<PY > "$ROOT/owner/public_key.hex"
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
seed = bytes.fromhex("55" * 32)
print(
    Ed25519PrivateKey.from_private_bytes(seed)
    .public_key()
    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    .hex()
)
PY
chown "$OWNER:$OWNER" "$ROOT/owner/public_key.hex"
chmod 0600 "$ROOT/owner/public_key.hex"

ROLE="$ROOT/code/os_roles.py"
COMMON_ENV=(env PYTHONPATH="$ROOT/code")

sudo -u "$PROPOSER" "${COMMON_ENV[@]}" "$PYTHON_BIN" "$ROLE" propose   --out "$ROOT/shared/proposal.json"

sudo -u "$ISSUER" "${COMMON_ENV[@]}" "$PYTHON_BIN" "$ROLE" issue   --proposal "$ROOT/shared/proposal.json"   --private-seed "$ROOT/issuer/private_seed.hex"   --out "$ROOT/shared/grant.json"

sudo -u "$OWNER" "${COMMON_ENV[@]}" "$PYTHON_BIN" "$ROLE" commit   --proposal "$ROOT/shared/proposal.json"   --grant "$ROOT/shared/grant.json"   --public-key "$ROOT/owner/public_key.hex"   --db "$ROOT/owner/protected.sqlite"   --out "$ROOT/shared/result.json"

"$PYTHON_BIN" - "$ROOT/shared/result.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))
assert result["result"]["status"] == "COMMITTED"
assert result["counter_value"] == 1
assert result["table_counts"] == {
    "counter_state": 1,
    "grants_consumed": 1,
    "journal": 1,
    "outbox": 1,
    "operations": 1,
}
PY

# Direct bypass attempts must fail under the declared unprivileged-UID model.
if sudo -u "$PROPOSER" sh -c "printf x >> '$ROOT/owner/protected.sqlite'" 2>/dev/null; then
  echo "proposer unexpectedly wrote protected database" >&2
  exit 1
fi
if sudo -u "$PROPOSER" cat "$ROOT/issuer/private_seed.hex" >/dev/null 2>&1; then
  echo "proposer unexpectedly read issuer private key" >&2
  exit 1
fi
if sudo -u "$ISSUER" sh -c "printf x >> '$ROOT/owner/protected.sqlite'" 2>/dev/null; then
  echo "issuer unexpectedly wrote protected database" >&2
  exit 1
fi
if sudo -u "$OWNER" cat "$ROOT/issuer/private_seed.hex" >/dev/null 2>&1; then
  echo "owner unexpectedly read issuer private key" >&2
  exit 1
fi

echo "OS_ISOLATION_PASS"
echo "proposer_uid=$(id -u "$PROPOSER") issuer_uid=$(id -u "$ISSUER") owner_uid=$(id -u "$OWNER")"
