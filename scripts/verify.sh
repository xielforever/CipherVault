#!/usr/bin/env bash
# verify.sh — assert that mini-vault serves EXACTLY what Drift consumes, so you
# can confirm the secret service is correct BEFORE pointing Drift at it.
#
# Replays Drift's two real calls:
#   1. GET /v1/sys/health            (liveness, no token)
#   2. GET /v1/secret/data/<path>    (KV-v2 read, X-Vault-Token)
# ...plus the failure modes Drift's client will hit: bad token (403), missing
# path (404). Asserts Drift's JSON parse path data.data.<field>.
#
# Usage:
#   VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=change-me-token \
#     SEED_PATH=secret/data/drift/conn1 SEED_FIELD=password bash scripts/verify.sh
# Add INSECURE=1 when the server uses a self-signed cert.
set -uo pipefail

ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
TOKEN="${VAULT_TOKEN:-change-me-token}"
SEED_PATH="${SEED_PATH:-secret/data/drift/conn1}"   # path Drift puts in secret_ref
SEED_FIELD="${SEED_FIELD:-password}"                # the #field Drift selects
CURL=(curl -s)
[ "${INSECURE:-0}" = "1" ] && CURL+=(--insecure)

PASS=0
FAIL=0
ok()   { printf '[PASS]\n'; PASS=$((PASS + 1)); }
no()   { printf '[FAIL] %s\n' "${1:-}"; FAIL=$((FAIL + 1)); }
step() { printf '  %-58s ' "$1"; }

# JSON nested-key extraction (data.data.password). Probe each interpreter
# functionally — on Windows the "python3" in WindowsApps is a Store stub that
# does not execute -c code, so we must test it actually parses JSON, not just
# trust the name.
_json_py=""
resolve_py() {
  [ -n "$_json_py" ] && return 0
  for c in python3 python; do
    command -v "$c" >/dev/null 2>&1 || continue
    if echo '{}' | "$c" -c 'import sys,json; print("ok")' 2>/dev/null | grep -q ok; then
      _json_py="$c"
      return 0
    fi
  done
  return 1
}
json_get() {
  if resolve_py; then
    "$_json_py" -c "
import sys, json
v = json.load(sys.stdin)
for k in '$1'.split('.'):
    v = v.get(k) if isinstance(v, dict) else None
    if v is None: break
print('' if v is None else v)
"
  elif command -v jq >/dev/null 2>&1; then
    jq -r ".$1 // empty"
  else
    echo ""
  fi
}

echo "== mini-vault / Drift contract verification =="
printf '  addr=%s  token=***  path=%s  field=%s\n\n' "$ADDR" "$SEED_PATH" "$SEED_FIELD"

# 1. Health probe (Drift's liveness call).
code="$("${CURL[@]}" -o /tmp/mv-health.$$ -w '%{http_code}' "$ADDR/v1/sys/health")"
step "health  GET /v1/sys/health -> 200"
[ "$code" = "200" ] && ok || no "got $code"

step "health  initialized=true sealed=false"
if grep -q '"initialized":true' /tmp/mv-health.$$ && grep -q '"sealed":false' /tmp/mv-health.$$; then
  ok
else
  no "body: $(cat /tmp/mv-health.$$)"
fi

# 2. KV-v2 read with the right token.
code="$("${CURL[@]}" -o /tmp/mv-read.$$ -w '%{http_code}' -H "X-Vault-Token: $TOKEN" "$ADDR/v1/$SEED_PATH")"
step "read    GET /v1/$SEED_PATH (good token) -> 200"
[ "$code" = "200" ] && ok || no "got $code  body=$(cat /tmp/mv-read.$$)"

step "read    body has data.data.$SEED_FIELD (Drift's parse path)"
val="$(json_get "data.data.$SEED_FIELD" < /tmp/mv-read.$$)"
if [ -n "$val" ]; then ok; else no "no data.data.$SEED_FIELD  body=$(cat /tmp/mv-read.$$)"; fi

# 3. Bad token must be rejected (Drift would otherwise read silently).
code="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -H "X-Vault-Token: wrong" "$ADDR/v1/$SEED_PATH")"
step "auth    read with wrong token -> 403"
[ "$code" = "403" ] && ok || no "got $code"

# 4. Missing path must 404.
code="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -H "X-Vault-Token: $TOKEN" "$ADDR/v1/secret/data/drift/__missing__")"
step "nf      read missing path -> 404"
[ "$code" = "404" ] && ok || no "got $code"

# 5. Path traversal / invalid charset must be rejected (defense check).
code="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -H "X-Vault-Token: $TOKEN" --path-as-is "$ADDR/v1/secret/data/drift/bad%20name")"
step "guard   invalid-char path -> 400"
[ "$code" = "400" ] && ok || no "got $code"

echo
echo "== result: $PASS passed, $FAIL failed =="
rm -f /tmp/mv-health.$$ /tmp/mv-read.$$
[ "$FAIL" = "0" ]
