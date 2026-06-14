# mini-vault

A **minimal, Vault-KV-v2-compatible secret shim** built for the
[Drift](https://example.invalid/drift) data-migration service. It implements
*exactly* the two Vault HTTP endpoints Drift consumes — `/v1/sys/health` and
`/v1/secret/data/{path}` — plus a small management API for seeding secrets, so
Drift can run against it instead of a full HashiCorp Vault during development or
small-scale internal deployments.

> ⚠️ **Not a Vault replacement.** This is a compatibility shim. It has none of
> Vault's auth methods, secret engines, leasing, replication, or HA. For real
> production secrets use [HashiCorp Vault](https://www.vaultproject.io/) or
> [OpenBao](https://openbao.org/). mini-vault is for dev / staging / a single
> internal team where standing up real Vault is unjustified.

---

## What Drift needs (and what this implements)

Drift connects via two env vars — `DRIFT_VAULT_ADDR` and `DRIFT_VAULT_TOKEN` —
and calls:

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/v1/sys/health` | GET | none | Liveness probe (200 = UP) |
| `/v1/secret/data/{path}` | GET | token | KV-v2 read (resolves `secret_ref: vault:...`) |
| `/v1/secret/data/{path}` | POST | token | KV-v2 write (management, optional) |
| `/v1/secret/data/{path}` | DELETE | token | KV-v2 delete (management, optional) |

A read returns the KV-v2 shape Drift parses:

```json
{
  "data": {
    "data": {"password": "the-password", "username": "drift"},
    "metadata": {"created_time": "2026-06-14T12:00:00Z", "version": 1}
  },
  "lease_duration": 0, "lease_id": "", "renewable": false
}
```

Drift reads `data.data.<field>` (with a fallback to `data.<field>`). All field
values are serialized as strings.

---

## Build

Requires Go 1.22+ (stdlib only, zero external dependencies).

```bash
go build -o mini-vault ./cmd/mini-vault
```

Or with Docker (see below).

---

## Configuration (all via environment variables)

| Variable | Default | Description |
|---|---|---|
| `MINI_VAULT_TOKENS` | *(required)* | One or more accepted `X-Vault-Token` values, comma-separated. |
| `MINI_VAULT_ADDR` | `127.0.0.1:8200` | Listen address. Loopback by default. |
| `MINI_VAULT_STORE` | `secrets.json` | Secret store file path. |
| `MINI_VAULT_SEED` | *(none)* | Optional seed JSON file (see below). |
| `MINI_VAULT_SEED_FORCE` | `false` | Re-apply seed on every start (existing keys never overwritten). |
| `MINI_VAULT_MASTER_KEY` | *(none)* | 32-byte AES-256 key for at-rest encryption, as 64 hex chars or base64. If unset, the store is plaintext. |
| `MINI_VAULT_TLS` | `false` | Enable HTTPS. |
| `MINI_VAULT_TLS_CERT` | *(none)* | TLS cert path (required if `MINI_VAULT_TLS=true`). |
| `MINI_VAULT_TLS_KEY` | *(none)* | TLS key path (required if `MINI_VAULT_TLS=true`). |
| `MINI_VAULT_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error`. |
| `MINI_VAULT_LOG_FORMAT` | `text` | Set to `json` for structured JSON logs (log aggregation). |

---

## Run

```bash
export MINI_VAULT_TOKENS="dev-token-please-change"
export MINI_VAULT_SEED="seed.example.json"
./mini-vault
# listening on 127.0.0.1:8200
```

Point Drift at it:

```bash
export DRIFT_VAULT_ADDR=http://127.0.0.1:8200
export DRIFT_VAULT_TOKEN=dev-token-please-change
```

---

## Seed file format

A JSON map of **full KV-v2 data paths** to field objects. The path already
includes the `secret/data/...` segment that Drift puts in its `secret_ref`.

```json
{
  "secret/data/drift/conn1": {
    "password": "dev-password-12345",
    "username": "drift",
    "host": "127.0.0.1",
    "port": "5432",
    "database": "drift"
  }
}
```

By default the seed is applied **only on first run** (when the store file does
not yet exist), so restarts never clobber your data. Set
`MINI_VAULT_SEED_FORCE=true` to re-merge the seed each start (new keys added,
existing keys preserved).

---

## curl examples

```bash
TOKEN="dev-token-please-change"
ADDR="http://127.0.0.1:8200"

# Health (no token needed)
curl -i $ADDR/v1/sys/health

# Read a secret (Drift's call)
curl -s -H "X-Vault-Token: $TOKEN" $ADDR/v1/secret/data/drift/conn1 | jq

# Write a secret (management)
curl -s -X POST -H "X-Vault-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"data":{"password":"new-pw","port":3306}}' \
  $ADDR/v1/secret/data/drift/conn2

# Delete a secret (management)
curl -s -X DELETE -H "X-Vault-Token: $TOKEN" $ADDR/v1/secret/data/drift/conn2
```

---

## At-rest encryption (recommended)

Generate a 32-byte master key (keep it out of the repo — inject via env/secret
manager):

```bash
# as 64 hex chars
openssl rand -hex 32
# or base64
openssl rand -base64 32
```

```bash
export MINI_VAULT_MASTER_KEY="$(openssl rand -hex 32)"
./mini-vault
```

The store file is then an AES-256-GCM envelope (`{"encrypted":true,"nonce":...,"ciphertext":...}`)
with no plaintext on disk. Without the key the file is unreadable.

---

## TLS (for any non-loopback exposure)

```bash
export MINI_VAULT_TLS=true
export MINI_VAULT_TLS_CERT=/etc/mini-vault/tls.crt
export MINI_VAULT_TLS_KEY=/etc/mini-vault/tls.key
./mini-vault
```

**Never** bind to a public interface without TLS plus a network-layer control
(firewall / mTLS / VPN) in front.

---

## Logging

Structured logging via `log/slog`. Set `MINI_VAULT_LOG_FORMAT=json` for log
aggregation. Every log line carries two global attributes:

- `version` — build id (`mini-vault-1.0`)
- `instance` — per-process random id, so logs from multiple replicas are
  distinguishable

Each request emits one access-log line with `method`, `path`, `status`,
`latency_ms`, `bytes`, `remote`, and `request_id`. **Bodies and tokens are never
logged** — only metadata.

**Request correlation.** An inbound `X-Request-ID` header is honored; otherwise
one is generated. The id is:

1. echoed back in the `X-Request-ID` response header,
2. stamped into JSON response bodies as `request_id`,
3. included in the access-log line.

So a Drift call can be traced end-to-end: take the `X-Request-ID` from the
client, grep the mini-vault logs for it.

Example (JSON format):

```json
{"level":"INFO","msg":"request","version":"mini-vault-1.0","instance":"14347cd7…",
 "method":"GET","path":"/v1/secret/data/drift/conn1","status":200,"latency_ms":0,
 "bytes":312,"remote":"127.0.0.1:51643","request_id":"drift-probe-9"}
```

---

## Security notes

- **Constant-time token compare** via `crypto/subtle.ConstantTimeCompare`.
- **Path validation**: keys are restricted to `[a-zA-Z0-9_/.-]`, `..` is
  rejected, no leading/trailing slash. No directory traversal.
- **Logs never contain secrets** — request logging records method/path/status/
  latency/remote only, never bodies or token values.
- **Store file is `0600`**, written atomically (temp file + rename).
- **Loopback by default**; widening the bind is opt-in and should carry TLS.
- Drift's `allow_plaintext_connection_passwords: false` is satisfied because the
  password is resolved from the secret provider, never embedded in the
  connection string.

---

## Testing

```bash
go test ./...
```

Covers: health, KV-v2 read shape, auth failure (403), missing path (404), path
validation, write/read round-trip, delete, encrypted-store round-trip, seed
merge idempotence.

---

## Docker

```bash
docker compose up --build
# listening on 127.0.0.1:8200
```

See `docker-compose.yml`. Tokens, master key, and seed are read from a
`.env` file (see `.env.example`) — do **not** commit real secrets.

---

## Out of scope (intentionally not implemented)

- Auth methods (approle / userpass / aws / k8s) — static tokens only.
- Dynamic secrets, transit, database engines — KV-v2 read/write only.
- Lease / renewal, seal/unseal, raft HA, replication.
- Full audit logging — request-level access logs only.

---

## Drift acceptance checklist

1. Start mini-vault with a seed containing `secret/data/drift/conn1` → `password`.
2. Set Drift: `secret_providers:[vault]`,
   `allow_plaintext_connection_passwords:false`,
   `DRIFT_VAULT_ADDR=http://127.0.0.1:8200`, `DRIFT_VAULT_TOKEN=<token>`.
3. A connection with `secret_ref: vault:secret/data/drift/conn1#password`
   resolves the password and opens the database.
4. `GET /api/v1/system/dependencies` → vault dependency `status=UP`.
5. `GET /api/v1/system/capabilities` → `production_blockers`
   `L2_EXTERNAL_SECRET_PROVIDER_*` are gone.
