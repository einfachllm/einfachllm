# Operations runbook

Day-two operations for einfachllm: CLI commands, Docker Compose overlays and
resets, backups, Kubernetes upgrades/rollbacks, key lifecycle, hot reload, and
health monitoring.

**Something is wrong right now?** [Emergency stop](#emergency-stop) ·
[Rollback](#rollback) · [Restore](#backup--restore) · [What to watch](#what-to-watch)

- First-time install: [quickstart.md](quickstart.md)
- Kubernetes / Helm deployment: [deploy-kubernetes.md](deploy-kubernetes.md)
- Schema migrations: [migrations.md](migrations.md)
- Live metadata vs. YAML seed: [database-metadata.md](database-metadata.md)

## Emergency stop

A key leaked, or an agent is running wild: stop the whole team, or the whole
organization, on its page in the admin UI (**Stop access**), or with

```bash
curl -X POST -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" \
  "$EINFACHLLM_BASE_URL/admin/api/teams/TEAM_ID/suspend"   # .../resume lifts it
# a whole organization: /admin/api/orgs/ORG_ID/suspend
```

Every API key, OAuth token, workload identity and delegated or chained call of
the team is refused with 403 `access_suspended` on `/v1`, `/v1beta`, `/mcp` and
`/a2a`, on every pod. Nothing is revoked, so **Resume access** restores exactly
what was there. A leaked key still has to be revoked or rotated before that.

Answers already being streamed run to their end; only new requests are refused.
Restart the pods if those must stop as well.

## CLI commands

Every capability ships in the single `einfachllm` binary. Run any command
with `--help` for the exact flags; the reference below describes what each
command does, what it needs from the environment, and whether it dials a
running gateway.

| Command | What it does |
| --- | --- |
| `einfachllm serve [--host 127.0.0.1] [--port 8000] [--data-dir DIR] [--no-browser]` | Local single-machine mode (SQLite, auto-seeded config & master key). |
| `einfachllm init [--pages P] [--provider ID] [--provider-url URL] [--provider-key-env NAME] [--model ID …] [--data-dir DIR]` | Guided first setup for `serve`: admin pages, one provider, models. Refuses an existing setup. |
| `einfachllm gateway [--host 0.0.0.0] [--port 8000]` | Container entry point: migrate, seed if empty, serve. Requires `EINFACHLLM_MASTER_KEY`, `EINFACHLLM_ENCRYPTION_KEY` or both. |
| `einfachllm rekey` | Move stored credentials from `EINFACHLLM_MASTER_KEY` to `EINFACHLLM_ENCRYPTION_KEY` in `DATABASE_URL`; needs both keys, can run beside the gateway and be repeated ([admin-auth.md](admin-auth.md#running-without-a-master-key)). |
| `einfachllm migrate` | Bring `DATABASE_URL` to the binary's schema and exit (for init containers / Jobs). |
| `einfachllm admin <subcommand>` | Operator CLI against `EINFACHLLM_BASE_URL` (see [Key lifecycle](#key-lifecycle-einfachllm-admin)). |
| `einfachllm snapshot [--config-dir DIR]` | Print the resolved routing snapshot as sorted JSON (contains resolved secrets — do not share). |
| `einfachllm routes` | Print every mounted path, method, and access class as static JSON. |
| `einfachllm health [--url http://127.0.0.1:8000/health]` | Exit `0` when `/health` answers (used by Docker `HEALTHCHECK`). |
| `einfachllm rollup [--lag-seconds S]` | Run one usage-rollup cycle against `DATABASE_URL` (for external cron). |
| `einfachllm login [--url URL] [--no-browser]` / `token` / `logout` | Sign a coding agent in through the browser; print or drop its token. Needs `access.oauth` ([sso.md](sso.md)). |
| `einfachllm status [--url URL] [--api-key KEY] [--json]` | Signed-in identity, effective rate limits and budgets, and recent usage. Reads `GET /v1/me` with the OAuth store or `EINFACHLLM_API_KEY`. |
| `einfachllm models [--url URL] [--api-key KEY] [--json]` | The models this credential may use, with context window, prices and capabilities (`GET /v1/models`). |
| `einfachllm usage [--url URL] [--window 1h\|24h\|7d\|30d\|all] [--json]` | Recent usage totals and every applicable budget window with spend, limit, remaining and reset (`GET /v1/me`). |
| `einfachllm mcp-bridge [--url URL]` | Offer the gateway's `/mcp` to an agent that only starts local (stdio) MCP servers. Reads `EINFACHLLM_API_KEY`. |
| `einfachllm docs check [PATH …]` | Validate relative Markdown links and `#anchors` (default `docs/`). |
| `einfachllm --listen ADDR [--trusted-proxies a,b]` | Bare server against a pre-migrated database (never runs migrations). Default address `127.0.0.1:18100` (`DP_LISTEN`). |

`FORWARDED_ALLOW_IPS` lists proxy IPs/CIDRs trusted for `X-Forwarded-*` headers
on `serve` and `gateway` (loopback is always included). Never set it to `*` —
that would let clients spoof IP allowlists.

### Transport, auth and failure mode

* `serve` creates its config, database and master key under `--data-dir`
  (default: per-user OS path) on first run. It prints the path of the master
  key file, not the key, and prints the first API key once.
  `gateway` and `migrate` work against `DATABASE_URL` (default
  `sqlite://./einfachllm.db`); `gateway` additionally requires
  `EINFACHLLM_MASTER_KEY` or `EINFACHLLM_ENCRYPTION_KEY` and migrates plus seeds an empty database before
  serving.
* `snapshot` reads the YAML seed from `--config-dir` (default
  `$EINFACHLLM_CONFIG_DIR` or `./config`) and prints the resolved routing
  snapshot as sorted JSON with secrets resolved — treat the output as secret.
  `routes` is static: no config, no database, just every mounted path with its
  methods and access class.
* `health` probes `/health` (default `http://127.0.0.1:8000/health`) and exits
  `0` on success — the container healthcheck. `rollup` runs one aggregator
  cycle against `DATABASE_URL` (what the server does on its interval);
  `--lag-seconds` overrides the config's `rollup.lag_seconds` margin that stays
  raw.
* `einfachllm admin` talks to `EINFACHLLM_BASE_URL` (default
  `http://localhost:8000`) with `EINFACHLLM_MASTER_KEY`, or, when that is not
  set, with a scoped `EINFACHLLM_OPERATOR_TOKEN`, which reaches only what its
  permissions allow. The three audit reads (`audit`, `audit-verify`,
  `audit-export`) use the operator token first. Requests time out
  after 10 seconds (60 seconds for `audit-export` downloads).
* Every `admin` failure is one `error: …` line on stderr with exit code `1`:
  unreachable gateway, HTTP `>= 400` (status, path and the first 500 reply
  characters), invalid JSON replies, missing credentials
  (`EINFACHLLM_MASTER_KEY is not set`), or a missing `--file`/`--stdin`
  source. There is no interactive prompting.

### Offline admin commands (no gateway needed)

These read the cold-start seed directory (`--dir`, default `config`) raw and
never dial the gateway:

* `admin models [--dir DIR]` — list model and alias names with their
  provider/upstream targets from the seed files.
* `admin config-show [--dir DIR]` — print the seed as JSON
  (`providers`, `models`, `settings`). Secret-shaped literals are redacted to
  `***redacted***`; `${ENV}`/`${vault:…}` references stay literal, so nothing
  resolved is ever printed.
* `admin config-validate [--dir DIR]` — run the real loader without starting
  the gateway. Prints `OK: <N> providers, <M> models, …` or
  `invalid config: …`.
* `admin config-merge [--dir DIR] [--stdout] [--force]` — merge legacy split
  files (`providers.yaml`, `models.yaml`, …) into the single `einfachllm.yaml`.
  Refuses to overwrite an existing `einfachllm.yaml` unless `--force`;
  `--stdout` prints instead of writing. Comments are not carried over, and the
  split sources must be deleted afterwards — the gateway refuses to start with
  both formats present.

## Environment variables

Settings live in the database ([configuration.md](configuration.md)); the
process itself reads only these:

| Variable | Default | Purpose |
| --- | --- | --- |
| `EINFACHLLM_MASTER_KEY` | — | Admin credential; without an encryption key it also encrypts credentials stored in the database. At least 32 characters, 8 of them distinct. `gateway` needs this key or the next one. |
| `EINFACHLLM_ENCRYPTION_KEY` | — | Encrypts stored credentials and signs sessions in place of the master key, and makes the master key optional ([admin-auth.md](admin-auth.md#running-without-a-master-key)). Same minimum strength; must differ from the master key. |
| `DATABASE_URL` | `sqlite://./einfachllm.db` | Database for `gateway`, `migrate`, `rollup`. |
| `EINFACHLLM_CONFIG_DIR` | `config` | Seed directory. |
| `EINFACHLLM_CONFIG_EDITOR` | on | `off` disables every metadata write. |
| `EINFACHLLM_HOME` | per-user OS path | Data directory of `serve`. |
| `EINFACHLLM_SECRET_DIR` | unset; under the data directory for `serve` | Directory for credentials pasted into the admin UI. See [secrets.md](secrets.md). |
| `EINFACHLLM_ENABLE_MCP_STDIO` | unset | `1` allows MCP servers that run as child processes ([configuration.md](configuration.md#the-stdio-transport)). |
| `FORWARDED_ALLOW_IPS` | loopback only | Proxies whose `X-Forwarded-*` headers `serve` and `gateway` trust ([configuration.md](configuration.md#source-ip--the-ip-allowlist)). |
| `EINFACHLLM_ADMIN_ALLOWED_IPS` | unset | Replaces `access.admin_allowed_ips` while set: a comma-separated list, or `*` for every address. The way back in when the list is wrong ([admin-auth.md](admin-auth.md#allowed-addresses)). |
| `DP_DB_MAX_CONNECTIONS` | `8` | Database connections per pod. |
| `DP_DB_ACQUIRE_TIMEOUT_SECS` | `3` | Longest a request waits for a Postgres connection. While the database is down, `/v1` requests fail after this with a 503 and `Retry-After`, and `/health/ready` reports `unavailable`. |
| `DP_DB_METERING_CONNECTIONS` | `2` | Extra Postgres connections per pod for the background writers (usage, audit). They wait up to 30 seconds for a connection, three times, before they drop rows. `0` shares the main pool and its shorter wait. |
| `DP_DB_STATEMENT_CACHE_CAPACITY` | driver default | Set `0` behind PgBouncer before 1.21 in transaction pooling mode. |
| `DP_HEADER_READ_TIMEOUT_SECS` | `75` | Closes a client connection that sends no complete request head ([deploy-kubernetes.md](deploy-kubernetes.md#production-hardening)). |
| `DP_DRAIN_TIMEOUT_SECS` | `15` | How long open requests may finish after SIGTERM before they are ended and their usage recorded. The process needs up to 10 more seconds to write it, so keep the orchestrator's kill timeout above the sum ([deploy-kubernetes.md](deploy-kubernetes.md#pod-shutdown)). |
| `DP_MAX_RESPONSE_BYTES` | `67108864` | Largest buffered (non-streaming) upstream answer. |
| `EINFACHLLM_SPA_DIR`, `EINFACHLLM_DOCS_DIR` | built-in paths | Where the admin UI and the `/docs` site are served from. |

The command line reads `EINFACHLLM_BASE_URL` and `EINFACHLLM_OPERATOR_TOKEN`
(`admin`), and `EINFACHLLM_URL` and `EINFACHLLM_AUTH_FILE` (`login`, `token`,
`logout`). Every `${NAME}` a setting references must be set as well.

## Docker Compose overlays

![einfachllm Docker Compose stack](compose-stack.svg)

Base stack setup is in [quickstart.md](quickstart.md#option-c-docker-compose-recommended-for-teams-postgres).
Optional services ship as `docker-compose.<name>.yml.example` overlays; copy
the ones you need to their gitignored live names and pass them with `-f`:

| Overlay | Adds | Enable via |
| --- | --- | --- |
| `docker-compose.redis.yml.example` | Redis for exact cross-pod rate limits ([docs](budgets-and-rate-limits.md#exact-cross-pod-limits-with-redis-optional)) | Set `routing.resilience.redis.url`, then restart |
| `docker-compose.sso.yml.example` | Keycloak dev IdP with ready realm ([docs](sso.md)) | Works out of the box |
| `docker-compose.observability.yml.example` | Prometheus + Grafana wired to `/metrics` ([docs](observability.md)) | Set `observability.exporters.prometheus` to `enabled: true` and `require_auth: false` (the bundled scrape sends no token), then restart |
| `docker-compose.vault.yml.example` | HashiCorp Vault (dev mode) ([docs](secrets.md)) | Works out of the box (`${vault:…}` refs) |
| `docker-compose.langfuse.yml.example` | Self-hosted Langfuse v3 tracing stack on `:3001` ([docs](observability.md)) | Set `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` and enable `observability.exporters.langfuse` (restart required) |

On a stack that already seeded its database, change these settings with
`einfachllm admin config-edit metadata.json` and `einfachllm admin reload`; the
Settings page does not offer them.

```bash
# Copy overlays once, then combine with -f:
docker compose -f docker-compose.yml -f docker-compose.redis.yml up --build

# Or use start-compose-stack.sh.example to pin the full stack (auto-adds langfuse if copied):
cp start-compose-stack.sh.example start-compose-stack.sh
./start-compose-stack.sh -d
```

### Scaling & resetting Compose

`gateway` publishes no host port — `gateway-lb` owns `:8000` and round-robins
across replicas:

```bash
docker compose up --build --scale gateway=5
docker compose restart gateway-lb   # refresh nginx upstream list after scaling
```

To wipe **only Postgres** (keeps Grafana/Prometheus volumes; next `up` runs
fresh migrations and shows the setup wizard again):

```bash
docker compose down                 # pass the same -f flags used on `up`
docker volume rm einfachllm_pgdata
```

Use `docker compose down -v` to remove every project volume.

## Backup & restore

All persistent state lives in **one database (Postgres)**: hashed API keys,
cumulative spend, usage/audit logs, alert dedup state, tenancy, and routing
metadata. Pods are stateless, so disaster recovery requires only: the container
image + referenced secrets + a database backup.

> `einfachllm admin config-export --seed` exports structure (routing,
> orgs/teams, SSO mappings, policies) for bootstrapping a fresh environment,
> **not** runtime state (keys, spend, logs). Always use database backups for
> disaster recovery.

### External / managed Postgres

Use native snapshots/PITR or logical dumps (`pg_dump`/`pg_restore` accept the
same `postgresql://` URL as `DATABASE_URL`):

```bash
pg_dump --format=custom --file=einfachllm.dump "$POSTGRES_DSN"
pg_restore --clean --if-exists --dbname="$POSTGRES_DSN" einfachllm.dump
```

### Bundled Postgres

A PVC is not a backup — schedule off-cluster dumps (or WAL archiving via
`wal-g`/pgBackRest), stored encrypted and in a region your data may be in:

```bash
kubectl exec einfachllm-postgres-0 -- \
  pg_dump --format=custom -U einfachllm einfachllm > einfachllm.dump
```

Restore into a fresh install with the gateway scaled to `0` (so boot migrations
do not race the restore):

```bash
helm install einfachllm deploy/helm/einfachllm \
  --set migrations.enabled=false --set replicaCount=0 ...
kubectl exec -i einfachllm-postgres-0 -- \
  pg_restore --clean --if-exists -U einfachllm -d einfachllm < einfachllm.dump
helm upgrade einfachllm deploy/helm/einfachllm ...
```

### After any restore

Spend accrued after the backup is lost (budgets reopen by that amount), keys
minted after the backup stop working, and keys revoked after the backup become
active again — re-revoke them before reopening traffic.

## Upgrade & rollback (Kubernetes)

### Upgrade

1. Take or verify a database backup.
2. Deploy an immutable image tag:
   `helm upgrade einfachllm deploy/helm/einfachllm --set image.tag=<git SHA> ...`
   (if using `secrets.existingSecret`, restart pods manually after secret edits).
3. Verify: `kubectl rollout status deploy/einfachllm`, `curl /health`, and
   `GET /admin/api/providers/health`.

### Rollback

`einfachllm migrate` is **forward-only** (no schema downgrades), and an older
binary refuses an unknown `schema_version` ([migrations.md](migrations.md#rolling-back)):

- **Same schema version (`rust/dataplane/core/schema/HEAD` and `MIGRATIONS`):**
  run `helm rollback einfachllm <revision>`.
- **Older schema version:** scale gateway to `0`, restore the pre-upgrade DB
  backup, then `helm rollback`:

```bash
kubectl scale deploy/einfachllm --replicas=0
pg_restore --clean --if-exists --dbname="$POSTGRES_DSN" einfachllm.dump
helm rollback einfachllm && kubectl rollout status deploy/einfachllm
```

## Key lifecycle (`einfachllm admin`)

`einfachllm admin` manages a running gateway: keys, the database-backed config
draft, tenancy, operator tokens and audit (credentials and errors:
[Transport, auth and failure mode](#transport-auth-and-failure-mode)). `tenancy-sync` validates its desired-state file before
the first request, so a bad file makes zero calls.

```bash
export EINFACHLLM_BASE_URL=http://localhost:8000
export EINFACHLLM_MASTER_KEY=...

einfachllm admin health
einfachllm admin config-validate --dir config
einfachllm admin config-get                 # list: dir, writable flag, files
einfachllm admin config-get metadata.json   # print the draft document
einfachllm admin config-edit metadata.json  # edit in $EDITOR (default vi)
einfachllm admin reload                     # validate and activate the draft
einfachllm admin mint --team platform --user alice --name ci \
  [--allowed-models a,b]
einfachllm admin revoke --id <key_id>
```

### Config draft (`config-get`, `config-set`, `config-edit`, `config-export`, `reload`)

Live configuration lives in the database; YAML only seeds an uninitialized
database once (see [database-metadata.md](database-metadata.md)). The editable
document is the generated `metadata.json` view; raw YAML filenames are refused
with `YAML is bootstrap-only; edit metadata.json or use the structured forms`.
`EINFACHLLM_CONFIG_EDITOR=off` disables all metadata writes — `config-get`
then reports `READ-ONLY` and saves fail with `409`.

* `config-get [NAME]` — without a name, list the config dir, the writable flag
  and every file with its line count; with `metadata.json`, print the document.
  Unknown names fail with `unknown config file "…"`.
* `config-set metadata.json --file PATH | --stdin` — replace the draft from a
  file or stdin. The CLI reads the current revision first and saves against
  it, so a concurrent edit is refused (`409`) instead of overwritten. The
  content must be valid JSON; the server re-validates the whole document.
  Success prints the save receipt plus `run … admin reload to apply it`.
* `config-edit metadata.json` — fetch, open in `$EDITOR` (default `vi`) via a
  temp file, and save back with the read revision. Prints `no changes` when
  untouched, else the save receipt plus the reload reminder.
* `config-export [--draft] [--seed]` — print the active document as JSON
  (default) or the saved draft (`--draft`). `--seed` exports a first-start
  seed: the active document plus `tenancy`, limit/budget policies and SSO group
  mappings rebuilt from team records. It carries no users, issued keys,
  resolved secrets or spend — bootstrapping structure only, not a backup.
* `reload` — `POST /admin/reload`: validate and activate the shared draft,
  swap the in-memory snapshot atomically and sync peers. The response reports
  `restart_required` for boot-only sections (see below).
* `access` and `governance` sections are master-key or full-global-admin only
  (`403` for scoped roles/operator tokens); `tenancy` is never writable
  through config (`409`) — use `tenancy-sync` or the Teams/Users pages.

### Tenancy (`tenancy-sync --file FILE | --dir DIR`)

Reconcile live orgs/teams/users with a desired-state document: `--file` takes
one tenancy YAML file, `--dir` takes a config dir (`tenancy.yaml` plus
optional `teams/<id>.yaml`); exactly one is required. Prints one line per
org/team/user (`created`, `updated`, `unchanged`) and a summary line
(`… created, … updated, … unchanged, … skipped`). Members declared in team
files are skipped while SSO owns identity (`skipped (SSO is enabled — the IdP
owns identity)`); agents sync after people so their owner user exists first.

### API keys (`mint`, `update`, `revoke`, `rotate`, `delete`)

* `mint --team T --user U --name N [--allowed-models a,b]` —
  `POST /admin/keys`. Prints `created key id=… prefix=… name=…` plus the
  `SECRET (shown once — store it now, it cannot be retrieved again)`.
  Comma-separated `--allowed-models` is trimmed and empties are dropped.
  `--budget` / `--limit-policy` were retired: keys carry no budgets or rate
  policy of their own — set the team's `member_budget_policy` /
  `member_limit_policy` instead; passing them fails with that hint.
* `update --id ID [--name N]` — `PATCH /admin/keys/{id}` (rename). Fails with
  `nothing to update: pass --name` when empty.
* `revoke --id ID` — `POST /admin/keys/{id}/revoke`. Takes effect immediately
  locally and propagates via Postgres `LISTEN`/`NOTIFY` (bounded by
  `runtime.caches.key_ttl_seconds`).
* `rotate --id ID [--grace-seconds S]` — `POST /admin/keys/{id}/rotate`.
  Prints `rotated key id=… replaces=…`, whether the old secret was revoked
  immediately or stays valid until a timestamp (`0` = at once, max 7 days),
  and the `NEW SECRET (shown once …)`.
* `delete --id ID` — `DELETE /admin/keys/{id}`.
* Set `access.max_key_lifetime_days` as an offboarding backstop ([scim.md](scim.md#delivery-and-reliability)).

### Operator tokens (`operator-token-mint`, `-list`, `-revoke`)

Scoped Bearer credentials for the admin API (never the SPA): mint and manage
them with the master key, or in the admin UI under **Security** as a full admin.

* `operator-token-mint --name N --permissions a,b [--teams t1,t2] [--expires-in-days D]` —
  `POST /admin/operator-tokens`. Permissions are comma-separated
  (e.g. `analytics:read,costs:read`); at least one is required.
  `--teams` limits the token to those teams and is required for `keys:write`
  ([admin-auth.md](admin-auth.md#a-token-that-creates-api-keys)).
  `tenancy:write` is refused by the server, and `access`/`governance` stay
  read-only for tokens. Expiry is 1–365 days (default 90). Prints
  `created operator token id=… name=…`, the granted permissions, the expiry,
  and the `TOKEN (shown once …)` (`ein_op_…`, stored as a SHA-256 hash,
  expiring after at most 365 days).
* `operator-token-list` — `GET /admin/operator-tokens` (metadata only, never
  secrets). `operator-token-revoke --id ID` — `DELETE
  /admin/operator-tokens/{id}`.

### Audit (`audit`, `audit-verify`, `audit-export`)

* `audit [--actor SUB] [--action SUB] [--since ISO] [--until ISO] [--limit N] [--offset N]` —
  `GET /admin/api/audit`. Actor/action are case-insensitive substrings;
  timestamps are ISO 8601; limit is 1–200 (server default 50).
* `audit-verify` — `GET /admin/api/audit/verify`. Prints the verification
  document; exits `1` with `audit integrity is UNVERIFIABLE — no hashed events
  are available` (nothing hashed yet) or `audit chain verification FAILED —
  see first_break above` (tamper evidence).
* `audit-export [--since ISO] [--until ISO] [--format jsonl|csv] [--out PATH]` —
  stream the export. Without `--out` it goes to stdout; with `--out` it is
  written atomically (temp sibling + rename, so a mid-stream disconnect leaves
  any previous archive intact) and `wrote <path>` goes to stderr.

## Hot reload vs. restart

Publishing metadata (`POST /admin/reload`, `einfachllm admin reload`, or
**Apply (reload)** in the UI) validates the draft, swaps the in-memory snapshot
atomically, and syncs peers automatically. See
[budgets-and-rate-limits.md](budgets-and-rate-limits.md) for budgets/limits and
[configuration.md](configuration.md#routingmodels-and-routingaliases) for
resilience settings (`retries`, `circuit_breaker`, `provider_cooldown`,
`max_concurrency`).

Sections built once at boot are reported under `restart_required` in the reload
response and require a process restart:

- `DATABASE_URL` and `runtime.http` (`upstream_pool`)
- `observability` (including `audit`, `alerts.channels`, `alerts.thresholds`)
- `routing.resilience.redis` (`rate_limit_redis`) and `routing.resilience.health_check.interval_seconds` (`health_check`)
- `routing.resilience.provider_cooldown.sync_seconds` (needs a restart, but the reload does not report it)

Two switches inside `observability` do apply on reload, although the section is
still reported: `audit.expose_content_in_admin` and
`exporters.langfuse.include_content`.

Per-provider `first_byte_timeout_seconds` / `read_timeout_seconds` live under
`routing.providers` and hot-reload normally.

## What to watch

- **Liveness & readiness:** `GET /health` and `GET /health/ready` (DB ping + sink queue depth/drops).
- **Provider health:** `GET /admin/api/providers/health` (`ok` / `auth_error` / `error` / `unreachable` / `not_probeable`). Set `routing.resilience.health_check.interval_seconds` to probe in the background and skip failing providers.
- **Usage & costs:** Admin dashboard (`/admin/app`), `GET /admin/api/stats/summary`, and `/admin/api/stats/top/{dimension}` (operator token needs `analytics:read`).
- **Back-pressure warnings:** Watch logs for dropped events on usage, audit, alert, or Langfuse queues.
- **Security audit (`audit_logs`):** Auth/SSO failures, region/budget/rate-limit denials, key lifecycle, `key.revoke.group_loss`, and `upstream.model_mismatch` — always content-free by default ([compliance.md](compliance.md)).
