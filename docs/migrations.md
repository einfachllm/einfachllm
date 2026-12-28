# Database schema and migrations

The gateway binary owns its schema. `einfachllm migrate` brings the database
named by `DATABASE_URL` (`sqlite://./einfachllm.db`,
`postgresql://user:pass@host/db`)
to the schema this build expects, and `einfachllm gateway` and
`einfachllm serve` run the same migrator at boot before they seed or serve.

## What the migrator does

The schema lives in `rust/dataplane/core/schema/`:

- `baseline_sqlite.sql` and `baseline_postgres.sql` — the whole schema, one
  file per dialect;
- `HEAD` — the id the baselines carry;
- the `MIGRATIONS` list in `rust/dataplane/core/src/schema.rs` — every
  change after the baseline, in order, each with its own id and its SQL
  spelled out for both dialects.

The database records which of these it has in the one-row `schema_version`
table. On every run:

- **Empty database** → created from the baseline, stamped with `HEAD`, then
  every entry of `MIGRATIONS` is applied. Two pods booting against an empty
  Postgres serialize on an advisory lock (`0x65696E66`); the second sees the
  first's tables and reports `up to date`.
- **At `HEAD` or at a known migration id** → the migrations after it are
  applied, each in its own transaction together with the stamp update, so a
  failure leaves the database at exactly the version it says.
- **At an id this build does not know** → refused, exit 1. Newer or unknown
  are indistinguishable to the binary, and it must not guess.
- **Tables but no `schema_version` row** → refused. Nothing says which
  schema such a database has, so the binary never adopts it.

There are no downgrades: a migration is applied forward or not at all.

## Running it

```bash
# Create or advance the database, without a running gateway.
DATABASE_URL=postgresql://user:pass@host/db einfachllm migrate

# The default, for a local run: a SQLite file next to the working directory.
einfachllm migrate
```

### Production (Kubernetes)

The Helm chart runs `einfachllm migrate` as an init container in every
gateway pod (`migrations.mode: initContainer`, the default) or once per
rollout as a pre-install/pre-upgrade hook Job (`migrations.mode: job`, for
`replicaCount > 1` or with autoscaling enabled). Both use the gateway image;
no extra image is needed. With chart-managed credentials the init container
looks like this. With `secrets.existingSecret` it gets that whole Secret through
`envFrom` instead, so the Secret must carry `DATABASE_URL`:

```yaml
initContainers:
  - name: migrate
    image: <the release's gateway image>
    command: ["einfachllm", "migrate"]
    env:
      - name: DATABASE_URL
        valueFrom:
          secretKeyRef:
            name: <fullname>-secrets
            key: DATABASE_URL
```

With `migrations.mode: job` and `secrets.existingSecret`, the hook Job gets
that whole Secret through `envFrom`, like the gateway pods. With chart-managed
credentials the chart-managed Secret is applied only after the hooks, so the
Job reads `DATABASE_URL` via `secretKeyRef` from a pre-install/pre-upgrade
hook Secret (`<fullname>-migrate-db`) and the DSN never appears in plaintext
inside the Job manifest. That Secret shares the Job's lifecycle: removed once
the hooks succeed, kept with a failed Job (whose retries still need it) and
replaced on the next rollout.

### Docker Compose and plain `docker run`

Nothing to run by hand: `einfachllm gateway`, the image's command, migrates
at boot.

## Databases without a schema version

A database that has tables but no `schema_version` row was not created by
this migrator, so the binary refuses it rather than guess. Start from an
empty database: mint keys again, or import tenancy through the config's
`tenancy` section (seeded into an empty database on the first boot) and the
admin API.

## Rolling back

Helm rolls back the deployment, never the schema. An older binary refuses a
`schema_version` it does not know, so roll back only to an image that carries
the same `HEAD` and migration list, or restore the database from a backup
taken before the upgrade together with the older image
(see [operations.md](operations.md)).

## Adding a migration

1. Append a `Migration { id, sqlite, postgres }` to `MIGRATIONS` in
   `rust/dataplane/core/src/schema.rs`. The id is a fresh 12-hex string; the
   SQL is written out for both dialects (they already differ: Postgres
   dropped foreign keys SQLite never could), and nothing reflects.
2. Do not edit the baselines or `HEAD`: they describe the database a new
   install starts from, and the migration list carries everything after it.
   A future squash can fold the list back into new baselines with a new
   `HEAD`.
3. `cargo test -p einfachllm-core schema` runs the migrator against an
   in-memory SQLite; add a test that applies the new entry.
   The `postgres` arm is the one production runs and the one nothing else in
   the workspace executes, so run it too:

   ```
   docker run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:16-alpine
   POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
     cargo test -p einfachllm-core --test postgres_schema -- --ignored
   ```

   Those two tests are the schema ones in `core/tests/postgres_schema.rs`:
   `an_empty_postgres_database_is_created_and_then_up_to_date` proves that a
   fresh Postgres is created from the baseline plus the whole ledger and is
   then up to date; `both_dialects_produce_the_same_tables_and_columns`
   applies the same ledger to a real Postgres and compares the resulting
   table/column shape with what SQLite produces — a column added to one
   dialect and not the other fails there.
4. If the change touches a table the golden test reads (usage, audit, keys),
   re-record `dataplane/tests/golden_expected.json` in the same commit
   (`GOLDEN_RECORD=1 cargo test --test golden`).

## Schema reference

The baselines are the reference: `rust/dataplane/core/schema/baseline_postgres.sql`
is the whole schema at `HEAD`, table by table, with every index and constraint;
the `MIGRATIONS` ledger carries the changes after it.
The tables, in short:

| table | what it holds |
|---|---|
| `organizations`, `teams`, `users`, `team_membership` | tenancy — authored through the admin API/SPA, seeded once from the config's `tenancy` section into an empty database |
| `api_keys` | minted keys: the SHA-256 hash and a 12-character display prefix, never the secret; allowlists, spend, sovereignty flag, expiry, revocation |
| `operator_tokens` | scoped admin tokens (hash + prefix) |
| `providers`, `models`, `model_aliases`, `metadata_sections`, `metadata_versions`, `metadata_state` | live configuration, as draft and published versions ([database-metadata.md](database-metadata.md)) |
| `config_imports` | markers of the one-time config imports |
| `policies`, `policy_versions`, `policy_state`, `policy_defaults` | rate, budget, tool access and cache policies with their versions |
| `team_sso_groups`, `user_invites` | IdP group mappings; open invite links |
| `agents`, `a2a_chains` | the agent register; agent-chain nodes (purged with `usage_retention_days`) |
| `mcp_tools`, `mcp_catalog_state`, `skills` | the MCP tool catalog with approvals; the skill register |
| `oauth_clients`, `oauth_auth_codes`, `oauth_device_codes`, `oauth_tokens` | sign-in of coding agents (`access.oauth`) |
| `response_cache`, `response_state` | opt-in stored answers ([response-cache.md](response-cache.md), [stateful-responses.md](stateful-responses.md)) |
| `response_owners` | which team a provider-held Responses id was handed to: hashes, no content ([stateful-responses.md](stateful-responses.md)) |
| `hardware_servers`, `hardware_deployments` | the hardware inventory |
| `admin_credentials`, `master_credential`, `webauthn_credentials`, `webauthn_consumed_challenges` | admin login: password hashes, TOTP secrets, passkeys, and single-use consumed WebAuthn challenge hashes |
| `usage_logs`, `usage_rollup_hourly`, `rollup_watermarks` | one row per request (success or error) and the hourly rollup the aggregator folds them into |
| `tool_call_logs`, `tool_results`, `a2a_tasks`, `mcp_oauth_tokens`, `mcp_user_oauth_tokens` | the MCP and A2A gateways' ledgers (`a2a_tasks` — one row per task ever created through the gateway — is never deleted, since it is the ownership record, but with `usage_retention_days` set its creating key (`api_key_id`) is cleared once the window has passed. `tool_call_logs` and `tool_results` are purged with `usage_retention_days`; `mcp_user_oauth_tokens` holds each user's own upstream MCP OAuth tokens) |
| `audit_logs` | the hash-chained audit trail (`prev_hash`/`row_hash`) |
| `inference_audit` | prompt/response capture for keys or teams with `audit_content` |
| `alert_states` | the cross-pod dedup ledger for fired budget alerts |
| `spend_deltas` | spend increments not yet added to the `spend` columns |
| `usage_flushes` | the write-behind flush markers that keep a re-delivered usage batch from being billed twice |
| `deleted_entities` | tombstones for deleted keys/teams/users, for reporting |
| `schema_version` | the one-row version stamp described above |

The lifetime spend of a team or organization is its `spend` column plus its rows
in `spend_deltas`: the usage writer stores increments there, and a background
task folds them into the column about once a second. Reading the column alone
can miss the last moments. `api_keys.spend` is for reporting; a key has no budget.


## Metadata initialization

The metadata migration creates `providers`, `models`, `model_aliases`,
`metadata_sections`, `metadata_state` and `metadata_versions`. Schema migration
alone does not import files. The next gateway startup imports the existing YAML
once and seeds any empty tenancy in the same transaction. Existing users and
teams are preserved. Subsequent startups ignore YAML entirely. See
[Database metadata](database-metadata.md) for record versions and rollback-safe
publication. Database backups now include routing metadata as well as tenancy.
