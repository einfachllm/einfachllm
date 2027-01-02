# Secrets

einfachllm keeps **secrets out of the configuration and out of git**: the
configuration carries only references. On a fresh install the YAML seed under
`EINFACHLLM_CONFIG_DIR` may be committed and GitOps-managed; after the first
start the configuration is database metadata and the files are ignored (see
[database-metadata.md](database-metadata.md)).

The **default and recommended** mechanism is the process **environment** — no
phone-home, nothing to install, consistent with the sovereignty rules (see
`AGENTS.md`). Secrets reach the process via the operator's own platform
(Kubernetes `Secret`, Docker env, a Vault sidecar that injects env, …).

Operators who keep secrets in an external manager can **opt in** to having the
gateway read them directly (AWS Secrets Manager, HashiCorp Vault, GCP Secret
Manager, Infisical) — see [External secret managers](#external-secret-managers).
Every backend is built into the binary — nothing to install — and a deployment
that uses only `${VAR}` references makes no outbound calls.

## How it works

Provider API keys under `routing.providers` — and any other credential field —
reference a secret with `${...}` syntax. The general form is
`${scheme:locator#field}`; a bare `${VAR}` is shorthand for `${env:VAR}` (the
historical, unchanged behaviour). The same references work in the first-start
YAML seed and in the stored metadata document:

```yaml
# einfachllm.yaml; the metadata document holds the same object under routing.providers
routing:
  providers:
    - id: mistral
      type: cloud
      region: eu
      base_url: https://api.mistral.ai
      api_key: ${MISTRAL_API_KEY}            # env (default)
      # api_key: ${env:MISTRAL_API_KEY}      # env, explicit
      # api_key: ${awssm:einfachllm/mistral} # AWS Secrets Manager (opt-in)
```

The config loader resolves every placeholder through a small backend registry
(`rust/dataplane/core/src/config/secrets.rs`; loader hook in
`rust/dataplane/core/src/config/loader.rs`):

- A bare `${VAR}` resolves from the process environment, exactly as before.
- A `scheme:` prefix (lowercase) selects a backend; `locator` and the optional
  `#field` are backend-specific (e.g. an AWS secret id + a JSON field within it).
- Resolution is recursive over all string values in the configuration — the
  YAML files as well as the stored metadata document — not just `api_key`. An
  `${env:…}` (or bare `${VAR}`) reference works in any field.
- **Non-`env` schemes only in credential fields.** `enc`, `local`, `vault`,
  `awssm`, `gcpsm` and `infisical` hold credentials, so they resolve only
  where a credential belongs; anywhere else (a `base_url`, a host, a label)
  the load fails with `secret reference with scheme '…' is not allowed in
  '…'`. Otherwise a stored credential could be moved into a URL or other
  field whose value leaves the gateway. The credential fields are:
  - any field named `api_key`, `password`, `username`, `client_id`,
    `client_secret`, `secret_key`, `access_key_id`, `secret_access_key`,
    `token`, `aws_access_key_id`, `aws_secret_access_key`,
    `aws_session_token`, `azure_tenant_id`, `azure_client_id`,
    `azure_client_secret` or `google_service_account_json`;
  - a `headers` entry whose name contains `authorization`, `auth`, `key`,
    `token`, `secret`, `password`, `cookie` or `credential` (split on `-`
    and `_`, case-insensitive — `X-Api-Key`, `Authorization`);
  - an MCP server's `env` values, an alert `webhook.url`, and
    `routing.resilience.redis.url`.
- **Exception:** the client-visible fields `description`, `id`, `name`,
  `currency`, `upstream_model`, `app_name` and a `headers.session` entry must
  be literals. Their values are returned to clients (a model's `description`,
  `name` and `upstream_model` on `/v1/models` and the admin catalogs, `id`,
  `currency` and `app_name` in public and admin responses), so a reference
  there would resolve a secret straight into that output. A `${...}` in one of
  them is refused at load rather than interpolated.
- **The gateway's own secrets are off limits.** A configuration reference can
  never resolve `EINFACHLLM_MASTER_KEY`, `DATABASE_URL`, `REDIS_URL`,
  `VAULT_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
  `AWS_CONTAINER_AUTHORIZATION_TOKEN` or `INFISICAL_CLIENT_SECRET` from the
  environment (names compared case-insensitively), nor a secret-manager
  secret those bootstrap variables were read from (see
  [below](#secrets-that-are-read-directly-from-the-environment)).
- **Dedupe:** a secret referenced N times in one load is fetched once.
- **Fail-fast:** an unset env var, an unknown scheme, or any backend error aborts
  the load. A missing secret is a hard error, never a silent empty string.
  Backend failures that could embed the locator are replaced by a generic
  message naming the scheme (`could not resolve a 'awssm' secret reference`);
  only locator-free messages pass through (a missing environment variable, a
  missing `#field`, the operator's own `VAULT_CACERT` path), so ARNs and Vault
  paths never reach logs or responses.
- Local providers (e.g. Ollama) usually need no key — omit `api_key` entirely.

Secrets are re-resolved whenever the configuration is (re)loaded: at startup,
on `POST /admin/reload`, on `SIGHUP`, and when a peer pod announces its reload
(Postgres notification, with a 5-second polling fallback). `SIGHUP` and a peer
event force a fresh resolution even when the metadata version did not change,
so rotating a secret in the backend and reloading picks up the new value
without a restart (see Rotation). External backends do synchronous network
I/O; that runs in a worker thread, off the request path.

## Secrets that are read directly from the environment

The two keys and `DATABASE_URL` are read by the process itself; configuration
placeholders (`${...}`) are resolved by the loader:

| Variable | Purpose | Read by |
| --- | --- | --- |
| `EINFACHLLM_MASTER_KEY` | Admin API / admin UI master key | `rust/dataplane/dataplane/src/main.rs` , `rust/dataplane/core/src/server_keys.rs`, `rust/dataplane/core/src/adminauth.rs` |
| `EINFACHLLM_ENCRYPTION_KEY` | Encrypts stored credentials and signs sessions, in place of the master key; opens nothing ([admin-auth.md](admin-auth.md#running-without-a-master-key)) | `rust/dataplane/core/src/server_keys.rs`, `rust/dataplane/core/src/config/encrypted_secrets.rs` |
| `DATABASE_URL` | Postgres URL (`postgresql://…` or `postgres://…`) | `rust/dataplane/dataplane/src/main.rs` (`sqlx_database_url` in `rust/dataplane/core/src/config/snapshot.rs` maps it) |
| `${...}` in the configuration | Provider API keys (and any other referenced value) | `rust/dataplane/core/src/config/loader.rs` |

If neither key is set, `einfachllm gateway` and the bare front refuse to start
rather than running with a blank key. They also refuse the same value for
both. `einfachllm serve`
generates a private master-key file in its data directory on first start and
reuses it thereafter.

Each key must be a real secret: a value shorter than 32 characters or with fewer
than 8 distinct characters (a placeholder such as `secret` or `token`, a
truncated paste) is refused at startup by every form. Generate one with
`head -c 32 /dev/urandom | base64`, or take the file `einfachllm serve` writes
(its key is 32 random bytes, URL-safe base64).

`EINFACHLLM_MASTER_KEY`, `EINFACHLLM_ENCRYPTION_KEY` and `DATABASE_URL` are resolved through the **same scheme
backends** at startup: if their value contains a `${...}` reference it is
resolved once (before the app serves traffic) and the resolved value written back
to the environment, so an operator can point them at any registered backend, e.g.
`DATABASE_URL=${awssm:einfachllm/db#url}`. A plain value is used as-is. An
unresolvable reference aborts startup (fail-fast, like the configuration
loader).

### Keeping the gateway's keys in a vault

Start with a plain master key, and move it to a vault whenever you like: store
**the same value** there, replace the variable with a reference and restart.
Nothing stored has to change.

```bash
EINFACHLLM_MASTER_KEY='${vault:secret/data/einfachllm/gateway#master_key}'
```

The same works for the optional `EINFACHLLM_ENCRYPTION_KEY`, and with every
scheme above. `einfachllm rekey` resolves the references too. The value is read
once at startup and kept in memory, so the vault must be reachable whenever a
replica starts.

Every reference resolved this way is then **denied to the configuration**: a
config field naming the same reference fails to load with `secret reference
points to a gateway bootstrap credential`. The same secret without a `#field`
is denied too, since `awssm`, `gcpsm` and `infisical` return the whole secret
(the bootstrap field included) when no field is named. A *different* `#field`
of the same secret stays usable — the Vault quickstart below keeps the master
key and a provider key side by side in `secret/data/einfachllm/gateway`.

The deny list resolves locator aliases first — an AWS ARN or partial ARN is
compared as the secret name it names, and GCP Secret Manager versions of the
same secret compare equal — so naming a bootstrap secret another way does not
bypass the guard. Keeping bootstrap secrets in a secret of their own is still
the simplest arrangement.

Because these bootstrap secrets are read once at startup rather than on
reload, rotating them requires a restart — unlike references in the
configuration, which are re-resolved on every reload.

## Local first-run credentials (`local`)

`einfachllm serve` prepares a separate `secrets/` directory beside its database
and config directory. The guided setup can store a pasted provider credential
there; the configuration holds only `${local:<random-id>}` (in the metadata
document, or in the YAML seed of an uninitialized database). The store uses
owner-only directories (0700) and files (0600), rejects symlinks/hardlinks and
path locators, and never returns the saved value through the setup endpoint.
Failed config validation rolls back the newly created credential.

This is **filesystem protection, not encryption at rest**. The gateway process,
its operating-system user and machine administrators can read the credentials.
Use disk encryption and protected backups as appropriate. Back up the data
directory including `secrets/`; restoring the configuration without it is
insufficient. Deleting a provider does not automatically delete its stored
credential, since another configuration entry or backup may still reference it.

`EINFACHLLM_SECRET_DIR` overrides the directory. Managed `gateway` deployments
do not enable local storage automatically: provision an owner-only directory
outside the routing config and set the variable, or keep using environment/
external-secret references. For multiple replicas prefer your platform's
secret manager; a file written on one pod is not distributed to the others.
Do not commit this directory or copy plaintext provider keys into the
configuration.

## Admin UI credentials on shared PostgreSQL (`enc`)

Where no local store exists — always on shared PostgreSQL metadata, and on
SQLite without an `EINFACHLLM_SECRET_DIR` store — a provider or MCP key pasted
into the admin UI (provider form, guided setup) is encrypted instead. A local
store is never used over PostgreSQL, which refuses `${local:…}` because a file
is not shared between replicas. The record then holds only
`${enc:v2.<key id>.<base64url(nonce ‖ ciphertext ‖ tag)>}`:

- AES-256-GCM with a fresh random nonce per save, under a key derived from
  `EINFACHLLM_ENCRYPTION_KEY` (without one, from `EINFACHLLM_MASTER_KEY`) with
  HKDF-SHA256. The plaintext is never written to
  the database, a metadata version, the audit log or the gateway log, and the
  API never returns it; editing a provider keeps the stored key unless a new
  one is typed.
- **Bound to its position.** A `v2` ciphertext authenticates, as AES-GCM
  associated data, where it was saved: the section, the entry's `id` and the
  field — e.g. section `providers`, entry `mistral`, field `api_key` (MCP
  servers use section `mcp`). Copied anywhere else — another provider's
  `api_key`, a different credential of the same provider, a header, an MCP
  server — it fails to decrypt and the save or load fails with `encrypted
  secret could not be decrypted`. So a key pasted for one provider cannot be
  sent to an upstream another entry names. The id is part of the binding:
  a save that renames an entry in the document editor is refused while the
  entry still carries its `${enc:v2.…}` keys — drop them in that save and
  paste them again afterwards (the item API never renames an entry).
- **`v1` stays readable.** Keys saved before `v2` (`${enc:v1.…}`) carry no
  field binding and keep working in any credential field; nothing re-encrypts
  them. Re-enter such a key in the provider or MCP form to store it as `v2`.
- Every replica reads the same record and holds the same key, so the
  key works on all pods after `POST /admin/reload`, with no restart.
- `GET /admin/api/setup` reports where a pasted key would go as
  `secret_storage`: `"local"`, `"encrypted"`, or `null` (references only).
  On SQLite with a local store, the local store keeps precedence.

The ciphertext is bound to the key it was saved under: the encryption key, or
the master key where no encryption key is set. **Changing or losing that key
makes every `${enc:…}` value unreadable**, and like any reference that cannot be
resolved, the gateway then refuses to start and names the cause. To recover, start with
the previous key. Keep a copy of the key, apart from the database backups.

To change the master key freely, or to run without one, set
`EINFACHLLM_ENCRYPTION_KEY` and run `einfachllm rekey` once
([steps](admin-auth.md#running-without-a-master-key)). While both keys are set,
values saved under either are read. The encryption key itself cannot be
exchanged by a command: before changing it, switch those providers to an
`${ENV}` or secret-manager reference, or note which keys to re-enter. Enrolled TOTP secrets are encrypted the same way; see
[admin-auth.md](admin-auth.md#totp-second-factor) for what a changed key means
for them.

This protects the key at rest in the database and its backups; anyone holding
both the database and that key can decrypt it. For production fleets a
secret manager remains the stronger choice; `enc` is for quickly adding and
testing a provider from the UI.

## External secret managers

Opt-in backends let the gateway **read** secrets from an external manager at load
time. These backends are read-only: rotation is handled by
re-resolving on reload.

### AWS Secrets Manager (`awssm`)

Reference secrets with the `awssm:` scheme:

```yaml
api_key: ${awssm:einfachllm/mistral}                  # whole SecretString
api_key: ${awssm:einfachllm/providers#mistral_api_key} # JSON field within a secret
```

- The locator is the AWS **secret id** (name or ARN). With no `#field`, the whole
  `SecretString` is used; with `#field`, the `SecretString` is parsed as JSON and
  that key is returned.
- **Credentials come from the ambient AWS chain**, never from the configuration
  being resolved — there is no "secret to fetch the secrets". The chain, in order:
  static env (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, optional
  `AWS_SESSION_TOKEN`), IRSA web identity (`AWS_ROLE_ARN` +
  `AWS_WEB_IDENTITY_TOKEN_FILE`), ECS container credentials, EC2 instance
  metadata (IMDSv2; disabled by `AWS_EC2_METADATA_DISABLED=true`). `~/.aws/*`
  files are **not** read. The region is `AWS_REGION` (or `AWS_DEFAULT_REGION`;
  default `us-east-1`). On EKS, attach an IAM role via IRSA with
  `secretsmanager:GetSecretValue` on the relevant secrets.
- The binary signs the request itself (SigV4) — no AWS SDK involved. Binary
  secrets (`SecretBinary`) are unsupported.

### HashiCorp Vault (`vault`)

Reference secrets with the `vault:` scheme:

```yaml
api_key: ${vault:secret/data/einfachllm/mistral#api_key}
```

- The locator is the full **Vault API path**; a `#field` is **required** (a Vault
  KV secret is a set of key/value pairs). For **KV v2** the path includes the
  `data` segment (`secret/data/…`) and values are read from `data.data`; **KV v1**
  paths are flat — both are handled.
- **Address and token come from the ambient environment** (`VAULT_ADDR`, default
  `https://127.0.0.1:8200`; `VAULT_TOKEN`; optional `VAULT_NAMESPACE` for
  Enterprise namespaces), never from the configuration being resolved. In
  Kubernetes, the Vault Agent injector writes a short-lived token the gateway
  reads — no static token in config.
- **Private CA**: `VAULT_CACERT` names a PEM bundle (the same variable the Vault
  CLI reads) that is added to the trust store for the Vault connection. A
  self-hosted Vault behind an internal CA needs it; the built-in Mozilla roots
  alone cannot verify it. There is no switch to skip verification. A
  `VAULT_CACERT` file that is missing or holds no PEM certificate is reported
  by path (`VAULT_CACERT /etc/vault/ca.pem: ...`) — the operator's own
  setting, not a secret. A failure of the connection itself stays generic
  (`could not reach Vault`); its cause (TLS, DNS, the HTTP status and Vault's
  `errors`) is printed to stderr.
- Sovereignty: Vault can run on your own servers.

### GCP Secret Manager (`gcpsm`)

Reference secrets with the `gcpsm:` scheme:

```yaml
api_key: ${gcpsm:projects/my-proj/secrets/mistral/versions/latest}
api_key: ${gcpsm:projects/my-proj/secrets/providers/versions/latest#mistral_api_key}
```

- The locator is the full secret **version resource name**
  (`projects/<proj>/secrets/<name>/versions/<version|latest>`). With no `#field`
  the whole payload is used; with `#field` the payload is parsed as JSON and that
  key is returned (same as AWS).
- **Credentials come from Application Default Credentials**, never from the
  configuration, in this order: a service-account key file named by
  `GOOGLE_APPLICATION_CREDENTIALS` (the binary signs the JWT-bearer assertion
  with the file's `private_key` and exchanges it at the file's `token_uri`),
  else the GCE metadata server (Workload Identity on GKE). Tokens are cached
  and refreshed shortly before they expire. Other ADC sources (`gcloud` user
  credentials, external-account files) are not read; a key file of another
  `type` is refused with a message that names the type, not the file.

> **Sovereignty caveat.** GCP is US-controlled under the CLOUD Act even in EU
> regions — opt-in, the operator's choice. Vault and Infisical can be self-hosted.

### Infisical (`infisical`)

Read secrets from [Infisical](https://infisical.com) (open-source, self-hostable)
over its REST API.

```yaml
api_key: ${infisical:MISTRAL_API_KEY}
```

- The locator is the secret **name**; the project, environment, and path come from
  the ambient environment, as do the machine-identity (Universal Auth) creds —
  never the configuration:
  - `INFISICAL_HOST` (default `https://app.infisical.com`; point at your
    self-hosted instance),
  - `INFISICAL_CLIENT_ID` / `INFISICAL_CLIENT_SECRET` (Universal Auth),
  - `INFISICAL_PROJECT_ID`, `INFISICAL_ENVIRONMENT` (e.g. `prod`),
  - `INFISICAL_SECRET_PATH` (default `/`).
- The gateway logs in with the machine identity, caches the token, re-logs in once
  on a 401, and reads each referenced secret. `#field` parses the value as JSON (like AWS/GCP).

> Infisical is open-source and self-hostable, so — like Vault — it can stay on
> your own servers.

### Adding a backend

A backend is one type implementing the `SecretBackend` trait
(`scheme` + `get(locator, field)`) registered via `register_backend(...)` in
`rust/dataplane/core/src/config/secrets.rs` — `env`, `local`, `enc`, `awssm`,
`vault`, `gcpsm`, and `infisical` ship today.

## Kubernetes

Store secrets in a `Secret` and inject them as environment variables into the
gateway container; the configuration (the YAML seed on first start) references
them by name.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: einfachllm-secrets
type: Opaque
stringData:
  MISTRAL_API_KEY: "sk-..."
  EINFACHLLM_MASTER_KEY: "..."
  DATABASE_URL: "postgresql://user:pass@postgres:5432/einfachllm"
---
# in the Deployment's container spec:
envFrom:
  - secretRef:
      name: einfachllm-secrets
```

The Secret can itself be sourced from your secret store (Sealed Secrets, External
Secrets Operator, Vault Agent injector, …) — einfachllm only sees the resolved
environment, so any of those work without changes to the gateway.

## Docker Compose

Pass secrets via `environment` / an `.env` file (never commit `.env`):

```bash
EINFACHLLM_MASTER_KEY="$(head -c 32 /dev/urandom | base64)" MISTRAL_API_KEY=... docker compose up --build
```

### Vault overlay (secrets in Vault, not `.env`)

To keep credentials in Vault instead of the gateway's environment, run the
`docker-compose.vault.yml.example` overlay (copy it to its gitignored live
name first):

```bash
cp docker-compose.vault.yml.example docker-compose.vault.yml
docker compose -f docker-compose.yml -f docker-compose.vault.yml up --build
```

It stands up a dev-mode Vault (in-memory, KV v2 at `secret/`, UI/API on
`:8200`, root token `dev-root-token`), seeds the demo secrets into it, and wires
the gateway to read its master key from Vault via a `${vault:…}` reference —
`EINFACHLLM_MASTER_KEY=${vault:secret/data/einfachllm/gateway#master_key}`,
resolved at startup (see [above](#secrets-that-are-read-directly-from-the-environment)).
The seeded values come from the same `EINFACHLLM_MASTER_KEY` / `MISTRAL_API_KEY`
/ `OPENAI_API_KEY` host env you'd otherwise pass on the gateway; here they land
in Vault. To source a **provider** key from Vault too, point its placeholder at
Vault in `routing.providers` (the key is already seeded):

```yaml
api_key: ${vault:secret/data/einfachllm/gateway#mistral_api_key}
```

Inspect what's stored at `http://localhost:8200` (token `dev-root-token`) or with
`docker compose exec vault vault kv get secret/einfachllm/gateway`.

> Dev mode is local-only: in-memory storage and a fixed root token. Production
> runs a sealed, persistent Vault with a short-lived injected token (e.g. the
> Vault Agent injector on Kubernetes); the gateway wiring is identical.

## Rotation

For an **env**-backed secret:

1. Update the secret in your platform (e.g. patch the `Secret`).
2. Roll the pods so the new env value is read at startup
   (`kubectl rollout restart deploy/einfachllm`). Env vars are fixed for a
   process's lifetime, so a reload alone cannot pick up a changed env var.

For an `enc:` key, type the new key into the provider form; saving and
applying re-encrypts it and every pod uses it after the reload.

For an **external-backend** secret (`awssm:`, `vault:` …) or a `local:` one:

1. Rotate the secret in the manager (new version).
2. Call `POST /admin/reload` — or click **Reload secrets** on the admin UI's
   Settings page (`reload:write`) — the config is re-resolved from scratch and
   the new value takes effect on every pod with no restart. A reload also
   publishes the metadata draft; the button names saved-but-unapplied draft
   edits and asks before applying them.

## Why env is the default

Env interpolation is the standard Kubernetes pattern: it keeps secrets fully
decoupled from the configuration, adds no parsing surface, requires no extra
dependency, and composes with every secret store that can project into env
(Sealed Secrets, External Secrets Operator, Vault Agent injector, …). The
external-manager backends exist for operators who want the gateway to read a
manager **directly** instead of projecting into env first — opt-in, never
required.
