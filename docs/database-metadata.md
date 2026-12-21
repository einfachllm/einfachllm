# Database metadata

Users, teams, providers and models belong to the database. YAML is a one-time
bootstrap input, not live configuration. Both PostgreSQL (shared deployments)
and SQLite (local installations) use this model.

## Storage

| Entity | Tables | Editing |
| --- | --- | --- |
| Users and memberships | `users`, `team_membership` | Users page, tenancy API, SSO/SCIM |
| Organizations and teams | `organizations`, `teams` | Organizations and Teams pages, tenancy API |
| SSO group mappings | `team_sso_groups` | Team create/edit form, tenancy API, one-time config seed |
| Providers | `providers` | Providers page, structured config items API |
| Models | `models` | Models page, structured config items API |
| Aliases | `model_aliases` | Models page, structured config items API |
| MCP servers | `metadata_sections` (`upstreams`) | MCP servers page, structured config items API |
| Other configuration | `metadata_sections` | Settings page (common switches); everything else with `einfachllm admin config-edit metadata.json` |
| Limit policies | `policies`, `policy_versions`, `policy_state`, `policy_defaults` | Policies page (the policy list, type Limits), policy API; `governance.limit_policies` / `governance.defaults` / `governance.model_rate_limits` seed them once (markers `limit_policies`, `inline_limits`, `model_rate_limits` in `config_imports`) |

Providers, models and aliases have individual keyed rows. A model has a
foreign key to its provider in the same metadata version. Each record's
additional attributes are JSON; no YAML documents, filenames or comments are
persisted. Other configuration sections use JSON objects, with routing entities
removed from the section object. Runtime loading and editing do not create
temporary YAML files.

`metadata_state` holds the current revision and active version.
`metadata_versions` identifies drafts and published versions: version `0` is the
editable draft; positive versions retain published records. Publication copies
a validated draft into a new immutable version in one transaction. Stale writes
are rejected with HTTP 409, including writes from different replicas.

Users and teams remain live tenancy records and are not copied into routing
snapshots or overwritten by publication. Their existing permission checks and
cache invalidation continue to apply.

## First startup and migration

1. Connect to `DATABASE_URL` and run schema migrations.
2. If metadata has not been initialized, validate the YAML in
   `EINFACHLLM_CONFIG_DIR` (including the supported legacy split files:
   `providers.yaml`, `models.yaml`, `tenancy.yaml`, `settings.yaml`,
   `mcp.yaml`, `a2a.yaml` and `teams/`).
3. Insert the provider/model/alias records and remaining settings. Seed users,
   teams and memberships if tenancy is empty. Commit the metadata and tenancy
   seed together; concurrent first starts cannot replace the winner's records.
4. Import `access.sso.group_mappings` into `team_sso_groups` once (marker in
   `config_imports`), skipping mappings whose team does not exist yet. This is
   how an upgraded deployment keeps the mappings its config document carried.
5. Build the serving snapshot from the database.

An existing installation imports its routing configuration once when upgrading.
Existing tenancy is preserved. After initialization, restarts ignore local YAML,
including changed or invalid files. The files may be removed. An empty restored
installation must restore its database or supply an initial seed again.

`DATABASE_URL`, the master key, listener settings and secret-manager credentials
remain deployment inputs. Secrets remain references resolved into memory; they
are not exposed as plaintext in metadata reads. Seeding or saving refuses a
literal API key, token, client secret, S3 secret access key, credential-bearing
HTTP sink header (`Authorization`, `X-Api-Key`, `Private-Token`, `Cookie`, ...;
a scheme such as `Bearer ${TOKEN}` is allowed), URL password, or alert webhook
URL. Operator-chosen labels, such as a guardrail pattern named `token`, are not
field names and are not checked. Local development
can use the private local secret store. PostgreSQL deployments require references
available to all replicas, such as environment variables or a secret manager.

## Editing and publishing

Manage providers and models through their existing forms. Saves update DB draft
records. Select **Apply (reload)** to publish them. Other replicas adopt the
published version through Postgres notifications with a five-second polling
fallback. SIGHUP refreshes the published database version; it does not import
local files or publish an unsaved draft.

The **Config** page shows a generated `metadata.json` view of the records,
read-only. To edit that document, use `einfachllm admin config-edit metadata.json`
or `PUT /admin/api/config/files/metadata.json`. The view is assembled on read and
split into entity rows on save; YAML filenames cannot be saved. A whole-document save must send the `revision` it was read at, so it
never overwrites an edit made in between; `einfachllm admin config-edit`
forwards it, `config-set` saves over the revision it reads just before writing.
Only the master key or a full admin session (every permission, global scope)
can change the protected `access` or `governance` sections — an operator token
or a user with a narrower role gets HTTP 403. The same callers get a 403 when
a save adds to an unprotected section a `${...}` reference that only the
protected sections held before (e.g. `access.scim.token`'s reference pasted
into a provider's `api_key`, where a controlled upstream would receive it);
references are compared as the loader resolves them, so `${X}` and
`${env:X}` are the same reference. They also get a 403 for any change to a
`transport: stdio` MCP server — adding, editing or removing one — because a
stdio server runs a command on the gateway host. `tenancy` is refused for
every caller (HTTP 409): users, teams and memberships are edited on their
pages. Save and reload require their respective `config:write` and
`reload:write` permissions.

`einfachllm admin config-export` exports the active metadata view as JSON;
`--draft` exports the draft. The default export is the pure document the config
API round-trips — it carries no tenancy and no limit policies.

`config-export --seed` (equivalently `GET /admin/api/config/export?seed=true`, or
the Config page's **Export redeploy seed** button) exports a *first-start seed*:
the active document plus a `tenancy` block (organizations and teams with their
governance), the `governance.limit_policies` / `budget_policies` / `defaults`
(`member`, `member_budget`) records, and the SSO `group_mappings` rebuilt from
the team records. Saved as `einfachllm.yaml` in a fresh deployment's config
directory, it rebuilds routing, orgs/teams, SSO group mappings, limit and
budget policies on an empty database — the bootstrap already seeds
exactly this shape. Users are not exported; SSO/SCIM re-provisions them at login.
Secret references stay unresolved (`${enc:…}` still needs the same
`EINFACHLLM_MASTER_KEY`).

The seed is **not a backup**: issued keys (hashed), cumulative spend, usage and
audit logs, sessions and alert state are excluded, and spend resets to zero. It
restores structure, not runtime state — for full disaster recovery back up the
database and any required secret store ([operations.md](operations.md)). Because
the seed carries `tenancy` and `limit_policies`, which the config API refuses,
use it only to seed an empty database; never feed it back to the config API.

Helm's ConfigMap seeds an uninitialized database only. Helm upgrades and pod
restarts never reconcile that YAML over database edits. A read-only config mount
therefore does not disable admin editing. `EINFACHLLM_CONFIG_EDITOR=off` can
explicitly disable editing.
