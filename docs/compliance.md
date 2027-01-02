# Compliance: audit log, retention, export & SIEM feed

The gateway keeps a **content-free** audit trail of security and admin events
in the `audit_logs` table. This page covers what is (and never is) recorded,
how long rows are kept, how to export them as a compliance archive, and how to
forward them to a SIEM. All of it is built in — no external service is required,
and the SIEM feed is opt-in and points at your own collector.

## What is logged — and what never is

Each row is `ts, actor, action, target`, plus the optional `team_id` and
`request_id` correlation columns, `client_ip` and `detail` for admin events, and
the `prev_hash`/`row_hash` chain columns:

- **actor** — the authenticated identity: an API-key id, the first 8 hex chars
  of the presented key's SHA-256 hash (for auth failures; `unknown` when the
  request carried no bearer), `user:<id>`, `operator:<id>` (an operator token),
  `master`, or `system` (the retention purge).
- **action** — the event slug; see [Audit actions](#audit-actions).
- **target** — the object acted on: a key id, model name, request path, an MCP
  server's namespaced tool, an A2A `{agent}/{method}[/{task}]` locator, …
- **client_ip** — where a request to the admin API or a sign-in came from
  ([how the address is found](configuration.md#source-ip--the-ip-allowlist)).
  Empty for `/v1`, `/mcp`, `/a2a` and SCIM requests and for rows of an earlier
  release. An IP address is personal data: it is deleted with its row after the
  retention time. Only org-wide readers see it; a team's own view and export
  leave it empty.
- **detail** — a JSON object with what the target leaves out: `name` and
  `expires_at` (null = never) of a new key or operator token, its `permissions`,
  the `new_key_id` of a rotated key, and for `config.reload` the `addresses` of
  providers, MCP servers and agents that changed and the old and new
  `admin_allowed_ips`.

Never recorded: prompt or response content, API-key secrets, passwords, or
tokens. Audit events are content-free by construction — the payload the audit
sink receives does not contain request/response bodies (see `AGENTS.md`:
"Logging prompt or response content by default" is forbidden).

### Where content can be stored

The gateway stores prompt or response content in three places. All are off by
default:

| Table | Turned on by | Kept for |
| --- | --- | --- |
| `inference_audit` | `audit_content` on a team or key ([below](#inference-content-audit-trail-opt-in-inference_audit)) | `inference_retention_days`; absent = forever |
| `response_cache` | a `cache` policy attached to a team or key; encrypted at rest, purgeable on demand ([response-cache.md](response-cache.md)) | the policy's TTL; expired answers are deleted by a ten-minute sweep |
| `response_state` | `runtime.responses_state.enabled` for the deployment; encrypted at rest ([stateful-responses.md](stateful-responses.md)) | `runtime.responses_state.ttl_seconds` (default one day) |

### Audit actions

Filter the Audit page or your SIEM on these slugs:

| Area | Actions |
| --- | --- |
| Sign-in and credentials | `auth.*`, e.g. `auth.invalid_key`, `auth.expired`, `auth.fail.ip`, `auth.admin_ip_denied`, `auth.sso_login`, `auth.sso_denied`, `auth.suspended`; `oauth.*` |
| Refused requests | `authz.denied.*`, `model.denied`, `region.denied`, `budget.*`, `ratelimit.*` |
| Content checks | `guardrail.block`, `guardrail.redact`, `guardrail.log`, `guardrail.error`, `guardrail.misconfigured`, `guardrail.egress.denied` |
| Tools in `/v1` requests | `llm.tool.*`, `skill.*` |
| MCP gateway | `mcp.call`, `mcp.denied.<reason>` ([reasons](configuration.md#how-agents-reach-the-tools)), `mcp.arg.denied`, `mcp.arg.log`, `mcp.budget.*`, `mcp.ratelimit.*`, `mcp.oauth.*`, `mcp.input_required`, `mcp.state.denied`, `mcp.tool.*` (approvals and risk marks) |
| A2A gateway | `a2a.call`, `a2a.denied`, `a2a.refused`, `a2a.budget.*`, `a2a.ratelimit.*`, `a2a.chain_*` |
| Keys and tokens | `key.*` (`mint`, `update`, `rotate`, `revoke`, `delete`, and `revoke.*` for automatic revocation), `operator_token.*` |
| People and teams | `team.*`, `org.*`, `user.*` (including suspend, resume, disable), `scim.*`, `agent.*` |
| Configuration | `config.edit`, `config.reload`, `policy.*`, `upstream.model_mismatch` |
| Exports, reads and purges | `audit.export`, `audit.verify`, `audit.archive`, `audit.purge`, `audit.events_lost`, `inference_audit.export`, `inference_audit.view`, `inference_audit.purge`, `usage.export`, `usage.purge`, `tool_calls.purge`, `tool_results.purge`, `tool_results.clear_commands`, `a2a_chains.purge`, `a2a_tasks.pseudonymize`, `response_cache.purge` |

#### Refused and failed events

The Audit page shows each action in words with its slug beneath, and has a view
for refused and one for failed events. `GET /admin/api/audit?outcome=refused`
and `einfachllm admin audit --outcome refused` return the same rows.

- **Refused**: the gateway turned the caller away, because of a credential, a
  permission, an allowlist, a guardrail, a rate limit or a budget.
- **Failed**: something broke, for example a guardrail that could not be
  reached (`guardrail.error`), a failed SSO or MCP sign-in, or lost audit
  events.

The audit log stores no status, so both are read from the slug. `mcp.call` and
`a2a.call` are written whether or not the call worked. A failed tool or agent
call is therefore in neither view.

## Retention (`observability.audit.retention_days`)

```yaml
# einfachllm.yaml
observability:
  audit:
    retention_days: 365   # default: absent = keep forever
```

When set, rows older than the cutoff are deleted at startup and then daily
(data minimisation, GDPR storage limitation). A purge that removes rows is
itself audited as `audit.purge` with `deleted=<n> cutoff=<ts>` in the target;
a purge that removes nothing writes no row. Deletes run in bounded chunks (no
giant single transaction on a large backlog), and on Postgres a non-blocking
advisory lock, taken per chunk, keeps two pods from deleting the same rows;
a cycle whose chunks two pods took turns on emits one `audit.purge` row per
pod. Like the other
observability machinery the task is restart-only — changing `retention_days`
takes effect on the next start, not on `POST /admin/reload`; the reload
summary reports the block as `audit` in `restart_required`.

The same machinery covers the usage tables via
`observability.usage_retention_days` — see
[observability.md](observability.md#usage-rollups-and-retention).

## Browsing (`GET /admin/api/audit` / the SPA's Audit page)

The admin SPA shows the audit trail under **Audit** (visible to any session
holding `audit:read` — the builtin `auditor` role or the master key): a
newest-first table with actor/action/target substring filters, an optional
time window, paging, and an expandable row with the full record — including
the `request_id`, so an event can be joined to the request log or SIEM entry.
The `actor` filter also matches a key's name/prefix, but only for keys inside
the viewer's own reach — a `team`-scoped reader cannot probe another tenant's
key names or prefixes (keys with no team are matchable only by an org-wide
reader), so the filter is never an oracle for an identity the list would not
show; each row's `actor` is resolved for display to an `actor_kind`
(`master`/`operator`/`user`/`key`/`deleted_key`/`unknown`) and an
`actor_label` (key name or its delete tombstone), with a bare API-key id
shown when the identity is one the viewer's own reach would not list. Users
are never named: a `user:`/`operator:` actor keeps its raw id even for an
org-wide viewer, and the filter does not match emails. Link buttons download
the export below (the archive is whole-table;
filters do not apply to it). The backing endpoint is
`GET /admin/api/audit?actor=&action=&target=&since=&until=&limit=&offset=`,
returning `{total, items}`. Viewing the list is not itself audited; the bulk
export is.

## Deleted keys and teams (`GET /admin/api/audit/deleted`)

The audit log records *that* a key or team was deleted (`key.delete` /
`team.delete`, with actor and timestamp). It cannot record *what* was deleted:
the row is already gone by the time the async audit writer runs. Since the
retained usage/audit rows keep the deleted entity's id — the delete neither
cascades to them nor nulls the column — that id would otherwise resolve to
nothing forever.

Every hard delete of a key or team therefore also writes a
`deleted_entities` tombstone — in the
same transaction as the delete, because it is the last remaining copy of the
name — holding the entity's name, team/org, the key's owner and prefix, its
lifetime spend at deletion, and who deleted it. `GET /admin/api/audit/deleted`
(`?kind=key|team`) browses them under the same visibility rule as the audit
list, and the SPA shows them as tabs next to the audit events.

This is deliberately *not* a soft delete: the entity row is really removed, so
nothing in the auth path, the key cache, the listings or the uniqueness
constraints changes behaviour, and no endpoint resurrects a tombstone. Deletes
that happened before the table existed left no tombstone.

## Export (`GET /admin/api/audit/export`)

Buffered export of the audit trail — the compliance-archive
path. The whole body is assembled in memory before responding (the batching
bounds what one query loads, but a truly unbounded archive should stream).
Requires the `audit:read` permission (the builtin `auditor` role or the
master key).

```
GET /admin/api/audit/export?since=2026-01-01T00:00:00Z&until=2026-07-01T00:00:00Z&format=jsonl
```

- `since` / `until` (optional, ISO 8601; naive values are read as UTC) bound
  the window as `since <= ts < until`; `until` must be after `since` (400
  otherwise).
- `format` — `jsonl` (default) or `csv`; a different value is a 422.
- `format=jsonl` — one JSON object per row, ending with a trailer
  line `{"export": {"count": N, "sha256": "<hex>"}}`. The digest covers every
  byte before the trailer, so an archived file can be verified later:

  ```bash
  head -n -1 audit-export.jsonl | sha256sum   # must match the trailer
  ```

- `format=csv` — `id,ts,actor,action,target,team_id,prev_hash,row_hash,request_id,client_ip,detail`
  with a header row (no trailer). New columns are appended last so positional
  readers of older exports keep working.

Every export is itself audited (`audit.export`, with the requested format and
window as target). The trailer is integrity evidence for the *archive file*;
tamper-evidence inside the live table is the hash chain below — exports carry
each row's `prev_hash`/`row_hash`, `request_id`, `client_ip` and `detail`, which
the encodings below cover, so an org-wide archive can also be re-verified against the chain construction
independently of the trailer. A `row_hash`
string is self-describing: `v2:<hex>` and `v3:<hex>` name the versioned encodings below, a
bare hex value is a legacy row (its predecessor is then legacy too, or the
genesis constant).

## Tamper-evidence: the audit hash chain

A row written by the current release carries a **self-describing, versioned**
hash — the `v2` encoding:

```
row_hash = "v2:" + sha256(
    "einfachllm-audit-chain:v2" ++
    field(prev_hash) ++ field(ts) ++ field(actor) ++ field(action) ++
    field(target) ++ field(team_id) ++ field(request_id)
)
field(v) = "<byte length>:<bytes>"     for a present value
field(v) = "-"                         for an absent one (no team, no request id)
```

An event with a `client_ip` or a `detail` carries a `v3:` hash instead: the same
material under the domain `einfachllm-audit-chain:v3`, followed by
`field(client_ip) ++ field(detail)`, where `detail` is the stored text. All other
rows stay `v2`, and both kinds link to each other in one chain. A `v2` or legacy
row that shows one of the two values is reported as a break.

During a rolling upgrade to the release that added `v3`, a pod of the earlier
release reports the first `v3` row as a break. Verify again when every pod runs
the new release.

Fields are covered **in that order**, and the encoding is injective: the
length prefix means no field's content can shift a boundary, so `actor
= "a\nb", action = "c"` and `actor = "a", action = "b\nc"` no longer
produce the same material (the previous newline join let them). `request_id`
is covered too, so the correlation id — which ties the row to the request log
and the SIEM record — cannot be rewritten without breaking the row's hash. An
absent `team_id`/`request_id` is encoded as absent (`-`), **not** as the empty
string, so the two are distinct. `ts` is the UTC canonical form
`%Y-%m-%dT%H:%M:%S.%f` (microseconds, truncated before hashing), and
`prev_hash` is the previous row's `row_hash` — for the first chained row the
genesis constant
`sha256("einfachllm-audit-chain-genesis")` =
`1df0356ba28727282abf51cd532805b946e6998ee9aebbf89cb97f8a9a20983f`.

**Control characters are stripped at the write boundary.** `\r`, `\n` and
`\0` are removed from `actor`, `action`, `target`, `request_id`, `team_id`, `client_ip`
and `detail`
*before* the value is hashed **and** stored (and before the SIEM mirror sees
it), so the stored text is exactly the hashed text and no recorded field can
inject a record separator into a downstream JSONL/syslog consumer. The
verifier hashes stored values verbatim and never re-strips them: the writer
already stripped, and a legacy row (written before this) must re-derive over
the bytes it actually stored.

**Legacy rows keep verifying, with no migration.** A row whose stored
`row_hash` is bare hex (no `v2:` prefix) was written by an earlier release
with the old encoding — `sha256("\n".join([prev_hash, ts, actor, action,
target, team_id]))`, which never covered `request_id` — and is verified with
that legacy encoding. The walk chooses the encoding from each row's *own*
stored hash, so an upgraded database verifies an existing chain unchanged and
rows written afterwards (v2) link to the legacy head verbatim. New rows are
never written with the legacy encoding, and a legacy-encoded row appearing
*after* a v2 row is reported as a break: an old writer cannot exist after the
upgrade, so that is a downgrade — an attempt to make a tampered row re-derive
under the weaker, `request_id`-blind encoding — not a genuine legacy row.

Appends are serialized so the chain cannot fork: a transaction-scoped Postgres
advisory lock across pods, and `BEGIN IMMEDIATE` on SQLite. Rows from before the
chain migration have
`NULL` hashes and are counted as unverified (`pre_chain`), not as a proven
break. Hashless rows cannot be distinguished from rows whose hashes were
completely stripped. An entirely hashless or empty table returns `ok: false`,
`checked: 0`, and `first_break: null`: integrity is **unverifiable**, not valid.
Only hashed events contribute to a successful verification's checked count.

Verify at any time with **Audit → Verify integrity** in the admin UI,
`einfachllm admin audit-verify`, or the API. It requires **org-wide**
`audit:read`, because the walk reads the whole table:

```
GET /admin/api/audit/verify
→ {"ok": true, "checked": 12345, "pre_chain": 17, "head": "v3:<hex>", "first_break": null}
```

The check detects a **modified** row (recomputed hash differs — under the
encoding that row's own stored hash names, so editing a legacy, a v2 or a v3 row is
equally caught), a **deleted or inserted** row (the `prev_hash` linkage
breaks), a row **stripped of its hashes** after the chain start, and a
**legacy hash downgraded** into an otherwise-v2 chain; each verification is
itself audited
(`audit.verify`, with `ok=… checked=… pre_chain=…` as target). The chain is
a plain hash chain with no secret in it: it makes evident any change that did
not also rewrite every later row's hashes — an out-of-band edit, a partial
rewrite, a deleted row — and an adversary who recomputes the whole suffix
from the changed row onward is not what it defends against (that is what the
external anchors below are for). Three further limits, by construction:

- **Truncation at the tail** (dropping the newest rows) is not detectable from
  inside the database — nothing links *to* the head. Operators who need this
  covered can anchor the reported `head` hash externally (ticket, printout,
  another system); each uploaded S3 archive (below) also freezes the hashes of
  its period.
- **Events that never became a row** are not in the chain. Each pod queues up to
  10,000 events; when the queue is full or the database stays unreachable,
  further ones are lost. The next successful write then adds an
  `audit.events_lost` row with `lost=<n>`. `einfachllm_sink_dropped_total`
  counts them, and the shipped `EinfachllmSinkDroppingData` alert fires. A
  process killed with events in its queue leaves no such row.
- **Purging at the head is legitimate**: the retention purge (`retention_days`)
  deletes audit rows strictly as an id-prefix, so the first remaining chained
  row becomes the trust root (its stored `prev_hash` still participates in its
  own hash and cannot be altered) and everything after it stays verifiable.

## Scheduled archive to object storage (`observability.audit.archive`)

With `retention_days` active, rows are purged after N days — operators who
must keep audit archives longer point the built-in archive task at their own
S3-compatible store (MinIO first-class; plain AWS by omitting `endpoint_url`).
Off by default, no mandatory cloud dependency; the S3 client is built into
the binary.

```yaml
# einfachllm.yaml
observability:
  audit:
    retention_days: 90
    archive:
      enabled: true
      endpoint_url: http://minio.internal:9000   # omit for AWS
      bucket: einfachllm-audit
      # prefix: audit/            # default
      # interval_seconds: 86400   # default: one object per day
      # format: jsonl             # or csv; jsonl carries the integrity trailer
      # compress: true            # gzip (.gz)
      access_key_id: ${MINIO_ACCESS_KEY}
      secret_access_key: ${MINIO_SECRET_KEY}
```

Semantics (same machinery as the usage export, `observability.s3_export`):

- Each cycle ships the window between the persisted watermark and
  `now - lag_seconds` as one object under
  `{prefix}YYYY/MM/DD/audit-<start>-<end>.<jsonl|csv>[.gz]`, where `<start>`
  and `<end>` are the window bounds as `YYYYMMDDTHHMMSS` UTC and `.gz` is
  written while `compress` is on (the default). Rows **include
  `prev_hash`/`row_hash`**, and a jsonl object ends with the sha256 integrity
  trailer (csv carries none) — each jsonl archive object doubles as an
  external anchor of the hash chain for its period.
- The object key is derived from the window, so a crash between upload and
  watermark commit re-uploads the same object (idempotent PUT); one pod
  exports per cycle (advisory lock). The DB stays the source of truth.
- Every upload is itself audited: `audit.archive` with
  `s3://<bucket>/<object-key> rows=<n>` as target.
- **Guard rail:** with the archive enabled, the retention purge is capped at
  the archive watermark — a row is never deleted before the window it falls
  in has been archived, and the purge refuses to run (with a warning) until
  the archive has written its first watermark. (The audit purge deletes by id
  up to the newest expired row, so a row that a slower pod stamped later than
  an older-id neighbour within the skew window is swept with it; the archive's
  `lag_seconds` is what keeps that window inside an archived one.)

## SIEM feed (`observability.audit.syslog` / `observability.audit.http`)

Forward every audit event, as it happens, to your own self-hosted collector
(Splunk, Elastic, Wazuh, rsyslog, …). Off by default; both channels can be
active at once. Delivery is best-effort and off the hot path — the DB table
stays the source of truth, the feed is a mirror.

```yaml
# einfachllm.yaml
observability:
  audit:
    syslog:
      host: siem.internal
      port: 514
      transport: udp        # or tcp (RFC 6587 octet-counted framing)
      app_name: einfachllm
    http:
      url: https://siem.internal/services/collector/event
      headers:
        Authorization: "Splunk ${SPLUNK_HEC_TOKEN}"   # ${...} secret refs work
      timeout_seconds: 10.0
```

- **syslog** — RFC 5424 messages, facility 13 (log audit), severity
  `info`/`warning` for success/error. The structured-data element
  `einfachllm@32473` carries status/actor/action/target/team_id/request_id/client_ip/detail,
  and the frame ends there (no MSG part). The last four are
  omitted when the event has none (a deployment-level event such as a config
  reload belongs to no team). UDP sends one datagram per event; TCP uses RFC
  6587 octet counting.
- **http** — one JSON POST per event:
  `{ts, status, actor, action, target, team_id, request_id, client_ip, detail}`,
  with `detail` as JSON text. Here the
  optional fields are JSON `null`, not omitted, and a non-2xx answer or a
  redirect is a delivery failure (logged and counted as a drop). Audit events
  are low-volume (denials, auth failures, admin actions), so per-event POSTs
  are fine.

`team_id` is what lets a SIEM rule scope to one tenant; `request_id` is the
gateway's `X-Request-Id`, so an event joins the request log line and the
`audit_logs` row it came from. Both are also columns on the table — the feed
carries the same fields, not a subset. `ts` is stamped when the event is
emitted; the row's `ts` is stamped when its batch is written a moment later,
so the two differ by the flush interval — join on `request_id`, not on `ts`.

Sovereignty: the feed carries the same content-free fields as the table, and
only to the endpoint you configure. No default egress, no mandatory cloud
dependency.

## Inference content audit trail (opt-in, `inference_audit`)

The audit log is content-free. Complete prompt/response records go to the
separate `inference_audit` table, and only for
tenants that explicitly opt in — the path for EU AI Act **Annex III high-risk**
operators who are legally required to retain complete inference logs.
Enable it per team or per key with `audit_content` (default `false`); a request
is captured when its key **or** its team has it set — a key's `false` never
vetoes a team-level capture (the team's retention obligation covers every key
it issues), and a key's `true` only adds capture for that key when the team
has not opted in. The opt-in is derived from
the authenticated key/team looked up server-side, never from request input, and
nothing is stored for anyone who did not opt in. Capture covers
`/v1/chat/completions` (`messages`), `/v1/messages` (the top-level `system`
prompt plus `messages`, with `thinking`/`redacted_thinking` blocks dropped) and
`/v1/responses` (`input` / `output_text`) and the Gemini surface (captured as
the chat request it is translated into), streaming and not;
`/v1/messages/count_tokens` and Gemini `:countTokens` are not captured, and
`/v1/embeddings` and
`/v1/rerank` also send an `input` field but are vectors rather than
conversation content and stay uncaptured. For buffered `/v1/chat/completions`
and Gemini responses, the response recorder captures text content only, so a
response containing only function calls stores no output text (the client still
receives the calls). Each row carries the prompt,
response, model/upstream/protocol, timestamp, token counts, and the team's
`risk_class`/`use_case` (authored with the team, see the
[tenancy API](api.md)) for attribution.

**Retention** is independent of the security-audit window, because content and
security audit have different legal horizons:

```yaml
# einfachllm.yaml
observability:
  audit:
    inference_retention_days: 180   # e.g. ≥6 months for high-risk; absent = keep forever
```

Rows older than the cutoff are purged at startup and then daily, exactly like
`retention_days`; a purge that removes rows is audited as `inference_audit.purge`.
The same window clears the shortened commands kept with an opted-in caller's
tool calls (`tool_results.command`, audited as `tool_results.clear_commands`).

**System of record.** For AI Act retention, this table is the authoritative
log: it rides the DB-backed sink (billing-grade flush/retry, audited purge,
retention windows, and the integrity-checked export below). The
Langfuse content mirror ([observability.md](observability.md)) is
observability-grade by contrast — its queue drops under overload and its
deliveries are tolerated failures — so a copy there may be incomplete and
must never substitute for this table in a compliance case. Content reaches
that mirror only when the deployment's `include_content` switch is on
**and** the team has set `allow_content_export_langfuse`; capture alone
never exports.

**Optional pre-store redaction.** You can strip patterns from the content before
it is written with operator-supplied regexes:

```yaml
observability:
  audit:
    redact_patterns:
      - "[\\w.+-]+@[\\w-]+\\.[\\w.]+"   # e-mail addresses
      - "sk-[A-Za-z0-9]{20,}"           # provider key shapes
```

Each match in the prompt/response is replaced with `[REDACTED]` before storage.
This is a deliberate, operator-scoped transform — it redacts exactly what you
specify, nothing more; it is **not** a full DLP/PII engine.
Invalid regexes fail config validation at load. Empty (the default) stores the
content verbatim. A pattern the regex engine cannot finish on a given text
(e.g. the backtracking limit on pathological content) fails closed: that whole
field is stored as `[REDACTED]` rather than as the content it was asked to
redact.

**Export** — the disclosure path — mirrors the audit-log export's file format
but includes the content columns:

```
GET /admin/api/audit/inference/export?since=&until=&format=jsonl|csv
```

Same org-wide `audit:read` bar as the admin view below (a team-scoped grant is
a 403), the same buffered body and sha256-trailer integrity contract, and the
extraction is itself audited (`inference_audit.export`). The columns are
`id,ts,api_key_id,team_id,org_id,risk_class,use_case,model,upstream_model,protocol,prompt,response,finish_reason,tokens_in,tokens_out`.
Because it carries content, this data is **never** forwarded to the SIEM
feed — that stays content-free by construction.

**Viewing content in the admin UI** is a second, separate opt-in. The request
browser (`/admin/app` → Requests, `GET /admin/api/usage/logs/{request_id}`) will
show a captured prompt/response inline only when all three hold:

```yaml
# einfachllm.yaml
observability:
  audit:
    expose_content_in_admin: true    # default false — export-only
```

1. the tenant captured the content at all (`audit_content` on the key or team);
2. the deployment sets `expose_content_in_admin`;
3. the viewer holds **org-wide** `audit:read` — the same bar as the export, so a
   team lead never reads their team's prompts in a browser tab.

Otherwise the detail view reports that content exists (`content_state:
"hidden"`) without disclosing it, and points at the export. Every inline view is
audited as `inference_audit.view`, exactly like an export. The session view
(`GET /admin/api/sessions/detail`) shows an agent's commands under the same three
conditions and the same audit action. Unlike the retention
and SIEM settings in this block, this flag is read per request, so
`POST /admin/reload` switches it immediately.
