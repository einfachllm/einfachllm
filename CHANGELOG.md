# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Until 1.0.0 the public API surface (OpenAI-compatible routes, admin API, YAML
config schema) may change in a minor release; breaking changes are called out
under **Changed** with a migration note.

## [Unreleased]

### Added
- **Run without a master key**: the new, optional `EINFACHLLM_ENCRYPTION_KEY`
  encrypts stored credentials and signs sessions in place of the master key, and
  nobody can sign in with it. The master key alone is still enough to start.
  With the encryption key set, `EINFACHLLM_MASTER_KEY` can be removed after
  setup; administrators then use SSO or their personal login only. To get back
  in, set any new master key and restart. Both keys can be read from a vault or
  secret manager. See `docs/admin-auth.md`.
- **`einfachllm rekey`** moves everything stored under the master key to the
  encryption key. It can run beside the gateway and be repeated.
- **Operator tokens limited to teams**: `POST /admin/operator-tokens` takes
  `teams`, and a token with teams may hold `keys:write`, so a script can create
  API keys for the members of those teams without the master key. On the command
  line: `einfachllm admin operator-token-mint --teams`.
- **Operator tokens in the admin UI**: full admins create, list and revoke them
  under **Security**. Before, only the master key could.
- Helm: `secrets.encryptionKey`; `secrets.masterKey` is optional next to it.
- `einfachllm admin` uses `EINFACHLLM_OPERATOR_TOKEN` when no master key is set.
- **Allowed addresses for the admin API**: `access.admin_allowed_ips` limits the
  admin API and every sign-in to the listed IP addresses and networks, also on
  the Settings page. The default stays every address. A list without your own
  address is refused, and `EINFACHLLM_ADMIN_ALLOWED_IPS` replaces the list from
  outside. See `docs/admin-auth.md`.
- **Alerts for admin actions**: the webhook or email channel of the budget alerts
  can report new API keys, changed provider, MCP server and agent addresses,
  changes of the allowed admin addresses and repeated failures with the master
  key (`observability.alerts.admin_events`, off by default). A new Prometheus
  rule reports failing admin sign-ins.
- **More in the audit log**: admin events carry the caller's address, new keys
  their name and expiry, and a published configuration the addresses it changed,
  on the Audit page, in the API, in exports and in the SIEM feed. The CSV export
  has two new columns at the end. A tool that verifies the hash chain of an
  export itself has to support the `v3:` encoding (`docs/compliance.md`).
  During a rolling upgrade, verify the chain only when every pod runs the new
  release.
- **Readable audit log**: the Audit page shows each event in words with its code
  beneath, names the key an event is about, and has a view for refused and one
  for failed events. The API and the CLI have the same filter:
  `GET /admin/api/audit?outcome=refused|failed` and
  `einfachllm admin audit --outcome refused`.
- **Guide for OpenBot** (`docs/openbot.md`): run the Bots of CopilotKit's OpenBot
  through the gateway, and give agents that run separately their own identity,
  models and budget.

### Changed
- **Empty lists explain themselves**: organizations, teams, users, providers,
  models, hardware, MCP servers and policies say in one sentence what belongs
  there and show the Add button in the list, to anyone who may add an entry.
  When the list of providers, models or MCP servers cannot be read, the page
  shows the error and no longer calls the list empty.
- **Clearer colors in the admin UI**: in Broadsheet, the default theme, cards are
  now white on the paper-colored page. Gray text and the accent are darker,
  so text, links and buttons reach a contrast of at least 4.5:1 in every theme.
  Green marks what is healthy or active, and the accent marks only what can be
  pressed. The selected tab and the open page are shown quietly instead of in the accent
  color. More requests, tokens or cost is no longer colored as good.
- **Contributing: issue first, for every change.** Anyone may open an issue; a
  pull request, for a bug fix or a feature, is welcome only after the maintainer
  has accepted its issue. The README, `CONTRIBUTING.md`, the docs and the GitHub
  templates now all say so.

### Security
- This release contains security fixes. Upgrading is recommended for everyone.

  **Migration:** nothing to do for the upgrade itself. Two things change when you
  edit the configuration afterwards:
  - To move a provider, or any other entry with a credential, to another host,
    enter its credential again in the same change, or use an environment or
    secret-manager reference that no published configuration uses yet. This also
    holds for full admins and the master key, so update scripts that change
    `base_url` alone.
  - After you move an MCP server with user sign-in to another host, or remove it,
    its stored connections are gone: connect it again, and ask users to connect
    their own accounts again.

### Fixed
- A gateway whose `EINFACHLLM_MASTER_KEY` or `DATABASE_URL` is a reference to
  Vault or another secret manager starts again instead of stopping with an
  error, as in the Vault Compose overlay.
- The SIEM feed reports a refused sign-in with the status `error`; it was `success`.
- The dashboard no longer shows a colored arrow for a change that rounds to 0%.

### Migration
An installation that sets no `EINFACHLLM_ENCRYPTION_KEY` keeps working as it is.
To move an existing one off the master key:

1. Back up the database. Set `EINFACHLLM_ENCRYPTION_KEY` to a new random value
   (`head -c 32 /dev/urandom | base64`) next to the master key, and keep a copy.
2. Restart every replica. Everybody signs in again once.
3. Run `einfachllm rekey` with the gateway's environment until it reports that
   nothing needs the master key any more.
4. Check that an `admin` can sign in through SSO or with their own password, and
   give scripts an operator token.
5. Remove `EINFACHLLM_MASTER_KEY` and restart every replica.

## [0.6.0] - 2026-12-28

Security fixes, four routing strategies instead of seven, and response caching
for streamed answers. Upgrading is recommended for everyone.

**Back up the database before upgrading.** The first start rewrites stored
aliases, and there is no downgrade: going back to 0.5.x means restoring that
backup. Read the **Migration** notes below first.

### Added
- **Streamed answers fill the response cache** (#58): with a cache policy
  attached, a streamed `/v1/chat/completions` answer is now stored like a
  buffered one, once its stream reached its normal end. Broken, aborted,
  cut-off, tool-calling and oversized answers are relayed but never stored. See
  `docs/response-cache.md`.
- **Session affinity for `routing: decision`** (`policy.session_affinity`, off
  by default): a conversation stays on the first target the decision model
  picked for it, so the provider's prompt cache keeps hitting and later turns
  skip the decision. It is remembered until an hour after the last request, and
  shared between pods when Redis is configured. See `docs/routing.md`.

### Changed
- **Four routing strategies instead of seven**: `priority`, `balanced`,
  `weighted` and `decision`. The new `balanced` picks the target with the
  fewest requests in flight and takes turns between equally busy ones.
  `priority` is now the default for an alias that names no strategy.
  **Migration:** stored aliases are rewritten by the schema migration:
  `round_robin` becomes `balanced` with fallback or session affinity on and
  `priority` otherwise, `least_busy` and `latency` become `balanced`, and `cost`
  becomes `priority` with its targets reordered cheapest first. Two of them
  behave differently: former `latency` aliases spread load instead of following
  the fastest provider, and former `cost` aliases keep their order when prices
  change. Scripts and seed files must send the new names; an old one is refused
  with its replacement, and an alias created without `routing` no longer
  rotates. See `docs/routing.md`.
- **Session affinity follows the strategy.** It spread conversations evenly over
  every target, backups included. Under `weighted` it now splits them by weight,
  and under `priority` it has no effect, so conversations stay on the first
  target. Running conversations on such aliases can move once.
- **Changing an alias's targets moves few conversations.** With session affinity
  under `balanced` or `weighted`, adding a fourth equal target moved about 75% of
  the running conversations and now moves about 25%. Removing a target moves only
  its own conversations, and reordering targets moves none. While a target
  cannot serve, its conversations spread over all the others. Many running
  conversations on such aliases move once with this upgrade.
- **The Helm chart's bundled PostgreSQL runs the official `postgres:17` image**
  instead of Bitnami's, which has had no security updates since August 2025. The
  chart (0.3.0) has no dependency any more. **Migration:** only for installs with
  `postgresql.enabled=true`: the new database starts on a new volume, so dump and
  restore once as `docs/deploy-kubernetes.md` describes. `helm upgrade` stops
  before changing anything while the old volume is there; ArgoCD and
  `helm template` cannot check that, so dump first. Remove `postgresql.image` and
  `global.security` from your values.
- **A throttled or failing model no longer takes its provider's other models
  out.** `429` parks, circuit breakers and the latency estimate now apply to one
  model at a provider. Only connections that cannot be made count against the
  whole provider, and `max_concurrency` stays per provider. While pods of two
  versions share cooldowns through Redis, older pods ignore the per-model ones.
- **A request the database cannot authenticate is a 503, not a 502.** It carries
  `Retry-After: 5`. The error type and message are unchanged.

### Removed
- **The routing strategies `round_robin`, `least_busy`, `latency` and `cost`**;
  see above.

### Fixed
- **Langfuse content is no longer lost when the database is slow.** With the
  content export on, a generation was sent without its prompt and answer when the
  captured row took longer than a second to be written, for example after one
  failed write. The exporter now waits up to five seconds.
- **A cancelled request is recorded and billed.** A request that ends before the
  provider has answered now counts with the estimate used when a provider reports
  no usage, as status `error` with code `499`. Set a completion limit on requests
  to keep the estimate close.
- **A restart no longer loses the usage of open streams.** After SIGTERM the
  gateway waited for open requests without a limit, so Kubernetes killed it
  before it had recorded them. Open requests now get `DP_DRAIN_TIMEOUT_SECS`
  (default 15) to finish; what still runs is ended and its usage recorded. The
  Helm chart allows 120 seconds and keeps a terminating pod serving for 5
  seconds while load balancers let go of it (`shutdown.*`); the Compose files
  set a matching stop timeout.
- **Requests fail fast while Postgres is down.** Each one waited 30 seconds for a
  connection, as did `/health/ready`, so requests piled up. They now fail after
  `DP_DB_ACQUIRE_TIMEOUT_SECS` (default 3). Startup still waits 30 seconds for
  the database.

### Security
This release contains security fixes. **Migration:**

- With `access.oauth` on, list the callback host of every hosted client (for
  example `claude.ai`) in `access.oauth.trusted_redirect_hosts`; loopback and
  app-scheme callbacks need no entry.
- If a key no longer uses its user's own connected accounts, that user rotates
  it once.
- An expired key can no longer be rotated (409); mint a new one.
- Automation that uses `config:write` sends the credential itself when it adds a
  provider or moves the host of an entry with a stored credential, or uses the
  master key.
- Response ids are kept per team on native Responses models. See
  `docs/stateful-responses.md`.
- The ID token of a single sign-on provider must carry `sub`. Existing users are
  bound to it at their next sign-in; an account recreated at the provider is
  released once with `DELETE /admin/api/users/{id}/sso-identity`. See
  `docs/sso.md`.
- Changing a password also ends the user's coding-agent sign-ins; API keys stay.
- Stored TOTP secrets are encrypted at the first start. During a rolling upgrade,
  replicas of the old version refuse TOTP sign-ins until they are replaced. After
  a change of `EINFACHLLM_MASTER_KEY` users with TOTP need a password reset by an
  admin and enrol again.
- OAuth client registration is limited to 20 and device requests to 60 a minute
  per client address. Registered apps nobody signed in through within 7 days are
  removed.

## [0.5.3] - 2026-12-27

Prompt-based routing with a decision model, the admin UI in Chinese, and two
soft themes in place of three old ones.

### Added
- **Aliases routed by a decision model** (`routing: decision`): a small model
  reads each prompt and picks the target whose `when` text fits, for example a
  local model for simple questions and a cloud model for complex coding. It
  answers `POST /v1/systemone` (NVIDIA Nemotron 3.5 Decision, vLLM Semantic
  Router). If it times out, fails or is less confident than `min_confidence`,
  the first target leads. `einfachllm_routing_decisions_total` counts the
  picks. See `docs/routing.md`.
- **Chinese (Simplified) as a third admin UI language**, next to English and
  German. A browser set to Simplified Chinese starts in it; the language
  buttons in the sidebar switch at any time.
- **Porcelain and Blossom themes** in the admin UI: white cards floating on
  misty blue or blush, round corners, pill controls and six distinct chart
  colors.

### Changed
- **Hardware is marked as experimental** in the navigation, on its page and in
  the API reference: it is still being worked on and may change.

### Removed
- **The Sepia, Terminal and Colorful themes.** A browser that had one selected
  moves to the closest remaining theme: Sepia to Porcelain, Terminal to Dark,
  Colorful to Blossom. Broadsheet stays the default.

## [0.5.2] - 2026-12-26

Rate-limit and budget headroom headers, `/v1/me` and developer CLI commands,
plus an alias `budget_policy` fix and faster own-account MCP connects.

### Added
- **Rate-limit and budget headroom on `/v1` responses:** successful model calls
  and refusals now carry `x-ratelimit-limit/remaining/reset-{requests,tokens}`
  for the tightest applicable member, team, org or model bucket, plus
  `EinfachLLM-Budget-Remaining`, `-Scope`, `-Period` and (for calendar-month
  windows) `-Resets-At` for the tightest budget. `insufficient_quota` names the
  window and its reset instant, e.g. `budget exceeded (team, calendar_month);
  resets at …`.
- **`GET /v1/me`:** the presenting API key or OAuth token's identity,
  effective limits and budgets (the same view as the admin effective-limits
  endpoint), and its owner's usage in the credential's team. Optional
  `?window=` and `?model=`.
- **Developer CLI commands:** `einfachllm status`, `einfachllm models` and
  `einfachllm usage` (with `--json`) show identity, effective limits, budget
  headroom, usage and the credential's model catalog, using a static key
  or the `einfachllm login` token store.

### Fixed
- An alias accepts `budget_policy`, as documented and offered by its form; it was
  refused as an unknown field.
- **Connecting an own MCP account right after an account change works:** a
  connection started in the same second as the user's creation, sign-out or
  password change was refused with "The account that started this connection is
  no longer active". The connect flow now dates its state in milliseconds, like
  the revocation it is compared with. A flow already in progress during the
  upgrade completes.

## [0.5.1] - 2026-12-23

### Fixed
- **Requests with many tools no longer stall the gateway below full CPU:** large
  agentic requests made the worker threads wait on each other in the memory
  allocator, so latency jumped while cores were still free. The gateway now uses
  mimalloc and sizes tool schemas without copying them.

## [0.5.0] - 2026-12-23

Gemini CLI connects natively, Codex keeps its tools on translated models, a team
or organization can be stopped in one step, and MCP speaks the 2026-07-28
revision.

**Upgrading:** some changes need action; read the **Migration** notes under
**Changed** first. The database is migrated at start and cannot be downgraded,
so back it up. 0.4.2 was never published as a release: coming from 0.4.1, you
get the 0.4.2 changes below as well.

### Added
- **Gemini API:** Gemini CLI and the Google Gen AI SDKs connect directly
  (`/v1beta/models/…`) and reach any model the key may use, with the same limits,
  guardrails and policies as the other APIs.
- **Emergency stop:** **Stop access** on a team or organization page refuses all
  its keys, tokens and workload identities until access is resumed. Nothing is
  revoked. Also `POST /admin/api/{teams,orgs}/{id}/suspend` and `/resume`; needs
  global `tenancy:write`.
- **MCP 2026-07-28** next to `2025-06-18` on the same `/mcp`. Old and new clients
  and servers can be mixed without configuration. A server can ask the user for
  input in the middle of a call.
- **Coding agents keep their tools:** Codex tools such as `apply_patch` now work
  on models reached through the Chat translation, local ones included. Tools
  without an equivalent are named in the `x-einfachllm-dropped-tools` header.
- **Conversation state for `/v1/responses`:** the gateway can keep the
  conversation behind `previous_response_id` for models that do not, encrypted
  and with an expiry. Off by default (`runtime.responses_state.enabled`); see
  `docs/stateful-responses.md`.
- **Guided setup:** `einfachllm init` connects a first provider (Ollama, LM
  Studio, OpenRouter or OpenCode Zen) from the terminal.
- **Connect a client:** ready-to-copy settings for Claude Code, Codex, Gemini
  CLI, Cursor, Python and MCP on every key page.
- **Session view:** each tool call shows what it did, with a label such as "Sends
  data out" and how sure it is. The command itself is stored only for teams or
  keys with `audit_content`, and shown only to an org-wide auditor when
  `expose_content_in_admin` is on.
- **Hide admin pages** a small installation does not need
  (`access.admin_ui.hidden_pages`, or the Settings page). Display only;
  permissions are unchanged.
- MCP server templates for Microsoft Learn and AWS Knowledge, which need no
  credential.
- The public website serves an `llms.txt`.

### Changed
- An API key works only while its owner is a member of the key's team.
  **Migration:** a key whose owner has left the team stops working; add the owner
  back or create a new key.
- Guardrails read every tool result and unknown item in a `/v1/responses`
  request. **Migration:** a coding agent whose shell output or patches match a
  blocking rule is now refused; review blocking rules that apply to agents.
- Tool policies also cover tools declared outside `tools[]` (Anthropic
  `mcp_servers`, Chat `web_search_options`, legacy `functions`, and
  `additional_tools`, `tool_search_output`, `namespace` and built-in tools on
  Responses), and `@shell` includes `local_shell`. **Migration:** add the tools
  callers should keep to their allowlist.
- `/v1/responses` with `background: true` is refused with a 400, because its
  result could not be fetched. **Migration:** send the request without
  `background`.
- A message role the target model does not support is a 400 instead of being
  dropped without notice. **Migration:** replace legacy roles such as `function`.
- Timeouts, cooldowns, intervals and cache lifetimes are limited to one year.
  **Migration:** lower any larger stored value before upgrading, or the
  configuration is refused.
- A guardrail deny list may not contain empty terms. **Migration:** remove them
  before upgrading, or the configuration is refused.
- Redirects from a secret manager are no longer followed. **Migration:**
  configure its final address.
- An answer from the response cache counts towards `successful_rpm`.

### Fixed

**Usage and budgets**
- A stream that breaks off before reporting its usage is billed with an
  estimate instead of zero output tokens.
- On Postgres, one invalid usage value no longer discards the usage rows saved
  with it, and statistics read from the usage rollup load again.
- Anthropic cache tokens are counted correctly in streams.

**Models and clients**
- `developer` and `system` messages reach Anthropic, Bedrock and
  OpenAI-protocol models; some were left out without notice.
- Anthropic `tool_choice` `auto` and `any` are no longer refused under a tool
  allowlist.
- Claude Code sessions show their real session id, and Gemini CLI requests are
  recognized in the per-agent statistics.

**MCP**
- Reconnecting an MCP server that uses OAuth works at once instead of waiting
  for an earlier failure to expire.
- The rate-limit alert rule also counts MCP and A2A refusals.

**Installation and operation**
- The Helm chart installs with its default values again, and its install notes
  no longer print the master key.
- A first start that fails can be repeated without losing the configured limits.
  **Check** the Policies page if your very first start once failed.
- An unknown database schema is explained, with the ways out, instead of a bare
  version error.
- An extreme duration or token lifetime no longer crashes requests or the start.
- Team admins see the refusals of their own team in the audit log (new entries
  only).
- The documentation now says what the gateway always did: all regions are open
  by default. Close the ones you do not want (`governance.open_regions`, or
  `allowed_regions` per organization).
- Skills registry timestamps on Postgres use the same format as elsewhere.

### Security
- With `on_tool_change: pending`, a changed MCP tool goes back to review before
  an agent can see it, and changes to its title, annotations or output schema
  count too. The default, `keep`, leaves it approved. Existing approvals stay
  valid.
- Skill approval and limits are enforced on `/mcp`, and
  `POST /v1/policy/authorize-tool` gives the same answer as a real MCP call.
- Shell, patch and computer calls in a model's answer, and the arguments of an
  MCP prompt, go through guardrails and tool policies.
- Presidio or Lakera answering without a verdict blocks the request instead of
  letting it pass, and very long deny lists are always applied.
- The login throttle counts IPv6 clients per `/64` network, so changing
  addresses no longer avoids it.
- Logging out, disabling a user or removing a member can no longer be outrun by
  a password change, login or key creation running at the same moment.
- `ecdsa` updated for RUSTSEC-2026-0675, along with other dependency updates.

## [0.4.2] - 2026-12-13

### Added
- Developer SSO Device Flow (RFC 8628) and client-facing MCP OAuth 2.1
  (RFC 9728, RFC 8414, PKCE S256, RFC 7591 dynamic client registration,
  RFC 7009 revocation) (#94):
  - Opt-in `access.oauth` config (`enabled`, `issuer`, token/device-code TTLs,
    `allow_dynamic_registration`).
  - CLI commands `einfachllm login`, `einfachllm token` (auto-refreshing,
    compatible with Claude Code `apiKeyHelper`), and `einfachllm logout` with
    atomic, `flock`-serialized credential storage in
    `~/.config/einfachllm/auth.json`.
  - OAuth 2.1 scope/resource enforcement across `/v1` (`llm`) and `/mcp`
    (`mcp`), refresh-token rotation with reuse detection, and admin token
    inspection/revocation endpoints. See `docs/sso.md#developer-sso--mcp-oauth-21`.
- Local stdio-to-Streamable-HTTP MCP bridge `einfachllm mcp-bridge` (#96):
  - Bridges stdio-only desktop/IDE coding agents to a remote gateway's `/mcp`
    endpoint using either `--api-key` (`EINFACHLLM_API_KEY`) or the
    auto-refreshing `einfachllm login` OAuth store (with transparent `401`
    refresh-and-retry), forwarding `X-EinfachLLM-Session`, `EinfachLLM-Skill`,
    custom `--header`s, JSON/SSE responses, and optional `GET /mcp` server
    notifications.
- `protocol: bedrock_converse`: Amazon Bedrock's Converse API, the one
  request shape Bedrock offers for every model it serves — Mistral, Meta
  Llama, Amazon Nova, Cohere, DeepSeek as well as Claude. `protocol: bedrock`
  (InvokeModel) reaches Claude only. Chat Completions, `/v1/messages` and
  `/v1/responses` reach a Converse target buffered and streamed, with tool
  calling, inline images (documents through `/v1/messages`), and reasoning
  blocks; the same static AWS credentials, SigV4 signing and EU-border checks
  as `protocol: bedrock` apply. An image or document named by URL is refused with a 400 rather than
  fetched. See `docs/configuration.md#amazon-bedrock-converse-every-model`.

### Changed
- A refusal stop (`stop_reason: refusal` on Anthropic-family targets, a
  Bedrock guardrail or content-filter stop on Converse) is now reported as
  `finish_reason: content_filter` on Chat Completions and as an `incomplete`
  response with reason `content_filter` on Responses, instead of `stop` /
  `completed`. A stop at the model's context window
  (`model_context_window_exceeded`) is reported as `length`. Neither is
  stored by the response cache any more, which keeps complete (`stop`)
  answers only.

### Fixed
- Admin UI: a KPI tile whose value is a phrase (the Organizations page's
  "all follow the default regions") wraps inside its tile instead of spilling
  out of it.

## [0.4.1] - 2026-12-11

### Added
- Unified tool and skill governance across `/v1`, `/mcp`, and local agent
  policy checks (#91):
  - Fingerprinted skills registry (`skills` table, migration `9c2e4b7a1f30`)
    with `GET /admin/api/skills`, `PUT /admin/api/skills/{id}`,
    `PATCH /admin/api/skills/{id}/decision` (binding approval to
    `expected_hash` with `409 Conflict` on drift), and
    `DELETE /admin/api/skills/{id}`, plus automatic revert to `pending` when
    an approved skill's `content_hash` changes.
  - Extended `tool_access` policies with `llm_tools` (supporting `@shell`,
    `@file_write`, `@file_read`, `@web`, and `@git` aliases), `skills`,
    `llm_tool_mode` (`filter` | `reject`), and regex-based `arg_rules`
    (`any` | `llm_tool` | `mcp_tool`) enforced across `/v1` request gating,
    buffered and streaming response tool-call inspection, live `/mcp` calls,
    and `POST /v1/policy/authorize-tool`.
  - Admin SPA support in the `tool_access` policy editor/views and a new
    Skills Registry UI reachable at `/skills` (`config:write`) and `/mcp`.
- Text-to-speech endpoint `POST /v1/audio/speech` (#39, #89).
- Exact session pricing, live cost headers, session budgets, and A2A session
  roll-up (#90).
- Login page world map (#75, #76): with `access.login.model_catalog` on, the
  catalog sits under a map of the continents its models run in — open by
  default (`governance.open_regions`) or restricted to organizations that open
  them — and picking a continent narrows the list. A second opt-in,
  `access.login.show_providers` (default off), names the providers on the map
  and on each model; `GET /admin/public/models` then carries `providers`, and
  always carries `open_regions`.
- Process-local L1 cache in front of the exact response cache (#38, #65).
- Short-TTL budget spend cache with singleflight and parallel cold reads
  (#46, #53).
- Session affinity toggle on the alias form (#56) and model type filter in
  the catalog (#57).

### Changed
- Admin UI forms (provider, model/alias, MCP server, API key, user, team)
  share one layout with unified inline validation, model discovery, pricing
  ergonomics, collapsible optional sections, "Copy as curl", explicit
  "All" / "Only these" scopes, in-app destructive confirmation dialogs, and a
  consolidated palette (#85, #88).
- Redesigned MCP registry with card grid, detail view, and table toggle (#82).
- Simplified quickstart to a 3-way install with a ready-to-run
  `docker-compose.yml` (#87).
- Decoupled usage spend deltas and deterministic bulk updates to optimize
  Postgres metering ingestion (#60, #62).
- Regions are continents, opened per organization (#70, #76). A provider, MCP
  server, A2A agent or SaaS guardrail step names where it runs: `local`
  (on-prem), `eu`, `north_america`, `south_america`, `asia`, `oceania` or
  `africa`. A request reaches it only when that region is open to the caller's
  organization: the org's own `allowed_regions` list, else the new
  deployment-wide `governance.open_regions` (all seven openable regions by
  default, narrowable on the Settings page). The admin UI picks regions from a
  list and shows an organization's open regions next to its other limits.
  **Migration:** the per-key, per-agent, per-org and per-alias
  `allow_non_eu` switches are gone. The admin API refuses the field with a
  422 that names its replacement, and `admin mint --allow-non-eu` is removed.
  A seed alias policy's `allow_non_eu` is ignored; a seed organization's
  `allow_non_eu: true` opens every region for it. A stored `region: other` is
  migrated to `unassigned`, which no organization can open, so those
  providers, MCP servers and agents stop serving until you set their real
  region. A SaaS guardrail step (`lakera`) without a `region` never runs.

### Fixed
- Inbound connections that never finish a request are closed (#83). The server
  left hyper's HTTP/1 header-read timeout unarmed, so a client that connected
  and sent nothing, trickled its request head, stalled inside the HTTP/2
  preface or parked an idle keep-alive connection held a socket and a task
  until the kernel dropped the peer. Each of these is now closed after 75 s
  (`DP_HEADER_READ_TIMEOUT_SECS`); a request whose head has arrived (a slow
  handler, an upload, an `/mcp` SSE stream) is not affected. Behind a reverse
  proxy whose upstream keep-alive idle timeout is 75 s or longer (Caddy,
  Google Cloud load balancers, Envoy), raise the variable above it.
- MCP server templates now use a region the gateway accepts (#84).
- Bumped `serde_json` to `1.0.157` for RUSTSEC-2026-0649 and RUSTSEC-2026-0650
  (#64), along with Cargo, frontend, and GitHub Actions dependency updates
  (#16, #49, #67, #74, #86).

## [0.4.0] - 2026-12-05

### Added
- Response cache (#38): an opt-in, exact-match cache for
  `/v1/chat/completions`. A new `cache` policy kind (`ttl_seconds`,
  `max_entries`, `share: key|team`) is attached as `cache_policy` to a team or
  key (`PUT /admin/api/{teams,keys}/{id}/cache-policy`; `"off"` opts a key out
  of its team's policy). A repeated request is answered from the gateway's own
  database, encrypted at rest, without calling the provider
  (`x-einfachllm-cache: hit|miss|bypass`); `Cache-Control: no-cache` /
  `no-store` opt out per request. Stored answers can be cleared per team or key
  (`DELETE …/response-cache`), and Prometheus counts hits and the tokens and
  cost saved. Nothing is cached without an attachment. See
  `docs/response-cache.md`.
- Release archives for macOS (`einfachllm-<version>-macos-x86_64.tar.gz`,
  `-macos-aarch64.tar.gz`, which `install.sh` already looks for) and Windows
  (`einfachllm-<version>-windows-x86_64.zip`, `-windows-aarch64.zip`, a
  self-contained `einfachllm.exe` with `static\`), built and smoke-tested on
  native runners next to the Linux ones and listed in the signed `SHA256SUMS`.
  On Windows the owner-only local secret store (`${local:…}`) is unavailable,
  so pasted provider keys go to the encrypted store, and `SIGHUP`/`SIGTERM`
  handling is replaced by Ctrl-C and `POST /admin/reload`.
- Release notes are the commits since the previous tag, grouped into
  Features, Bug Fixes, Security, Dependencies, Documentation and Other
  Changes, each with its commit and pull request linked and a compare link
  (`scripts/release-notes.mjs`). A pull request that changes the release
  machinery builds and smoke-tests every archive without publishing.
- Signed releases: the release workflow attests build provenance for the
  archives and `SHA256SUMS`, signs `SHA256SUMS` with cosign
  (`SHA256SUMS.sigstore.json`), and signs the image digest with cosign plus a
  provenance attestation and an SBOM. `SECURITY.md` shows how to verify them.
- Security scanning in CI: `cargo deny` (RustSec advisories, license
  allowlist, crates.io-only sources; `rust/dataplane/deny.toml`), a Trivy
  scan of the image and OpenSSF Scorecard.
- The admin SPA sidebar shows the attribution and source offer the NOTICE's
  AGPL section 7(b) term requires: "einfachllm · AGPL-3.0 · Source code".
- `docs/introduction.md`: a plain-language introduction for newcomers (what an
  LLM gateway is, the problems einfachllm solves, fit, cost, adoption path and
  a glossary), linked from the README, the docs index, the quickstart, the
  website and `/llms.txt`. The README opens with a plain explanation and an
  "Is it for you?" section; the quickstart gains a "Before you start" section
  and an option chooser.

### Changed
- **Breaking:** the `enduser` role is gone; `member` is the only name for
  the builtin self-service role (it was an alias with identical grants). The
  Access matrix shows one column, role pickers no longer offer `enduser`, and
  a user, membership, SSO mapping or seed naming `role: enduser` is refused
  with a 422. Simplification.
- **One list for every policy type.** The Policies page no longer has a tab
  per kind: limit, budget, tool-access and response-cache policies are one
  table with a Type column and a Type filter (`?kind=…`), and "New policy"
  asks for the type first. Budget policies are edited there with the same
  draft → activate flow as the others; the Budgets tab keeps the spend
  overview. Old links (`?tab=limits`, `?tab=toolAccess`) open the list
  filtered to that type.
- The documentation site (`site/`, also served at `/docs`) is English only:
  the German landing page, handbook, editions page and blog are removed and
  the English pages moved from `/en/` to the root (`/handbook/`,
  `/reference/`, `/editions`, `/blog/`). Old `/en/…`, `/handbuch/…` and
  `/editionen` links on GitHub Pages redirect to their English pages. The
  admin console keeps its German translation.
- Release workflow: least-privilege token scopes per job, no build caches,
  every action pinned to a commit SHA (all workflows).
- Oleksandr Levchenko is named as licensor and copyright holder in `NOTICE`,
  `docs/licensing.md`, the README and the package metadata.
- Contributor License Agreement 2.1: the license to the Maintainer is stated
  as perpetual, worldwide, irrevocable and sublicensable, and passes to a
  successor the project's rights are transferred to.
- `PUT /admin/api/policies/defaults` now patches each field independently: an
  absent field keeps its stored value and an explicit `null` clears it. A
  client that cleared the member rate default by omitting `member` must now
  send `{"member": null}`; a budget-only save no longer rewrites the rate
  default, and two concurrent saves of different fields cannot overwrite one
  another. Scope defaults must name a policy with an active version (422
  otherwise). The Policies page edits all three scopes in one Fallbacks card
  and links policy names to a detail page with versions, attachments and an
  impact preview.

### Fixed
- Usage rollup on PostgreSQL: the hourly rollup's counters were 32-bit
  `integer` columns, so an hour whose tokens for one team, model, provider and
  status summed past 2,147,483,647 failed the aggregator's insert with
  `integer out of range`. The watermark then never advanced, and raw rows aged
  out by retention were lost unaggregated. A migration widens the counters to
  `bigint`; a stalled rollup resumes on its next cycle.
- Passkeys on PostgreSQL: a WebAuthn signature counter past 2,147,483,647 (the
  counter is unsigned 32-bit) failed the passkey's registration or sign-in.
  `webauthn_credentials.sign_count` is now `bigint`.
- `einfachllm admin`: printing a string shaped like a date with a non-ASCII
  character in its day part (`2026-01-1é`) panicked the CLI.
- Quickstart: the first-request examples called a model named `chat-default`
  that no setup path creates, so a newcomer's first request failed with
  `404 model_not_found`. They now use the gateway model name from the setup
  wizard and show `GET /v1/models` to list the names a key may call.
- `install.sh`: the unsupported-OS error linked a README anchor that does not
  exist; it now points at the quickstart.

### Security
- Updated dependencies with RustSec advisories: `lettre` 0.11.24 (SMTP
  command and STARTTLS response injection, address rewriting, denial of
  service), `url` 2.5.9, `rustls-webpki` 0.103.17 and `webpki-roots` /
  `webpki-root-certs` 1.0.12 (distrusted emSign intermediates),
  `crypto-bigint` 0.7.11 and `ctutils` 0.4.8 (timing side channels); yanked
  `wnaf` 0.14.0 replaced. With `lettre` 0.11.24 a mailed invitation no longer
  ends in a spurious empty line (the old SMTP client always added one).
- The bundled SQLite is 3.54 (`libsqlite3-sys` 0.40 via `sqlx` 0.9), fixing
  CVE-2026-119375 (RUSTSEC-2026-0459): a crafted database and `-wal` pair
  could return uninitialized page-cache memory.
- Passkey RS256 signatures are verified with `ring`; the `rsa` crate and its
  unfixed Marvin timing advisory (RUSTSEC-2023-0071) are gone. An RSA passkey
  whose modulus is outside 2048–8192 bits is now refused at login with
  "unsupported RSA key size".

## [0.3.0] - 2026-11-29

First public release.

### Added

- **Team insights on stats, sessions and the admin SPA.**
  `GET /admin/api/stats/top/teams` ranks teams (rollup-backed, with
  `team_name`), `GET /admin/api/stats/series` accepts `group_by=team` (with
  the team's `name`), and `/admin/api/stats/{summary,timeseries,series,top/*}`
  as well as `/admin/api/sessions{,/detail,/agents,/tools}` accept `team_id`
  to narrow reads within the caller's reach (session rows now also include
  `team_id` and `teams`). In the admin SPA, Dashboard and Sessions add a team
  picker, Dashboard adds the Top-teams ranking, split-by-team trend and
  team-scoped Budgets at risk, Sessions adds a Team column, and Team detail
  links straight to the team's insights and sessions. See `docs/api.md`.
- **Delete a policy.** `DELETE /admin/api/policies/{id}` (and a Delete button
  on the Policies page) removes an unused limit, budget or tool-access policy
  with all its versions. While a team, org, user, key, scope default or
  published model/provider/MCP/A2A record still names it, the delete is
  refused with a 409 that lists them. Audited as `policy.delete`.
- **One-line install for Linux and macOS.** `curl -fsSL
  https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh`
  installs the native release archive for the machine's OS and CPU, verified
  against the release's `SHA256SUMS`, into `~/.local` without root, and puts
  an `einfachllm` launcher on the user's bin directory; `--version`,
  `--install-dir`, `--bin-dir` and a mirror base (`EINFACHLLM_DOWNLOAD_URL`)
  are optional. Archives are expected as
  `einfachllm-<version>-<linux|macos>-<x86_64|aarch64>.tar.gz`;
  `scripts/package-release.sh` builds one per platform (admin UI, docs site,
  binary), smoke-tests it and writes `SHA256SUMS`. See `docs/quickstart.md`.
- **Chain-only agents.** An agent marked `chain_only` (users API, `PUT
  /admin/api/agents/{id}`, a tenancy file's `agent` block, the Users page)
  acts only within an agent chain: every key of it must send a live
  `EinfachLLM-Chain` handle (403 `this agent acts only within a chain`), and
  within the chain its rights are the intersection of its own, those of every
  key before it on the chain and the chain's person (personal tool layer,
  delegating team's ceilings); the person is the upstream user of MCP servers
  with per-user OAuth. Revoking a key before it, or disabling the person,
  stops its chain at once. Another org cannot reach a chain-only agent (404).
  Migration `e7b3d1f5a248`. See `docs/agent-chains.md`.
- **Agent chains across A2A hops (attribution).** A send through `/a2a` to an
  agent with a linked identity (`a2a_agent`) gets a chain node before it is
  forwarded, and the agent a random handle in `EinfachLLM-Chain`. The agent's
  own `/v1`, `/mcp` and `/a2a` calls with that handle are attributed to the
  chain: usage rows and the request log carry `chain_id` and `chain_depth`,
  `delegator_id` names the person at the start of the chain, and spans carry
  `einfachllm.chain.id` and `einfachllm.chain.depth`. The handle works only
  with a key of that agent's identity, never next to a delegation token, and
  not after the node ended or expired (403 `chain not valid for this agent`).
  A send back to an agent already on the chain, or deeper than
  `access.chains.max_depth`, is refused (`-32012`). Nothing is narrowed yet.
  Nodes follow `usage_retention_days`. Migration `d4a8e2c6b190`. See
  `docs/agent-chains.md`.
- **Agents in the tenancy file.** A `service` user in `tenancy` (seed) or a
  `tenancy-sync` file takes an `agent` block: `owner` (a human user of the
  file, same org), optional `a2a_agent`, `description` and
  `delegation_teams`. The first start creates the agent with the user;
  `einfachllm admin tenancy-sync` creates it, marks an existing service user
  and brings the fields to the file. A user without the block keeps its agent
  mark: the sync never unmarks. Keys stay out of the file. See
  `docs/configuration.md` (Agents).
- **Agents can act on behalf of a person.** A call may carry, next to the
  agent's own credential, the person's access token from a trusted IdP
  (`access.delegation`: Entra ID On-Behalf-Of, Keycloak token exchange, any
  RFC 8693 IdP) in `EinfachLLM-On-Behalf-Of`. The token must name the client
  id bound to the agent's key (`delegation_client` on keys) as its actor
  (`act.sub`, else `azp`, else `appid`), and the person must be an enabled
  human of the agent's org in one of the agent's `delegation_teams`. The call
  is then bound by the agent's rights and the person's: models by the
  delegating team's entitlement too, MCP tools by the person's side of the
  tool-access ladder; MCP per-user OAuth uses the person. The agent's team
  pays; usage rows carry `delegator_id`, shown in the request log to
  all-scope readers. A bad token is a 401, a token for another client or a
  person who may not delegate a 403, audited as `auth.delegation_*`; never a
  fall back to the agent's own rights. Users and Keys pages set both sides.
  Migration `c2f7a9d4e815`. See `docs/delegation.md`.

- **Admins can mark MCP tools high risk, and the agent is told.** A catalog
  tool marked high risk (Tools tab, or `{"high_risk": true}` on
  `PATCH /admin/api/mcp-servers/{id}/tools/{name}`) is listed with
  `destructiveHint: true` / `readOnlyHint: false`, so runtimes that read
  annotations ask before calling it, and each of its results, buffered or
  streamed, carries `_meta["einfachllm/risk"] = "high"`. A hint, not a gate:
  blocking still forbids. Audited as `mcp.tool.risk_high` /
  `mcp.tool.risk_cleared`; catalog rows carry `high_risk`. Migration
  `b8e1f4c2a637` adds the column.

- **Example: an agent template on Google ADK, with two agents**
  (first `examples/adk-agents/`, now its own repository, see **Removed**). `build_agent(name, description, instruction,
  mcp_servers)` gives every agent the same wiring: model calls on `/v1`, tools
  from the named servers behind `/mcp`, the agent's key or a projected
  ServiceAccount token read per request, run correlation headers, platform
  prompt rules, and one confirmation rule read from the MCP tool annotations
  (so marking a tool high risk in the gateway makes agents ask first). The
  same agent runs in a terminal, as an A2A server for `upstreams.a2a`, or on a
  schedule. Two agents on it: a Helm release engineer (Helm tool server,
  writes after confirmation) and a read-only deployment watcher (Kubernetes
  tool server). Includes a Helm chart that deploys any agent (no API token in
  the pod, projected gateway token, NetworkPolicy, optional CronJob), the tool
  servers' manifests, a Dockerfile and unit tests for the template. Agents
  can act on behalf of a person (`AGENT_DELEGATION`): the A2A endpoint takes
  the person's token from the app, exchanges it at the IdP (Keycloak token
  exchange or Entra On-Behalf-Of), asks the gateway once whether the person
  may use the agent, and sends `EinfachLLM-On-Behalf-Of` on every model and
  tool call; `required` refuses calls without a person.
- **Agents can authenticate with a Kubernetes ServiceAccount token instead of
  a static key.** A trusted issuer (`access.workload_identity.issuers`:
  exact `iss`, required audience, OIDC discovery, a JWKS URL or a static key
  set) is fetched at boot and reload and refreshed in the background. A key
  can be bound to one of its subjects instead of holding a secret
  (`workload: {issuer, subject}` on `POST /admin/keys` and in the first key of
  `PUT /admin/api/agents/{id}`; "Workload identity" on the Keys page); a
  token the issuer signed for that subject, sent as the bearer on `/v1`,
  `/mcp` or `/a2a`, then authenticates as that key, with its team,
  allowlists, limits and audit actor. Every refusal answers like an unknown
  key and is audited with its reason (`auth.workload_*`). Keys carry
  `credential` and `workload`; rotating a workload key is a 409;
  `/admin/api/meta` lists the issuer ids. Migration `a5d0c3e7f914` adds the
  key columns. See `docs/workload-identity.md`.

- **An agent can be linked to the A2A agent it is reachable as.** Agents get
  an optional `a2a_agent` (a configured A2A agent, linked to at most one
  agent) and an `agent_description`, on `POST`/`PATCH /admin/api/users`
  (`clear_a2a_agent`, `clear_agent_description` remove them) and on
  `PUT /admin/api/agents/{id}` (`a2a_agent`, `description`; a re-run compares
  `a2a_agent` like the owner). Users carry both fields; the Users page shows
  them and edits them with the owner ("edit agent"). The agent fields move
  out of `users` into an `agents` table, one row per agent keyed by its
  service user; usage attribution and member buckets are unchanged.
  Migration `7f3c0a5e9b12` creates the table, carries every agent and owner
  over and drops `users.agent` and `users.owner_id`.

- **Guardrails inspect what MCP servers answer.** The calling key's team
  guardrail policy now runs over tool results (text blocks, embedded resource
  text, `structuredContent`), `resources/read` contents and `prompts/get`
  messages before they leave the gateway; binary payloads and `_meta` are
  never read. A block replaces the answer with `-32003 … blocked by guardrail`
  and `data: {"stage": "result"}`; a redaction rewrites it; the call is billed
  either way, since the tool ran. On a streamed tool call only the result
  event is held for inspection; progress events pass as before. The
  fail-closed rules of `/v1` apply. Teams without a guardrail policy are
  unaffected.

- **Guardrails inspect MCP tool calls before the tool runs.** The calling
  key's team guardrail policy now runs over every string of a `tools/call`
  request's arguments, after the server's `arg_rules` and before the rate
  limits and budgets. A block is refused in-band (`-32003`), reaches no
  upstream and spends nothing; a redaction is what the upstream receives; a
  log passes and is audited. A dangling policy, an egress step without
  `allow_non_eu` or a step that cannot run fails closed (`-32603`), as on
  `/v1`. The audit rows are the ones `/v1` writes. Before, tool arguments were
  only inspected when a client replayed them on `/v1`, after the tool had
  run. Teams without a guardrail policy are unaffected.

- **Agents can be provisioned in one re-runnable call.** `PUT
  /admin/api/agents/{id}` creates an agent (a service user with an owner), its
  team (a team of its own by default, with optional member policies, or an
  existing one) and its first key in one transaction, and answers a re-run
  with what stands: `outcome` is `created`, `unchanged` (the live key without
  its secret) or `key_issued` (every key was revoked or expired). A differing
  org, owner or team is a 409 naming the fields. Needs global `tenancy:write`
  and `keys:write`. Meant for platforms that create agents from a template or
  an operator.

- **Agents are known to the gateway.** A service user can be marked as an
  agent with a human owner of its org who answers for it (`agent`, `owner` on
  `POST`/`PATCH /admin/api/users`; the Users page has the checkbox, an owner
  picker, an "agents only" filter and an owner editor). The agent's keys are
  its credentials, so its usage rows and audit rows name it from the
  authenticated key, unlike the client's `agent` tag. While the owner is
  disabled or SCIM-deprovisioned the agent's keys do not authenticate, and an
  owner cannot be deleted while it owns agents; disabling a user now clears
  the key cache on the serving pod too, as peers already did, so the agent
  stops at once. `GET
  /admin/api/stats/top/registered_agents` and a new "Registered agents" tab on
  the Sessions page group usage by agent. A team-scoped reader sees an
  agent's owner only when the owner is in one of its teams. Migration
  `c4a7e19d2b50` adds `users.agent` and `users.owner_id`.

- **MCP tool calls and A2A sends join the agent run they belong to.** They
  read the same session and agent tags as `/v1` (the attribution headers, then
  the headers coding agents send; an A2A send falls back to its message's
  `contextId`) and stamp them on their usage row, so the Sessions views show a
  run's LLM turns, tool calls and agent calls together. With `otel.traces`
  each call exports a span (`mcp.tools_call`, `a2a.send`) in the client's
  trace carrying `session.id` and `agent`, and with `otel.propagate` an HTTP
  MCP or A2A upstream is sent a `traceparent` naming it. A2A sends that
  already carried a `contextId` now appear as sessions. Tags and trace ids are
  correlation labels only; no arguments, results or message text are kept.

- **`responses` is a declarable model capability.** `capabilities` accepts
  `responses`, which says an OpenAI-protocol model answers `/v1/responses`
  natively. Before, the only way to reach the native passthrough was to leave
  `capabilities` entirely empty — `docs/api.md` already documented
  `responses` as a valid value, and the schema rejected it. Declaring it is
  how a model keeps its chat capabilities (which demote it for a `tools` or
  vision turn, and get it skipped by the feature endpoints) while still
  serving Responses as sent instead of through the Responses ↔ Chat
  translation: `previous_response_id`, reasoning items and built-in tools
  reach the upstream, where the translation drops or refuses them. The admin
  model form gains the checkbox, and — with the same edit — the
  `transcriptions` and `images` values added in the previous release, which
  the form had been missing. Note that a non-empty list is a *declared* one:
  a model moved from `[]` to `[responses]` alone becomes demoted for tool,
  vision and `json_schema` requests and is skipped by the feature endpoints,
  so list its other capabilities alongside `responses`. It only affects
  OpenAI-protocol providers.
- **The Entra ID client secret is stageable from the admin UI.** An `azure`
  provider's `azure_client_secret` now rides the same staged-credential path as
  a pasted `api_key` or Vertex service-account key: the config items API and the
  guided setup take it as a separate `azure_client_secret` body parameter
  (`providers` only, 422 elsewhere and when empty), store the pasted secret in
  this deployment's credential store and keep only its `${local:…}` /
  `${enc:…}` reference in the record. The provider form's secret field gets a
  source switch like the API key has, so a principal is either completed
  entirely in the UI or entirely from environment references. Before this only
  the secret's *reference* could be set from the UI, while its tenant and client
  ids could — leaving a half-typed form that still required a shell to finish.
  The single-item and bulk config-items bodies now refuse unknown fields
  (422): a misspelled credential parameter is a rejected request, never a
  silently credential-less save.
- **Tenant-isolation test.** `dataplane/tests/tenant_scope.rs` seeds three
  tenants across two organizations with keys, traffic, audit rows and policy
  attachments, then probes every route as a `team_admin` and as a `member`
  with foreign ids and foreign filters, scans every answer for the other
  tenants' identifiers and compares their entities before and after. It found
  the three isolation fixes listed under **Fixed**.
- **Route access inventory, proven against the binary.** Every route is
  mounted from one table (`dataplane/src/routes.rs`) that requires an access
  class per route — `public` with its stated reason, `permission`,
  `session`, `api_key`, `scim` or `metrics`; `einfachllm routes` prints it
  as JSON. `dataplane/tests/route_access.rs` boots the gateway and sends
  every route × method a request without a credential (must be 401) and one
  from a signed-in principal holding no permission (`permission` routes must
  be 403; the data plane, SCIM and `/metrics` must refuse an admin session).
  A handler that forgets its `require` now fails the test suite instead of
  shipping as an open endpoint.
- **Browser-hardening response headers.** Every response carries
  `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security:
  max-age=31536000` while `session_cookie_secure` is on (the default). The
  admin SPA shell and every documentation page — both on the admin origin,
  where an injected script could use the session — carry a
  Content-Security-Policy allowing scripts from this origin plus exactly the
  page's own inline scripts by SHA-256 (computed from the bytes served, so a
  rebuild needs no change), `frame-ancestors 'none'`, `X-Frame-Options: DENY`
  and `Referrer-Policy: same-origin`. The SPA's policy also forbids inline
  styles; the docs allow them (VitePress markup). Checked in Chromium on 22
  SPA routes and 5 docs pages: no violations, the theme bootstraps still run,
  an injected inline script and framing are refused. Golden now records these
  headers on every case, plus two cases for the SPA shell and a docs page.
- **stdio MCP transport.** `transport: stdio` runs a configured MCP server as
  the gateway's child process and speaks JSON-RPC over its pipes — the same
  namespacing, allowlists, argument rules, prices, limits, budgets, audit
  and attribution as the HTTP transport. Gated by
  `EINFACHLLM_ENABLE_MCP_STDIO=1` in the gateway's environment (without it a
  stdio server is a config error at load, in a draft and at boot), `region`
  forced to `local`, no bearer. One child per pod per server, spawned on
  first use, dropped and re-run on a config change; a dead child fails its
  in-flight calls and is respawned. See
  [The stdio transport](docs/configuration.md#the-stdio-transport).
- **Per-user MCP OAuth connections.** A delegated (`authorization_code`) MCP
  upstream is no longer tied to one admin-connected credential: any signed-in
  user connects **their own** account (`GET /admin/mcp/{id}/oauth/user/authorize`,
  no `config:write`), tokens are stored per user (`mcp_user_oauth_tokens`,
  new migration), and at call time the requesting key's owner row wins while
  users who never connected keep the deployment-wide credential.
  `DELETE /admin/mcp/{id}/oauth/user/token` disconnects a user's own
  account; the MCP servers page shows each user their own connection status.
  See [Per-user connections](docs/configuration.md#per-user-connections-oauthuser).
- **MCP argument rules (`arg_rules`).** A per-server argument policy for
  `tools/call`, evaluated before dispatch: `{tool, argument, pattern,
  action: block|log}` — fnmatch over the bare tool name, a dotted path into
  the call's `arguments`, a regex on the string value, first match wins.
  `block` refuses the call in-band (`-32002`, audited `mcp.arg.denied`)
  before any rate limit, budget or upstream; `log` passes, audited
  `mcp.arg.log`. The matched value is never recorded — names only, like
  every MCP audit row. Rules are validated at load (a non-compiling regex
  fails it). See [Argument rules](docs/configuration.md#argument-rules-arg_rules).
- **Azure OpenAI / Microsoft Foundry providers (`protocol: azure`).** Azure's
  v1 API (`https://<resource>.openai.azure.com/openai/v1`, also
  `…services.ai.azure.com`) is served like an OpenAI upstream: chat,
  streaming, embeddings, native Responses and the Messages translation,
  with the deployment name as `upstream_model` and no `api-version`. It
  authenticates with the resource key in `api-key`, or with a Microsoft
  Entra ID service principal (`azure_tenant_id`, `azure_client_id`,
  `azure_client_secret`, optional `azure_authority_host`). For Entra ID the
  gateway mints the token with the client-credentials grant, caches it per
  provider and mints a fresh one after a 401 or a secret rotation. The provider
  probe and model picker list `/openai/v1/models` with the same credential.
  The admin provider form offers the protocol and both sign-in modes. See
  [Azure OpenAI](docs/configuration.md#azure-openai).

- **Admin UI: Access & Governance group with an overview page.** The
  sidebar's "Access" group is now "Access & Governance" and holds every
  access and governance page: Overview, Users, Teams, Keys, Policies, Audit
  and Compliance (Policies moved from Gateway, Audit from Traffic, Compliance
  from Settings; URLs are unchanged). The new Overview (`/admin/app/governance`)
  counts what needs attention: disabled users, users by source, teams near
  budget or without a risk class, keys expiring within 30 days or expired,
  policy counts and the latest audit events. Each card loads only under its
  own read permission; the page is never the landing page.
- **Documentation site at `/docs`.** The VitePress build from `site/` now
  ships in the image and is served by the gateway, so a deployment carries
  its own handbook and operator reference instead of pointing at GitHub.
  `EINFACHLLM_DOCS_DIR` overrides the bundled build (`site/.vitepress/dist`
  in a checkout); public like `/admin/app`, and a 404 until a build exists.
  The reference inside it is still generated from `docs/` at build time.
- `loadtest/`: a reproducible load-test rig. It runs the gateway image,
  Postgres and a deterministic fake LLM, each pinned to its own cores with
  CPU and memory caps from a resource profile, and drives them with k6
  scenarios: throughput, ramp to the sustainable maximum, concurrent
  streams, soak, spike, rate limits and failover. Per-run reports and an
  A/B comparison are included. This is developer tooling, not part of the
  deployment. See [loadtest/README.md](loadtest/README.md).
- `examples/mcp-starter/`: a dependency-free MCP upstream for trying the
  `/mcp` gateway locally. It is an example, not part of the gateway
  deployment; the gateway neither starts it nor depends on it.
- **Agent session analytics (Traffic → Sessions).** One record per agent
  session: its turns, the client's time between them, the tools the model
  asked for and what became of them, with per-agent and per-tool rollups
  (`GET /admin/api/sessions`, `/sessions/detail`, `/sessions/agents`,
  `/sessions/tools`; `costs:read`, scoped like the usage views). Tool
  outcomes are read from the results a request carries back (Anthropic
  `is_error`; on OpenAI formats a result that starts with an error marker)
  and from MCP `tools/call`. Names, ids and timings only — never arguments
  or results. New table `tool_results` (migration `a7c5e3d91f20`, follows
  `usage_retention_days`). See [docs/api.md](docs/api.md).
- **Hardware overview (Gateway → Hardware).** An inventory of the on-prem
  servers local models run on: GPU model, count and memory per server, which
  GPUs each local provider occupies, the models and aliases routed to it, its
  in-flight requests against `max_concurrency` and seven days of usage. A
  reconcile compares each engine's `/v1/models` with the configured models
  (configured but not loaded, loaded but not configured). Maintained by an
  admin (`config:write`), read with `providers:read`; documentation only, it
  never changes routing. New tables `hardware_servers` and
  `hardware_deployments` (migration `e4b1c8d07a92`). See
  [docs/api.md](docs/api.md#hardware-inventory-adminapihardware).
- **Colorful ("Bunt") theme** in the admin UI: violet, coral, teal, orange
  and blue inks, one per navigation group and KPI tile, per-tool chip tints
  and six distinct chart colors.
- **Teams overview and team detail page** in the admin UI. The teams list
  has a column picker (remembered per browser), sortable columns, a
  spend/budget meter, member and active-key counts, CSV export and
  clickable rows. A row opens `/teams/:id` with spend, budget, limits and
  policies, the AI Act use case, allowed models, and member and key tabs.
  The request log accepts `?team=` to show one team's requests.
- **Provider and MCP keys pasted into the admin UI on PostgreSQL.** Where
  no private local store exists (shared PostgreSQL metadata), a pasted key
  is now encrypted with AES-256-GCM under a key derived from
  `EINFACHLLM_MASTER_KEY` and stored as an `${enc:…}` reference in the
  record, instead of the form offering references only. Every replica uses
  it after a reload. `GET /admin/api/setup` reports `secret_storage`
  (`"local"`, `"encrypted"` or `null`). Changing the master key makes these
  keys unreadable; see [docs/secrets.md](docs/secrets.md).
- **Providers and Models overviews with detail pages** in the admin UI,
  built like the Teams list: column picker (remembered per browser),
  sortable columns, CSV export, clickable rows and a 24h/7d/30d usage
  window. `/providers/:id` shows requests, cost, p95 latency and error
  rate, its configuration and key source, its models, and a "check now"
  probe of the upstream model list. `/models/:name` shows usage, pricing,
  context and capabilities, an alias's routing, and the aliases that use a
  model. Usage figures need `analytics:read`; a catalog-only role sees the
  catalog without them.


- **The `budget` policy kind, and money only lives in policies.** A money
  ceiling used to be an inline column (`budget_limit` on a key, a team and an
  org; `member_budget` on a team) or the `cost`+`period` field of a rate
  policy — four representations of one idea, readable only in different
  places. A third policy kind `budget` holds one or more windows
  (`{amount, period}` with `lifetime` | `day` | `week` | `month` |
  `calendar_month`, at most one per period) and **every window must hold**.
  A policy is a template: each entity naming it gets its own windows over its
  own spend, so two teams sharing one policy share no allowance. `lifetime`
  is accepted where a period-less sum exists (team, team member, org) and
  refused on a model or provider, where it would be an unbounded total.
- **`budget` policies are authored and attached like the other kinds.**
  `POST /admin/api/policies` takes `kind: "budget"` with `windows`, drafts and
  activation work as for rate policies, and `PUT /admin/api/policies/defaults`
  gains `member_budget`, the budget every team member inherits when the team
  names none (`unlimited` on the team opts out). A team takes `budget_policy`
  and `member_budget_policy` (cleared through `clear`), an org
  `budget_policy` / `clear_budget_policy` (global `policies:write`, both
  directions), a model, alias or provider `budget_policy` in its metadata
  record — where a `lifetime` window is refused. There is no budget on an
  MCP server or A2A agent: tool-call spend counts against the caller's.
- **One money check, with holds on every window.** Before dispatch the
  member, team, org and (on `/v1`) model windows are read and checked
  together, then the request's worst-case cost is held against every one of
  those scopes until it settles, so a burst cannot all pass on one
  pre-request figure in a monthly window any more than in a lifetime one; the
  provider joins the hold per candidate. A team's and an org's lifetime window
  reads the running `spend` counter, which usage retention never prunes. The
  old lifetime check and the rate policies' `cost` windows are gone, and a
  money denial is audited as `budget.{scope}` on every surface
  (`mcp.budget.*` / `a2a.budget.*` for the gateways).
- **A failed budget-window read no longer fails open.** Each pod keeps the
  last spend it read per scope and window — the scope's id is part of the
  key, so one team's figure never stands in for another's — adds its own
  unflushed and in-flight cost and compares against that; a rolling window
  falls back to its last figure, a calendar month never to last month's. A
  window this pod has never read is admitted with a warning and counted.
- **A one-time import moves every money ceiling into budget policies**
  (marker `budget_policies` in `config_imports`). It runs after the other
  policy imports, the inline one included, and reports every decision in the
  boot log: `budget_limit` becomes a `lifetime` window, `member_budget` +
  period a window of that period, and the `cost` + `period` of a team's,
  member policy's, org's, member default's, model's, alias's or provider's
  rate policy a window on that entity. Same-period duplicates keep the
  smaller amount; each distinct window set becomes one readably named policy
  (`budget-100-calendar_month`), hash-suffixed when an admin already owns
  that name. Every rate policy then loses its money fields: the active
  version gets a successor without them (or is archived when money was all it
  had, and every team, org, member-default, model, alias, provider, MCP-server
  and A2A-agent reference to it is detached), drafts are stripped. An entity
  that already names a budget policy keeps that reference when the imported
  money adds nothing to its windows. The model/alias/provider references the
  import writes into the metadata document publish in the import's own
  transaction, so a boot that dies mid-import cannot keep the marker and lose
  them. A rate body naming `cost` or `period` is refused with a 422 naming the
  replacement. The redeploy seed (`config-export --seed`) carries
  `governance.budget_policies` from the policy records (the import's and the
  admin UI's included) and the `member`/`member_budget` defaults; a rate-only
  policy no longer exports a dead `period`.


- **The organization is a rate-limit scope.** An org could carry a lifetime
  `budget_limit` and a tool-access ceiling but no per-minute policy, so the
  outermost tenancy level had no throughput ceiling at all on a deployment
  whose teams all sit under one org. `organizations` gains `limit_policy`,
  settable on the org form and through `POST`/`PATCH /admin/api/orgs`
  (global `policies:write` only, for setting and for `clear_limit_policy`
  alike — a team admin cannot loosen or tighten the org their team sits
  in). It is enforced as one more conjunction member with its own
  `org:{id}` bucket: a `/v1` request, an MCP `tools/call` and an A2A send
  all count against it, its `cost` window sums
  `usage_logs.org_id` (with the new `ix_usage_logs_org_id_ts` index), and its
  TPM/`successful_rpm` settle like every other request scope. A key whose
  team has no org has no org scope — the empty id never mints a shared
  bucket. The effective-limits view and the policy attachments list show it;
  a team-scoped reader sees the policy definitions but not which org names
  one, the same treatment the org tool-access ceiling gets.
  **Upgrade note:** the migration builds `ix_usage_logs_org_id_ts` with a
  plain `CREATE INDEX`, which on Postgres blocks writes to `usage_logs` until
  it finishes. On a large table, create it beforehand with
  `CREATE INDEX CONCURRENTLY ix_usage_logs_org_id_ts ON usage_logs (org_id, ts)`;
  the migration uses `IF NOT EXISTS` and then finds it in place. Otherwise
  run `einfachllm migrate` in a maintenance window.

### Changed

- **A per-team role now replaces the base role inside its team.** Previously
  the base role applied in every team the user belonged to and a per-team role
  only added to it, so a user whose base role was `team_admin` was a team admin
  in every team and an explicit `member` role could not demote them. Now the
  membership's role is the authority inside that team: a `team_admin` base role
  with a `member` membership is an ordinary member there. The base role's
  global (`all`-scoped) grants stay global and its personal (`own`-scoped)
  grants stay personal; teams without a per-team role are unchanged, so no
  existing membership changes unless it already carried one. `own`-scoped
  roles (`member`, `enduser`) are now assignable per team — their key rights
  are personal — which is what a local demotion leaves the user. The grant
  ceiling is unchanged in principle but now checks the override — its `team`
  grants, plus any `own` grant or read-only global the user's base role does
  not already hold: `GET /admin/api/users/{id}/membership-options` offers a team when the base
  role or any explicit per-team role is grantable, so a `users:write` caller
  can add a `team_admin` user as `member` without holding `keys:write`. Each
  team in that response now carries `default_allowed` (whether `role: null` is
  grantable there), and the SPA no longer offers a default the write would
  refuse. An `own` grant on a per-team role covers the user's own rows in that
  team only — `permission_reach` reports such teams as `own_in` — and a named
  per-team role that grants nothing (an empty or deleted custom role) still
  replaces the base role instead of handing it back. On upgrade, existing
  memberships and SSO group mappings whose per-team role resolves to no role
  are reset once to the base role (`role: null`, logged at boot, marker
  `stale_team_roles` in `config_imports`), so they keep the rights they had. See
  [docs/configuration.md](docs/configuration.md#a-different-role-per-team).
- **Users list reports DB-authored users as `source: local`.** `GET
  /admin/api/users` labelled a row whose `source` column is NULL as `yaml`,
  which reads as "imported from config" even though users created in the admin
  UI or via `POST /admin/api/users` share that state. The label is now `local`
  (Users page tag, Governance summary); `sso` and `scim` are unchanged, and
  `einfachllm admin tenancy-sync` accepts both `local` and `yaml` so it still
  works against an older gateway.
- **Relicensed to AGPL-3.0-only** prior to public release, with a commercial
  license alongside (dual licensing), plus AGPL-3.0
  section 7(b) UI attribution preservation and section 7(e) trademark terms.
  Operators running einfachllm unmodified are not affected; whoever distributes
  einfachllm, offers a modified version over a network, or white-labels the UI
  must meet the AGPL terms or obtain the commercial license. Contributions now
  need the [Contributor License Agreement](CLA.md) in addition to the DCO
  sign-off. See [docs/licensing.md](docs/licensing.md).
- **Organizations, keys, models, providers and MCP servers: tiles and
  quick filters.** Each list now opens with summary tiles and offers quick
  filters kept in the URL as `view` (organizations: no budget, non-EU,
  without teams; keys: active, expiring within 30 days, expired but not
  revoked, revoked, content audit; models: models, aliases, EU-suitable, no
  requests in the window; providers: needs attention, EU/local, non-EU; MCP
  servers: unreachable, not connected). The models list's "EU-suitable only"
  checkbox becomes a chip; key states read as pills; a missing key or
  authentication says so instead of a dash; counts use singular and plural
  forms.
- **Monitoring pages: one refresh control each.** Requests, Sessions, Audit,
  Performance, Usage and Hardware get the dashboard's single "Refresh ·
  time" button beside their window controls; it refetches every read on the
  page, and a healthy panel no longer repeats its own "Last updated /
  Refresh" line (a failing one keeps its error and retry). Before any read
  has landed the button reads "Refresh all". Usage abbreviates its token
  tile like the dashboard, with the exact figure on hover.
- **Playground: guided setup, folded connection, one column per model.**
  Without loaded models the page reads as two steps: connect an API key
  (with a link to Keys), then pick up to three models, with an empty state
  instead of disabled pickers. Once models are loaded the connection folds
  into one summary line (masked key, MCP state) that opens to change it.
  Each model gets one column: its picker, remove button and settings sit on
  top of its own history; "Compare another model" moves to the page header.
- **Dashboard: one refresh control, provider strip, balanced panels.** Team
  filter, time range and a single "Refresh · time" button share one bar; it
  refetches every read on the page, and a healthy card no longer repeats its
  own "Last updated / Refresh" line (a failing one still shows its error and
  retry). Provider health is a full-width strip that counts the reachable
  providers, the six tiles sit in one row from `xl` with the token count
  abbreviated (exact figure on hover), and refused requests span two rows
  beside the stacked budgets and token split.
- **Users page: account tiles and quick filters.** Tiles count the accounts,
  how they are provisioned (SSO/SCIM vs local) and their types; quick filters
  (human, service, agents, SSO/SCIM, local, disabled; kept in the URL as
  `view`) replace the "agents only" checkbox, the text filter also matches
  team ids, teams read as chips with their per-team role, the status is a
  pill, and only IdP-managed sources are marked in colour.
- **Teams page: sectioned create form, KPI strip and quick filters.** The
  create form groups its fields into a required identity block and foldable
  optional sections (AI Act, budgets/guardrails/models, SSO groups), shows the
  effective display name, summarises the team before it is created and can be
  reset; the compliance switches are cards with a one-line description, in the
  edit panel too. The list adds tiles for team count, total spend and
  unclassified teams, quick filters (unclassified, high risk / Annex III, no
  budget; kept in the URL as `view`), says "unclassified" / "not documented"
  instead of a dash, and flags spend that runs under no budget.
- **A usage flush no longer empties the auth key cache.** The usage writer
  dropped every cached principal of the keys, teams and orgs it had just
  flushed — a leftover from when a principal carried spend. It no longer
  does (budget windows are read from the ledger on every check), so under
  load the key cache stays warm instead of re-running the principal query on
  nearly every request. Revocation and tenancy changes still invalidate as
  before.
- **The usage writer flushes with multi-row INSERTs.** A batch's
  `usage_logs`, `tool_results` and `tool_call_logs` rows are written in a few
  statements instead of one round trip per row, roughly doubling how many
  events the single flusher persists per second (local Postgres 16: 60 ms →
  31 ms per 256-event batch). Rows, values and order are unchanged.
- **Cookie-authenticated admin mutations require `X-Requested-With` and
  `/admin/sso/logout` is `POST`-only (breaking for custom cookie clients).**
  State-changing requests authenticated via the `einfachllm_admin` session
  cookie must send a non-empty `X-Requested-With` header and are refused
  (`403`, audited as `auth.csrf_denied`) when `Sec-Fetch-Site` is present and
  outside `same-origin`/`none`; bearer-authenticated callers are unaffected.
  `/admin/sso/logout` moved from `GET` to `POST`, clears the session cookie,
  and returns JSON `{"redirect_url": ...}` so the SPA performs the IdP
  redirect after a CSRF-protected `POST`.
- **Delegated MCP OAuth requires an explicit `auth.redirect_url` (breaking).**
  `GET /admin/mcp/{id}/oauth/authorize` and `/oauth/callback` no longer derive
  `redirect_uri` from request `Host` or `X-Forwarded-Proto` headers and fail
  closed (`500`) when `auth.redirect_url` is unset or blank. **Migration:**
  set `auth.redirect_url` on every `authorization_code` MCP server before
  upgrading.
- **Self-service key management and `config/export?seed=true` tightened.**
  Own-scoped (`enduser`) key creators can no longer bind `workload` or
  `delegation_client` credentials, enable `allow_non_eu`, or override
  `risk_class`/`use_case`, and `PATCH /admin/keys/{id}` for self-service
  callers is restricted to renaming (`name`). `GET /admin/api/config/export?seed=true`
  now requires global `tenancy:read` and `policies:read` in addition to
  `config:write`.
- **Policies page is easier to read.** Inactive policies carry a "not
  active" badge and say they enforce nothing; a pending draft shows its
  values in the list; a policy that is referenced (e.g. as the member
  default) but has no active version is flagged. The selected policy is
  highlighted, numbers are grouped, version times are localized, empty
  fields say "empty = no limit", disabled Activate/Deactivate explain why,
  and a new name differing from an existing one only in letter case is
  flagged. The intro and defaults texts no longer claim keys carry limits.
- **Passkeys must verify the user (breaking).** Registration and login ask
  for `userVerification: "required"` and the server rejects a ceremony
  without the user-verified flag. A passkey registered earlier on a security
  key with no PIN or biometric (it only ever reported user presence) can no
  longer sign in. **Migration:** before upgrading, have users of such keys set
  a PIN on the key and register it again, or keep another sign-in method
  (password + TOTP, SSO) available to them.
- **Passkey registration re-authenticates first (breaking for API
  clients).** `POST /admin/security/webauthn/register/options` now takes
  `{"password", "totp_code"}` (the code when TOTP is enrolled) and answers
  403 `password is wrong` / `invalid TOTP code` before a challenge is minted;
  `POST /admin/security/webauthn/register` takes only `{credential, label}`.
  Failed re-authentications count against the login throttle and are
  audited as `auth.reauth_invalid`. **Migration:** a script that registers
  passkeys sends the password (and code) with the options call.
- **`access` and `governance` need full admin rights (breaking).** A user
  whose custom role grants `config:write` but not every permission globally
  now gets 403 on any change touching these sections; other sections stay
  editable. **Migration:** give delegated config editors who must change
  them the `admin` role, or make those changes with the master key.
- **Helm: the `migrations.mode=job` Job reads `DATABASE_URL` from a hook
  Secret.** Without `secrets.existingSecret` the DSN comes from the
  `<fullname>-migrate-db` hook Secret instead of the Job manifest; it is
  removed with the Job after a successful rollout, kept with a failed Job
  and replaced on the next one. With `existingSecret` the Job still gets the
  whole Secret through `envFrom`. No values change.
- **stdio MCP servers start from a clean environment (breaking).** A
  `transport: stdio` child no longer inherits the gateway's environment,
  which held the master key, `DATABASE_URL`, `REDIS_URL` and provider
  credentials. It receives only `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`,
  `LC_CTYPE`, `TZ`, `SSL_CERT_FILE` and `SSL_CERT_DIR` plus the server's own
  `env`. A server that relied on an inherited variable (an API token,
  `HTTPS_PROXY`, `NODE_OPTIONS`) needs it on `env`, e.g.
  `HTTPS_PROXY: "${HTTPS_PROXY}"`. See `docs/configuration.md`.

- **Helm: no default credentials, secure defaults, default-deny ingress
  (breaking).** `secrets.masterKey` and `postgresql.auth.password` now default
  to empty, and without `secrets.existingSecret` the chart refuses to render
  while either is empty or still the old placeholder (`change-me` /
  `einfachllm`). An existing install on the bundled Postgres keeps its
  database password: pass `--set postgresql.auth.password=einfachllm` on
  upgrade, or rotate it in Postgres first. The embedded config now sets
  `access.login.session_cookie_secure: true` (Secure cookies and HSTS; set it
  to `false` only for a plain-HTTP dev cluster) and
  `observability.exporters.prometheus.require_auth: true`: `/metrics` answers
  503 until a `token` is set, so give a ServiceMonitor its
  `bearerTokenSecret`. With `networkPolicy.enabled: true`, an empty
  `networkPolicy.ingressFrom` now denies all ingress instead of allowing
  every peer: list the ingress controller (and Prometheus, the tenancy sync
  Job) there before upgrading.
- **Grant ceiling on user writes and login credentials.** Creating a user,
  changing a user's base role, resetting a user's password and minting an
  invite now refuse (403) a base role, team role or target user that reaches
  more than the caller holds — global `tenancy:write` alone no longer creates
  or promotes an admin or takes over an admin account. A caller creating
  plain members needs the member role's grants itself (e.g. the builtin
  `admin`).
- **The Config page is read-only.** The admin SPA no longer writes the raw
  metadata document: the Config page keeps the JSON view, copy, download and
  export, but has no editable text area, **Validate & Save**, **Reset** or
  **Apply (reload)** any more. Edit entities on their own pages (Models,
  Providers, Policies, Settings). Raw document writes are unchanged on the
  server: `PUT /admin/api/config/files/{name}` and
  `einfachllm admin config-set` still work.
- The **EU provider catalog** on the Providers page is the **provider catalog**
  now: Stackit, IONOS, T-Systems, Mistral AI, OpenRouter, OpenCode Zen, Ollama,
  vLLM and a custom OpenAI-compatible entry. The non-EU aggregators are tagged
  `region: other`, so they stay behind the non-EU ceilings.
- **Keys and teams no longer carry per-minute numbers.** A key's
  `rate_limit`, `tpm_limit`, `mcp_rate_limit` and `a2a_rate_limit` and a
  team's `rpm_limit`, `tpm_limit` and `mcp_rpm_limit` are gone from the admin
  API, the CLI (`admin mint|update --rpm/--tpm`), the tenancy seed and
  `tenancy sync`, and the SPA forms: every per-minute ceiling is a limit
  policy the entity names (`limit_policy`, `member_limit_policy`, the key and
  member defaults). A request or YAML still naming one of the fields is
  refused with a 422 / validation error that says so; lifetime budgets stay on
  the entity. The separate inline limiter is gone, so key and team ceilings
  are now checked after the per-model ceiling, and MCP/A2A denials of key and
  team ceilings are audited as `mcp.ratelimit.policy.*` / `a2a.ratelimit.policy.*`.
  The SPA's key form picks a policy instead of numbers; a self-service key
  owner can no longer tighten its own per-minute ceilings (only its budget).
  **Migration:** the first boot moves every live key's and team's values into
  a shared `inline-<hash>` policy, combined with the policy (or key default) it
  already enforced so nothing loosens (marker `inline_limits` in
  `config_imports`), and clears the columns; minute counters start fresh once.
- **Limit policies are one kind of database record.** Named policies
  (`governance.limit_policies`, attached by name, with `governance.defaults`)
  and the versioned rate policies (which listed their attachments) are
  merged: a policy is a versioned record with `rpm`, `tpm`, `cost` +
  `period`, `mcp_rpm` and `a2a_rpm`, attached by name from the key, team
  (and per member), model, provider, MCP server or A2A agent, with the key
  and member defaults set on the Policies page
  (`PUT /admin/api/policies/defaults`). The Policies page has one *Limit
  policies* tab instead of two. **Migration:** the first boot imports the
  config's policies and defaults once (marker `limit_policies` in
  `config_imports`) and republishes the config document without them; the
  config editor refuses the two sections afterwards. Each rate-policy
  attachment becomes the entity's own `limit_policy`; an entity that already
  had one gets a combined policy with the tightest value per dimension, so no
  ceiling loosens. `POST`/`PUT` on `/admin/api/policies` no longer take
  `attachments`, `GET /admin/api/policies` returns `limit_policies` and
  `limit_policy_defaults` instead of `rate_policies`, and a 429 names the
  scope (`rpm limit exceeded (team)`) instead of the policy. Minute counters
  of the old rate policies start fresh once; cost windows are unaffected.
- Editing a team's use case and limits moved from the inline list row to
  the team's detail page.
- Detail pages (`/keys/:id`, `/teams/:id`) keep their navigation item
  highlighted and show its title instead of "Admin".
- The Providers page no longer repeats the model list (it is on the Models
  page and on each provider's page); the Models page's name/price sort
  select gave way to sortable columns, and an alias's routing moved from an
  expandable row to its detail page.


- **Budget alerts cover every window and the team-member scope.** The
  evaluator used to read the org/team lifetime `budget_limit` column only, so a
  team's €500/month `budget` policy — the kind this release introduces — would
  never have alerted, and neither would a member's ceiling. It now resolves
  each scope's `budget` policy and evaluates **every** window, adding the team
  member (`user × team`) as a scope of its own, resolved with the member
  budget default and `unlimited` like the enforcement. The spend is the
  enforcement's own read (lifetime team/org windows from the spend counters),
  and an unreadable window is skipped rather than compared as zero. The
  `alert_states` dedup key gains the window (migration `5c8e2a91d7f4`): a
  calendar month's first instant, so a monthly window alerts again in its
  next month instead of once forever; empty for lifetime and rolling windows
  (existing rows keep the empty start). A rolling window re-arms once its
  spend falls 5 points below a threshold. A changed window amount still
  re-arms, checked against the amount re-read from the database at claim
  time, so a pod holding a stale figure cannot re-arm.
- **The Budgets view is windowed.** The Policies page's Budgets tab now lists
  one row per **budgeted** entity — team, team member, org, model, provider —
  with every window it enforces: amount, spend, share, and when it resets (or
  that it is a rolling lookback / never). It is filterable by scope and sorted
  by how full the fullest window is. Before, the table showed only the org/team
  lifetime column, so a team with a €500/month policy read as "no limit". The
  entity forms now pick policies by name with the resolved values inline
  ("600 req/min", "€500 per calendar month", including what a member inherits
  from the defaults): team and org, model and alias, provider (limit and
  budget), and the MCP server form gains the limit picker it lacked. The budget
  pickers offer **Custom amount…**, which finds or creates the
  content-addressed `origin = 'custom'` policy (`POST
  /admin/api/policies/budget-custom`; `policies.origin` is a new column, the
  import's policies are backfilled as `import`); those collapse under "Custom
  amounts" below the overview, next to the budget policy editor (window rows)
  and the member budget default. The overview lists every team member with
  their own spend, flags a reference that enforces nothing, and renders a
  failed spend read as unavailable rather than €0. The team detail's members
  list shows each member's req/min and budget windows with spend (`GET
  /admin/api/teams/{id}/member-limits`), and the key detail's effective-limits
  panel shows spend, reset and the binding scope per dimension, with a model
  picker (`?model=` adds the model and its providers). The same view is served
  per membership at `GET /admin/api/users/{user_id}/teams/{team_id}/effective-limits`.
  A team-scoped policy reader no longer sees other orgs' ids in the budget
  policies' attachments.
- **Keys carry no limits and no budgets.** Per the plan's D4/D5 a key is an
  access rule only: its owner's team-member policies apply to every key that
  member mints, however many there are. Every live key that carried a
  `budget_limit` or a `limit_policy` has it removed at boot and is listed with
  its owner and team in the boot log — this **loosens** such a key, so an
  admin who needs a separate allowance for a service user moves it into a team
  of its own. Each such key is also written to the admin audit log
  (`policy.import.key_ceiling_removed`, with its team). The key scope default
  is removed too and is deliberately not promoted to the member default (per
  key is a different unit from per member); `PUT /admin/api/policies/defaults`
  refuses a `key`. A key write naming `limit_policy` is refused with a 422
  pointing at the team's member policies, and the CLI's `mint`/`update` refuse
  `--budget` and `--limit-policy` the same way. The key form has no limits
  section any more; the key detail says whose membership the limits come
  from.
- **The inline money columns are refused with a 422.** `budget_limit`,
  `member_budget` and `member_budget_period` on a key, team or org (create and
  update alike) are answered with a message naming `budget_policy`. The
  columns are no longer read or written but keep their values, so a
  downgrade still finds them; a later release's cleanup migration drops them.
- **`governance.budget_policies`** is first-start seed input like
  `governance.limit_policies`: it seeds policy records once and the stored
  document never carries it. `tenancy.yaml` teams and orgs name their money
  policies through `budget_policy` / `member_budget_policy`.


- **One counter counts every metered request.** `rpm` now covers `/v1`
  requests, MCP `tools/call` invocations and A2A message sends alike, so a
  key, member, team or org has a single per-minute allowance for all three
  instead of one bucket per surface. The per-surface dimensions `mcp_rpm` and
  `a2a_rpm` are removed from the policy body; a request naming either is
  refused with a 422 that names `rpm`. At an MCP-server or A2A-agent scope
  `rpm` keeps meaning "calls to this upstream, across all callers", so a cap
  on one server or agent still is a rate policy.
- **The audit event names collapse accordingly.** A rate breach is
  `ratelimit.{rpm|tpm|successful_rpm}.{scope}` with the new `org` scope and no
  `key` scope, and MCP/A2A breaches keep `mcp.ratelimit.policy.*` /
  `a2a.ratelimit.policy.*`. A SIEM rule matching `ratelimit.*.key` or
  `ratelimit.mcp_rpm.*` must be updated. The buckets `key:{lineage}:mcp` and
  `key:{lineage}:a2a` fold into the plain `rpm` bucket; counters start fresh
  once, in memory and in Redis.
- **A one-time import merges the stored counters** (marker `rate_unify` in
  `config_imports`), before the other policy imports. It cannot be lossless —
  three counters become one — so it makes a fixed choice and reports every
  case in the boot log: a policy with `rpm` keeps it and tool traffic joins
  that number; a policy with only a tool counter takes it as `rpm`; `rpm: 0`
  with a tool counter blocks tool calls too, and those MCP-only policies are
  listed on a line of their own. The inline key/team columns follow the same
  rule: an `rpm` survives, a tool counter only stands in where there is none.
  An MCP server or A2A agent whose policy *was* its own upstream cap is
  re-pointed, in the published metadata, to a derived policy carrying the old
  value (`<name> (mcp <value>)` / `<name> (a2a <value>)`, created once however
  many upstreams share it, hash-suffixed if an admin already uses that name);
  one whose policy capped nothing there before is detached rather than capped
  now. So an upstream cap never moves.

### Removed

- **`examples/adk-agents/` moved to its own repository,
  [einfachllm-agents](https://github.com/einfachllm/einfachllm-agents),** with
  its history. It talks to the gateway only over HTTP and has its own stack
  (Python, Node, three images, Helm charts) and release pace. There it also
  gained an ops assistant that asks a chain-only deployment watcher through
  `/a2a`, a web app for signed-in people, argument checks in the tool
  servers, an idempotent gateway setup and one chart that installs it all.
  Install the template with `pip install
  "einfachllm-agent @ git+https://github.com/einfachllm/einfachllm-agents"`.

- **The retired inline limits and their upgrade imports** (phase 6 of the
  policies-and-budgets plan). Migration `8b2f6d0e4a17` drops `budget_limit`,
  `rate_limit`, `tpm_limit`, `mcp_rate_limit`, `a2a_rate_limit` and
  `limit_policy` from `api_keys`; `budget_limit`, `member_budget`,
  `member_budget_period`, `rpm_limit`, `tpm_limit` and `mcp_rpm_limit` from
  `teams`; `budget_limit` from `organizations`; and a stored key scope
  default. The one-time imports that moved those values into policies (the
  inline-limit, rate-unify and budget imports, with the
  `policy.import.key_ceiling_removed` audit events) are gone, and so are the
  legacy `cost`/`period` on rate policies and `governance.defaults.key`: a
  seed naming them is refused with the replacement. The key scope left the
  rate conjunction (it enforced nothing since keys carry no limits), and the
  admin responses no longer carry `budget_limit`, `member_budget*`, a key's
  `limit_policy` or a limit policy's `key_count`. **Migration:** a deployment
  upgrading from a release before the budget policies loses those inline
  values instead of having them converted — set the equivalent rate and
  budget policies before upgrading, or upgrade through the previous release
  first. The self-service usage view's budgets are the budget policies'
  windows now (it showed the dropped inline columns, which nothing could set
  any more), and the governance "near budget" count reads the windows.
- **API-key login to the admin UI.** `POST /admin/login {"api_key": …}` now
  answers 400 (`API-key login is not supported …`) and the login page has no
  API-key tab: API keys are `/v1` credentials only. People sign in with
  username and password (+ TOTP or passkey) or SSO; the master key stays the
  operator login. `GET /admin/setup-status` and the routing snapshot no
  longer carry `api_key_login`. **Migration:** a config that still sets
  `access.login.api_key` loads unchanged — the key is accepted and ignored —
  and no longer requires an `access.sso` block. Give users who signed in
  with a key a password (`POST /admin/users/{id}/password`, an invite, or
  SSO); service users have no console login.
- The **Contrast** UI theme; a browser that had it selected moves to the
  colorful theme.

### Fixed

- **Privilege dominance on user lifecycle writes.** A caller holding
  `tenancy:write` / `users:write` could disable, re-enable, edit or delete an
  account whose *current* effective grants reach beyond their own — patching an
  admin's profile, locking one out, or deleting a more privileged account than
  the caller could ever create. `PATCH /admin/api/users/{id}`, `DELETE
  /admin/api/users/{id}`, and disable/enable now check the target's current
  base role **and** every per-team role override inside the write transaction,
  before the row is touched, and answer 403 when it reaches beyond the caller
  (`reach_beyond`). Self-service passes. Existing ceiling checks covered only
  the *new* role being assigned, never the grants the target already held.
- **Audit hash chain: collision-free canonical encoding, `request_id` covered,
  control characters stripped.** `row_hash` joined its fields with newlines, so
  a field value containing a newline could shift a boundary and re-derive the
  same hash for different content, and `request_id` was outside the hash
  entirely. Rows written by this release carry a self-describing `v2:<hex>`
  hash over length-prefixed fields with `request_id` included, and `\r`, `\n`
  and `\0` are stripped from every recorded field before it is hashed and
  stored. Rows from an older release keep verifying under the legacy encoding,
  so no migration and no re-chain: `GET /admin/api/audit/verify` walks both, and
  a legacy-encoded hash appearing after a v2 row is refused as a downgrade.
- **Cross-tenant key-name oracle in `GET /admin/api/audit`.** The `actor`
  filter widened a search to API-key names and prefixes through an unscoped
  `api_keys` subquery, so a team-scoped `audit:read` holder could confirm
  another tenant's key names and display prefixes. The subquery is now scoped
  to the caller's key reach, the same predicate the list itself applies.
- **Login throttle hard-lockout.** Once an account or IP reached the failure
  threshold, a continuing attacker kept it blocked indefinitely: admission
  refused every attempt whenever `failures >= MAX_FAILURES`, so the legitimate
  user never got a try. After a block expires the throttle now admits exactly
  one probe (reserved, so a concurrent batch cannot all pass); a failed probe
  escalates the block as before, a successful one clears the entry.
- **OIDC/SSO verification gaps.** When `username_claim` is `email`, the ID
  token must now assert `email_verified: true` or the login is refused
  (`claims_invalid`); the new `access.sso.require_email_verified` (default
  `true`) is the opt-out, since the address becomes the gateway user id. The
  discovery document's `issuer` must equal the configured `access.sso.issuer`
  (OIDC Discovery §4.3) before its endpoints and keys are cached. JWKS entries
  are only used for signature verification when `use` is `sig` (absent stays
  usable per RFC 7517) and a declared `alg` matches the token's, and the issuer
  is re-checked before a rotation refetch installs a new JWKS. A key the IdP
  marked for encryption is refused without a network round-trip.
- **Re-authentication for TOTP enrolment and passkey deletion.**
  `POST /admin/security/totp/setup`, `POST /admin/security/totp/confirm` and
  `DELETE /admin/security/webauthn/{credential_id}` now require the current
  password (plus a fresh TOTP code when one is enrolled), like passkey
  registration already did: a hijacked session alone can no longer plant or
  remove a second factor. The check runs behind the login throttle and a
  refusal is audited as `auth.reauth_invalid`. The master key is exempt — it
  authenticated as the master key on that request. **Migration:** a script
  that enrols TOTP or deletes a passkey as a human user must now send
  `{"password": "...", "totp_code": "..."}`; the master-key flow is unchanged.
- **Session routes authenticate before buffering, and cap auth bodies at
  64 KiB.** The `session_api` handlers buffered up to `max_request_body_bytes`
  (10 MiB) before checking the credential, so an unauthenticated caller could
  make a pod hold a full-size body on `/admin/security/*`. They now verify the
  request head first and read a body capped at 64 KiB, answering 413 for an
  over-limit one; the public login/ceremony routes keep the same 64 KiB bound.
  The passkey-login prompt also no longer varies its `allowCredentials` list
  with how many passkeys an account has.
- **Streaming capture and Responses stream translation memory caps.** Content-audit
  capture buffers in SSE, Responses, and Anthropic relays now cap assembled text
  at 4 MiB on a UTF-8 boundary (`sse::MAX_CAPTURE_BYTES`), and
  `ResponsesStreamTranslator` bounds total accumulated text and tool-argument
  bytes at 16 MiB and fails cleanly rather than growing unboundedly.
- **Team-scoped `GET /admin/api/policies` omits budget drafts and version actors.**
  `budget_policies` now withholds `draft_windows`, `draft`, and `active` version
  metadata from team-scoped readers, matching `limit_policies` and
  `tool_access_policies`.
- **Login throttle eviction priority and credential-check throttling.**
  `LoginThrottle::sweep` now evicts unblocked idle entries before actively
  blocked entries so flooding random keys cannot clear a victim's backoff, and
  `POST /admin/security/password` (`set_own_password`) and
  `DELETE /admin/security/totp` (`totp_disable`) now enforce the same login
  throttle on password and master-key checks.
- **Cookie HMAC domain separation, SSO callback document headers, and passkey
  anti-enumeration.** OIDC state, MCP OAuth state, and WebAuthn challenge
  cookies now use distinct HMAC domains, `GET /admin/sso/callback` sets
  document security headers (`CSP`, `X-Frame-Options: DENY`,
  `Referrer-Policy: same-origin`), and `POST /admin/login/webauthn/options`
  returns a deterministic synthetic `allowCredentials` entry for unknown or
  passkey-less usernames instead of `[]`.
- **Docs root lookup, fail-closed egress client, and Helm pod hardening.**
  `docs_site::resolve` no longer checks `<parent>/<docs_dir>.html` on `/docs`,
  `egress::client()` fails closed instead of falling back to an unguarded
  `reqwest::Client`, and the Helm chart now defaults to
  `seccompProfile: RuntimeDefault`, `readOnlyRootFilesystem: true` (with a
  writable `/tmp` `emptyDir`), `automountServiceAccountToken: false`, and
  resource limits on migrate and `tenancy-sync` Jobs.
- **External secret-backend locators validated before URL interpolation.**
  `${vault:…}`, `${gcpsm:…}`, and `${infisical:…}` references now reject path
  traversal (`..`), query/fragment characters, and invalid locator shapes
  before building outbound HTTP URLs.
- **Unparseable IP allowlists fail closed across `/v1`, `/mcp`, and `/a2a`.**
  `proxy::ip_denied` now checks `allowlist_unparseable` upfront and `/mcp` and
  `/a2a` add defensive checks so a corrupted `ip_allowlist` JSON column is
  never bypassed.
- **Credential mutations immediately revoke prior admin sessions.** Password
  resets (`POST /admin/users/{id}/password`), self-service password changes
  (`POST /admin/security/password`), invite acceptance
  (`POST /admin/invite/accept`), and TOTP disable (`DELETE /admin/security/totp`)
  now stamp `session_revoked_at` inside the write transaction and invalidate
  caches; self-service password changes and TOTP disable rotate and return a
  fresh session cookie. Session timestamps use millisecond precision (`v3`) so
  immediate post-reset logins are never rejected within the same second.
- **`POST /v1/messages/count_tokens` enforces RPM limits and cannot park shared
  providers.** `count_tokens` now checks member, team, org, model, and provider
  hard RPM ceilings before guardrails/upstream dispatch, and upstream 429/5xx
  responses on `count_tokens` no longer trigger shared provider cooldowns or
  circuit breakers.
- **Data-plane `/v1/*` routes authenticate before reading request bodies.**
  `proxy::precheck` now verifies the API key and IP allowlist before buffering
  up to `max_request_body_bytes`.
- **A2A chain handles end on errors, non-task replies, disconnects, and cascade
  to descendants.** `chain::end` cascades `ended_at` to descendant nodes and
  `chain::resolve` rejects chains with any ended/expired ancestor; A2A relay
  and streaming paths end chain nodes on transport/HTTP/JSON-RPC errors,
  synchronous non-task replies, stream failures, and early client disconnects.
- **Guardrail policies compose across delegated and chained teams and can be
  set on agent `own_team`.** Stage B delegations and Stage C chains now inherit
  and enforce guardrail policies from the calling team, delegating team, and
  all chain ancestor teams on both `/v1` and `/mcp`, and
  `PUT /admin/api/agents/{id}` accepts and validates `own_team.guardrail_policy`.
- **SCIM `PATCH /scim/v2/Groups/{name}` enforces same-organization membership.**
  Adding a SCIM user from a different organization than the mapped team is now
  rejected with `400 invalidValue`.
- **Delegated MCP OAuth tokens are encrypted at rest and invalidated across
  pods.** `mcp_oauth_tokens` and `mcp_user_oauth_tokens` now seal access and
  refresh tokens with AES-256-GCM (`enc:v1.`, HKDF-derived from the master key,
  preserving read compatibility for legacy plaintext rows) and emit
  `mcp.oauth.changed` over Postgres `LISTEN/NOTIFY` on connect, refresh, and
  disconnect.
- **Admin UI export hardening, session-scoped Playground history, and Helm
  secret least-privilege.** Playground cURL/SDK snippets use POSIX shell
  quoting / `JSON.stringify`, DataTable CSV exports neutralize spreadsheet
  formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`), Playground history lives
  in `sessionStorage` and is cleared on logout, and the Helm `migrate`
  initContainer and `tenancy-sync` Job mount only their required keys of the
  chart-managed Secret via `secretKeyRef` rather than `envFrom` (with
  `secrets.existingSecret` the migrate initContainer still reads the whole
  Secret, so DSN companions such as `PGSSLMODE` keep working).
- **Chart axes in the admin UI no longer overprint their title.** Token and
  request axes in the tens of thousands and up are scaled to thousands,
  millions or billions (e.g. "Tokens (count) in millions": 0, 250, …, 1,000)
  instead of printing raw ticks like "1,000,000,000"; hover cards keep the
  exact numbers.
- **Protected config sections (`access`, `governance`) require full admin
  rights or the master key.** `authorize_document` previously blocked only
  operator tokens, so a human user holding a custom role with `config:write`
  could edit `access.custom_roles` or auth/governance switches and escalate
  their own privileges. Non-admin `User` principals now receive `403` when a
  change touches `access` or `governance`.

- **WebAuthn passkeys enforce user verification, re-authentication, single-use
  challenges and zero-counter clone detection.** Passkey registration and login
  now request `userVerification: "required"` and reject assertions/attestations
  without the `UV` flag (`0x04`) — see **Changed** for UV-less keys.
  Registering a passkey now requires re-authentication with the user's
  current password (plus a valid TOTP code when TOTP is enrolled) on the
  options call, behind the login throttle, and clears the
  `einfachllm_webauthn_reg` cookie on completion. Challenges are consumed once server-side in
  `webauthn_consumed_challenges` (migration `f1a9c4e28b06`), closing the
  5-minute stateless replay window even for `sign_count == 0` passkeys, and a
  non-zero stored `sign_count` can no longer regress back to `0`.

- **Helm: `migrations.mode=job` no longer inlines plaintext `DATABASE_URL`.**
  When `secrets.existingSecret` is unset, the chart now creates a
  pre-install/pre-upgrade hook Secret (`<fullname>-migrate-db`) carrying only
  `DATABASE_URL`, with the same lifecycle as the migrate Job, and the Job
  references it via `secretKeyRef` instead of a plaintext `env[].value`.

- **Guardrails see JSON objects and Anthropic document blocks.** A JSON
  object sent where text belongs (`messages[].content`, a `tool_result`'s
  `content`, the top-level `system`, a `text` part) or as tool arguments or
  output (`tool_calls[].function.arguments`, Responses `function_call` /
  `function_call_output`, Anthropic `tool_use.input`) was forwarded, often
  stringified, without being inspected; every string inside it is now
  checked and redacted. On `/v1/messages`, `document` blocks (`title`,
  `context`, plain-text `source.data`) and `search_result` titles are
  inspected and counted for the token-rate reservation; base64 PDFs stay
  untouched. Configuration objects — the Responses `text` output config,
  tool and `response_format` schemas — are still never inspected.

- **A tool access policy's `servers` section fences the whole MCP server.**
  It was evaluated only on `tools/list` and `tools/call`, so
  `resources/list`, `resources/templates/list`, `resources/read`,
  `prompts/list`, `prompts/get` and the `GET /mcp` notification stream still
  reached a server the policy denied. Every MCP method now starts from the
  servers the policies admit; a refused read answers `unknown resource` /
  `unknown prompt` and is audited as `mcp.denied.policy_ceiling` /
  `policy_personal`.

- **A2A 1.0 agent cards are rewritten in the 1.0 shape.** The gateway
  replaced an upstream's `supportedInterfaces` with an entry naming
  `transport`, the 0.3 spelling, and dropped `protocolVersion`, so an A2A 1.0
  client (`a2a-sdk` 1.x, Google ADK's `RemoteA2aAgent`) found no interface it
  could use ("no compatible transports found"). The entry now carries
  `protocolBinding: JSONRPC` and the upstream JSON-RPC interface's
  `protocolVersion`.

- A concurrent first `PUT /admin/api/agents/{id}` with a team of its own
  could answer 409 "team exists" on Postgres when another call created the
  agent in between; it now answers as the re-run it is.

- **Agent provisioning no longer reports a dead agent as working, or fails
  on a concurrent create.** A re-run of `PUT /admin/api/agents/{id}` while the
  agent's owner is disabled answered `unchanged` (or minted a key with
  `key_issued`), although the agent's keys do not authenticate while the
  owner is disabled; it is now a 409 naming the owner. Two concurrent first
  calls for one id no longer answer 500 for the loser: it answers as a re-run.
- **The A2A task ledger no longer keeps who created a task forever.**
  `a2a_tasks` recorded the creating API key of every task with no retention
  at all, so a row led to a person indefinitely. With
  `observability.usage_retention_days` set, the creating key is now cleared
  once the window has passed (daily and at startup, audited as
  `a2a_tasks.pseudonymize`). The rows themselves stay: they are the record of
  which team owns a task or context, and deleting them would let another
  tenant continue an old context as a new conversation. Migration
  `e2b6f4a9c071` makes `a2a_tasks.api_key_id` nullable (on SQLite by
  rebuilding the table and its indexes).
- **Per-agent session averages read the same on Postgres as on SQLite.** The
  Sessions page's per-agent turns and duration averages were taken over
  integers, which Postgres averages as `numeric`; the last digit could differ
  from SQLite's (`1.222222222222222` instead of `1.2222222222222223`), and the
  golden replay on Postgres failed on it. They are averaged as doubles now.
- **A2A extensions reach the agent.** The A2A gateway now forwards the
  client's `A2A-Extensions` header (0.3: `X-A2A-Extensions`) to the upstream
  agent, next to `A2A-Version`. Before, it was dropped, so an extension the
  client activated never reached the agent — among them the approval
  extension a runtime such as kagent uses to pause a run for a human: a
  client talking to such an agent through the gateway could not switch the
  pause on. The paused `input-required` task and its metadata were already
  relayed untouched. The header activates; it decides nothing in the
  gateway, and push callbacks stay refused.
- **Editing a team or org no longer clears its budget policies.** `GET
  /admin/api/teams` and `/admin/api/orgs` never returned `budget_policy` /
  `member_budget_policy`, so the edit forms opened empty and saving them
  detached the budgets. Both reads carry the references now.
- **A limit policy that would enforce nothing is refused where it is
  attached.** Each scope reads only some of a policy's dimensions, so an
  attachment could be a silent no-op: a `cost`- or `tpm`-only policy on an
  MCP server (which reads `rpm` alone, since a server serves neither requests
  nor tokens) limited nothing without a word. The metadata write paths and the document
  editor now refuse such an attachment with a 422 naming the dimensions the
  scope does read, and one that loses only *some* dimensions returns the
  ignored ones in a `warnings` array. The impact preview reports the same
  warnings for attachments that already exist. Activating a policy version
  is checked the same way: a version that would leave one of its existing
  attachments enforcing nothing is refused with a 422 naming that entity,
  and the partial losses come back as `warnings`. A document save refuses
  only an inert attachment it introduces, so one written before this check
  does not block unrelated edits. Boot and reload stay permissive, so an
  existing configuration that carries such an attachment still starts, and
  every reload lists all of them under `tenancy_warnings`. See
  `docs/budgets-and-rate-limits.md`.
- **The policies activation diff lists `successful_rpm`.** A draft that
  changed only the successful-request ceiling showed every row as identical
  before activating it, although activating changed enforcement. The diff —
  and the editor — now derive their rows from one dimension list, so a
  future dimension cannot be left out again (#155).
- **The policies page intro no longer claims policies add to inline
  key/team limits.** Those per-minute ceilings became policies; what stays
  inline is the lifetime money budget a key or team carries and a team's
  per-member budget.
- **A stream that opens with an empty `model` no longer audits a model
  mismatch on every request.** Azure OpenAI's v1 stream starts with a
  content-filter event carrying `"model": ""`, which was taken as the
  upstream's model and written as an `upstream.model_mismatch` row
  (`provider: model -> `) for every streamed chat and `/v1/responses`
  request. An empty or blank name is now treated as no report and the check
  keeps looking for the first event that names a model, so real divergences
  are still audited.
- **Outbound connections can no longer reach the cloud metadata service.**
  Every client whose destination comes from editable configuration
  (providers, MCP, A2A, guardrails, SSO, alert webhook, SIEM, Langfuse) now
  refuses a connection to an instance-metadata or link-local address before
  the request is written, judged on the address actually connected (IP
  literal, resolved name, redirect hop and DNS rebinding alike); a
  `config:write` principal could otherwise point an upstream at
  `169.254.169.254` and read the node's IAM credentials. The alert webhook
  and Langfuse clients also stop following cross-origin redirects, the rule
  the upstream client already had. The OTLP endpoint is checked at startup.
- **Membership routes no longer confirm users of other organizations.**
  For a team-scoped caller (a `team_admin`), a user outside the
  organization of the caller's teams is now answered like an unknown user
  (404) on every membership route. Before, `membership-options` answered 200
  for them and adding them to the own team failed with a 422 naming that
  user's organization.
- **Team-scoped policy readers no longer see other teams' policy use.**
  `GET /admin/api/policies` filtered the budgets to the caller's teams but
  built each limit and guardrail policy's `attachments` from every team of
  every organization, so a `team_admin` learned which other teams — in other
  organizations too — use which policy. Team attachments are now limited to
  the caller's reach; deployment-level attachments (provider, model, MCP
  server, A2A agent) are unchanged. The golden case
  `policy-list-team-scoped` had recorded the leak and is re-recorded.
- **Key rotation no longer names a foreign key's team and owner.**
  `POST /admin/keys/{id}/rotate` ran the role-ceiling check on the key's
  owner before checking the caller may reach the key at all, so a team- or
  own-scoped caller rotating another tenant's key got a 403 naming that
  key's user and team. The reach check now comes first, as on revoke,
  update and delete: an unknown key is still a 404, a foreign one the
  generic "key outside your scope".
- **`POST /admin/users/{id}/password` checks `tenancy:write` before the
  body.** A signed-in caller without the permission got a 422 for a
  malformed body instead of the 403, learning the request shape; no write was
  ever reachable. Found by the new route-access test.
- **Configuration can no longer read the gateway's own credentials.** A
  `${env:...}` reference naming `EINFACHLLM_MASTER_KEY`, `DATABASE_URL`,
  `VAULT_TOKEN`, `AWS_SECRET_ACCESS_KEY` or `AWS_SESSION_TOKEN` (any casing)
  is refused at load. Before, a principal with only `config:write` could set
  a provider's `api_key` to `${env:EINFACHLLM_MASTER_KEY}` and have the
  gateway send the master key as a bearer token to a `base_url` it controls.
  Resolving these variables' own `${...}` values at boot is unchanged.
- **CSV exports defang spreadsheet formulas.** A text field beginning with
  `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with `'` in the
  usage, audit and inference CSV exports. Client-set attribution headers
  (`end_user`, `agent`, `session_id`) otherwise reached the file verbatim and
  ran as formulas when an admin opened it. Numeric columns are untouched;
  JSONL exports are unchanged.
- **Documentation aligned with the implementation.** The operator reference
  (`docs/`), the German and English end-user handbooks and the entry documents
  were checked claim-by-claim against the code and corrected: YAML is described
  as first-start seed only, error/status tables match the recorded wire
  behaviour, and the deployment, budget/limit, SSO/SCIM, audit and
  observability descriptions were brought in line with `main`. The docs index
  and sidebar gained the missing pages; the served `/llms.txt` now describes
  database-owned routing metadata and lists `/v1/responses` and
  `/v1/messages/count_tokens`.

## [0.2.0] - 2026-10-20

### Changed

- **One SMTP relay: `runtime.smtp`.** Budget-alert emails and invites send
  through a shared `runtime.smtp` block, so `observability.alerts.email`
  needs only `to`. *Migration note:* an existing `alerts.email` that spells
  its relay inline (`host`, `from_addr`, ...) keeps working unchanged. An
  `alerts.email` with neither an inline relay nor `runtime.smtp` now fails
  validation, as does a relay (shared or inline) that sets only one of
  `username` and `password`. The relay ignored a lone half and sent without
  logging in.

- **The setup wizard can be closed.** Until the first successful request
  is recorded, the dashboard still opens the wizard, which now has a
  *Close* button: it goes to the dashboard and stops the automatic redirect
  in this browser. The wizard stays reachable from the navigation.
- **`/v1/messages` latency includes authentication.** The surface starts its
  clock before authenticating, like the others, so `latency_ms` and the
  request deadline now count auth time. OTLP request spans start at arrival
  rather than after admission.

- **Config validation errors have their own, shorter format.** One line per
  problem, `path: message (got value)`, e.g.
  `providers[1].region: must be one of "local", "eu" or "other" (got "invalid")`;
  several problems are prefixed with their count. The pydantic-style block
  (model name, `[type=…, input_value=…, input_type=…]`, the errors.pydantic.dev
  link) is gone, and so are the union member names in paths
  (`teams.0.TeamMembership.id` is now `teams[0].id`). The text is what the
  config editor, the setup page, `POST /admin/reload` and
  `einfachllm admin config-validate` show. A tenancy seed's `organizations`,
  `teams` and `users` must each be a list (or absent); other values used to be
  iterated the way Python would.
- **Every timestamp the API returns is UTC with `Z`.** On SQLite installs
  the admin API returned zone-less times (`2026-09-02T10:00:00`), which a
  browser reads as *local* time; Postgres installs mixed `Z` and `+00:00` by
  endpoint. Now it is `2026-09-02T10:00:00[.ffffff]Z` everywhere, on both
  backends; SIEM syslog frames, Langfuse events and the retention audit
  target use the same form. The compliance export keeps its `+00:00` rows.
- Values quoted in error messages escape backslashes, quotes and control
  characters (`'it\'s'`, `'a\nb'`) instead of imitating Python's `repr()`
  (which switched to double quotes for a value containing `'`).
- The last Python-shaped texts are gone: the admin CLI prints `-` for an
  empty value and `true`/`false` (not `None`/`True`/`False`); CSV exports
  write booleans as `true`/`false`; an invalid IP allowlist entry reads
  `invalid CIDR or IP '…': expected an IPv4 or IPv6 address or network`; a
  layout error names JSON types (`must be an object, not a number`); file
  errors drop the `[Errno N]` prefix; the export audit row writes an open
  bound as `-`.
- **SCIM pagination follows RFC 7644.** A `startIndex` below 1 is read as 1
  and a negative `count` as 0 (§3.4.2.4) instead of a FastAPI-style
  `422 {"detail": [...]}`; a value that is not an integer is a SCIM error,
  `400` with `scimType: invalidValue`.
- **`DATABASE_URL` takes plain URLs only (breaking).** The driver-suffixed
  SQLAlchemy forms `postgresql+asyncpg://`, `postgresql+psycopg://` and
  `sqlite+aiosqlite://` are refused at startup with the replacement named.
  `sqlite://<path>` now has sqlx's meaning: `sqlite://./x.db` is relative,
  `sqlite:///var/lib/x.db` absolute. **Migration:** drop the `+asyncpg` /
  `+psycopg` suffix; rewrite `sqlite+aiosqlite:///./x.db` as
  `sqlite://./x.db` and `sqlite+aiosqlite:////abs/x.db` as
  `sqlite:///abs/x.db`. A `sqlite:///x.db` that would now point at a missing
  absolute file while the old relative one exists is refused instead of
  opening an empty database. The Helm chart's bundled-Postgres URL is updated;
  an `externalDatabase.url` needs the same edit.
- **Relicensed to Apache-2.0** from AGPL-3.0. The section 7 attribution
  addendum, dual licensing and the Contributor License Agreement are gone;
  contributions need only a DCO sign-off.
- **Database-owned metadata.** Providers, models and aliases now have individual
  database records alongside the existing users and teams. YAML seeds metadata
  only on first startup; subsequent starts and reloads ignore it. Admin forms
  save a shared draft, and Apply publishes a version to every replica. The
  advanced editor uses `metadata.json`; saving YAML filenames is no longer
  supported. Helm no longer needs writable configuration mounts or disables
  editing by default. Existing installations import their routing YAML once
  while preserving existing tenancy. See [Database metadata](docs/database-metadata.md).

### Added

- **`access.login.password: false` makes the admin UI SSO-only for
  people.** Username/password login, passkey login and invite links are
  refused, and the login page shows only what is left. It requires the
  `access.sso` block. Stored credentials are kept and work again once the
  switch is back on. See docs/admin-auth.md.
- **Invite links.** `POST /admin/api/users/{id}/invite` (`tenancy:write`;
  the Users page's *invite* action) mints a link with which a local human
  user sets their own password, optionally mailed to them with
  `{"send_email": true}`. The public `/admin/app/invite` page redeems it
  through `POST /admin/invite/check` and `POST /admin/invite/accept`. Only
  the token's SHA-256 is stored, and the token travels in the URL fragment.
  A link is valid for `access.invites.ttl_hours` (default 24), redeems
  once, and dies with its user. Links point at `access.invites.base_url`,
  never at the request's Host header. Migration `c3f8a91d2e07` adds
  `user_invites`. See docs/admin-auth.md.

- **MCP servers can be added, edited and removed in the admin UI while the
  gateway runs** (*MCP servers* page). Saving publishes the change without a
  restart. A static bearer entered there is stored in the local secret store
  (only a `${local:…}` reference reaches the database) where one exists;
  otherwise it is an `${ENV_VAR}` / secret-manager reference. Behind it, the
  structured config items API gains the section `mcp_servers`
  (`upstreams.mcp.servers`) and an optional plaintext `api_key` on create and
  update for that section.
- **A provider's API key can be entered directly in the provider form**, on
  add and on edit, where a local secret store exists: it is stored there and
  only a `${local:…}` reference reaches the database, so a provider can be
  added on a running gateway without a new environment variable and a restart.
  The structured config items API accepts the plaintext `api_key` for
  `providers` too (an empty one is a 422).
- **"Reload secrets" on the Settings page** re-reads every secret reference
  (Vault, cloud secret managers, the local store) on all pods after a rotation,
  without a restart. It asks first when the draft holds saved changes that are
  not applied yet, since the reload publishes them too. Environment variables
  still need a restart; the page says so.
- **Playground: `reasoning_effort` per model** (`none` … `high`, unset by
  default). It is sent only when chosen and passed through unchanged to
  OpenAI-compatible providers; Anthropic-protocol providers do not translate it.
- **The Playground can test MCP tools** (*Use MCP tools*, off by default). It
  lists the tools through `/mcp` with the playground API key, offers the
  selected ones to the model, runs the calls the model makes and returns the
  results, showing each call and its result in the reply.
- **Model catalog on the login page** (`access.login.model_catalog`, off by
  default, also on the Settings page). The login page presents the served
  models — kind, description, region, context window, output limit,
  capabilities — beside the sign-in form, from the new unauthenticated
  `GET /admin/public/models` (a bare 404 while off). Never prices, providers
  or upstream model names. `GET /admin/setup-status` gains `model_catalog`.
- **Where a request's time went.** Every dispatched request records
  `gateway_overhead_ms` (arrival until the first upstream request was sent:
  auth, admission, guardrails, routing) and `upstream_ttfb_ms` (the serving
  attempt's wait for response headers) on its usage row, in the request
  browser, `usage/logs`, the usage export and — averaged — the performance
  view. Two new histograms, `einfachllm_gateway_overhead_seconds` and
  `einfachllm_upstream_ttfb_seconds` (labels `model`, `provider`, `status`),
  on `/metrics` and OTLP. Migration `b6c1e8f30a27` adds the two nullable
  columns.
- **Phase spans and trace propagation.** With `otel.traces`, the request span
  has a child per phase (`auth`, `read_body`, `admission`, `guardrails`,
  `route`, one `upstream` span per attempt) and continues a valid inbound
  W3C `traceparent`. The new `otel.propagate` (off by default) sends each
  upstream attempt a `traceparent` naming its own span (not to Bedrock).
- **`observability.server_timing`** (off by default): successful `/v1` model
  responses carry `Server-Timing: gateway;dur=…, upstream;dur=…`.

- **Findable admin UI.** Every sidebar group starts open (folded groups are
  remembered), a page search over names and descriptions opens with `/` or
  Ctrl+K, and each page shows its one-line purpose under the title. Every
  chart names both axes (time per bucket; metric with unit), filters carry
  visible captions, and the dashboard trend splits by model or provider with
  metric and split kept in the URL.
- **Native `/v1/messages` relay for coding agents.** An Anthropic-protocol
  or Bedrock target now gets the client's own Messages body (the
  `anthropic-beta` header forwarded) and its own answer is relayed as it is,
  so extended thinking (Claude Code's default on Opus and Sonnet, and the
  signed blocks a tool-use turn must echo back), server tools, `top_k` and
  every block type Anthropic ships next pass through — where the previous
  double translation silently dropped them. Usage, stop reason and tool
  names are read off the wire; nothing of the thinking is stored. An
  OpenAI-protocol target is still reached through the translation. The
  relayed `model` is the upstream's own; error responses now carry
  `x-request-id` on every path.
- **`POST /v1/messages/count_tokens`.** Claude Code's context accounting:
  counted natively by an Anthropic-protocol target (beta forwarded), the
  gateway's own estimate on every other model; no usage row. A native count
  acquires the target provider's slot and settles its health, so a burst of
  free counts cannot outrun the concurrency ceiling, breaker or park that
  bound inference.
- **Agent and session tags inferred for coding agents.** Absent the
  `X-EinfachLLM-Agent` / `-Session` headers, the agent comes from Codex's
  `originator` or a known `User-Agent` product (`claude-cli`,
  `codex_cli_rs`, `opencode`, `cline`, `aider`, …) and the session from
  Codex's `session_id` header or the `session_<id>` in Claude Code's
  `metadata.user_id`, so the per-agent and per-session statistics — and
  `session_affinity` — work with no client configuration. Explicit headers
  win.
- **Responses ↔ Chat translation.** `/v1/responses` reaches every
  configured model: natively where the target serves it (OpenAI-protocol,
  `capabilities` undeclared or including `responses`), through a
  translation to a chat completion everywhere else (Anthropic, Bedrock, an
  OpenAI-compatible server that declares what it serves). Codex works
  against any provider under the sovereignty ceiling. A strict
  `text.format` schema is honored when targets are ordered, before the
  translation runs. `previous_response_id` is refused with a 400 on
  translated targets — the gateway keeps no conversation state. A stream an
  upstream fails mid-answer (an Anthropic or Bedrock `error` event) closes
  with `response.failed` and the `error` event, never a truncated stream.
  Previously a model served only by non-OpenAI targets answered 404 on this
  endpoint.
- Guardrails now read the Anthropic `system` prompt as content, so a policy
  scanning a Messages request covers the whole prompt; the Messages prompt
  estimate counts the system prompt, tool inputs, tool results and tool
  definitions; an Anthropic `image` block requires the `vision` capability
  like an OpenAI image part.

- **Per-token-kind prices.** A model entry may price cached prompt tokens,
  cache writes and reasoning tokens on their own (`cached_input_price`,
  `cache_write_price`, `reasoning_output_price`, per 1M). Until now cache
  writes billed at the input price — Anthropic charges 1.25× — and reasoning
  tokens at the plain output price, so a budget on a Claude or o-series
  model under-counted every request. Each falls back to the old rule when
  unset (the provider's `cache_ratio`, the input price, the output price),
  and the usage row's receipt records the price each kind was settled with
  (`price_cached_input` / `price_cache_write` / `price_reasoning_output`,
  migration `f2a9c3d5e017`). The request browser's receipt and the
  Playground's ≈ figure use the same formula.
- **Model cards carry what a client needs.** `GET /v1/models` and
  `/v1/models/{model}` now report `kind`, `region`, `context_length`,
  `max_output_tokens` (new entry field), `capabilities`, the per-1M prices
  and `currency` beside the four OpenAI fields, so a client can size
  `max_tokens` and estimate cost instead of guessing; an alias reports the
  bounds its targets guarantee. The capabilities enum gains `reasoning`,
  `audio`, `embeddings` and `rerank`; a model that declares capabilities
  without `embeddings` / `rerank` is refused by those endpoints (404) the
  way an Anthropic-protocol target is, instead of being sent a body it
  cannot answer.
- **Active provider health.** `routing.resilience.health_check.interval_seconds`
  makes every pod probe each provider's `/v1/models` with its credential on
  that interval and skip a provider that fails until a probe passes, so a
  dead or misconfigured provider is found before a user's request pays for
  it. `GET /admin/api/providers/health` runs the same probe on demand and
  now sends the credential: `auth_error` means the configured key was
  refused, `ok` means a real request gets through.
- **Model descriptions.** A model or alias entry may carry a one-line
  `description`; it shows on the `/v1/models` card, in the admin catalog and
  in the model form. Never read by routing.
- **Model discovery in the editor.** `GET /admin/api/providers/{id}/models`
  lists the upstream's own models (its `/v1/models`, with the credential),
  and the model form offers them as a pick list for `upstream_model`.

- **The Postgres schema is tested.** `core/tests/postgres_schema.rs` applies
  the baseline and the whole migration ledger to a real Postgres and compares
  the result, table and column, with what SQLite produces from the same
  ledger. Until now nothing in the workspace executed the `postgres` arms: a
  typo in one passed every check and first failed in the migrate
  initContainer of a rollout. Gated on `POSTGRES_URL` like the Redis tests
  are on `REDIS_URL`; CI runs them against its own `postgres` service.

### Fixed

- **Users whose id contains capitals can sign in with a password.** Login
  lowercased the typed username before looking it up, so `Carol` could never
  sign in. The name now matches the id exactly as typed first, then
  lowercased (`DAVE` still signs in as `dave`); passkey login resolves it
  the same way, and the login throttle counts `Carol` and `carol` as one
  account.
- **Email is declared as UTF-8.** Outgoing mail carried no `Content-Type`,
  so readers assumed US-ASCII and garbled non-ASCII text, such as the em
  dash in every budget-alert email. Mail is now `text/plain; charset=utf-8`.

- **Rate limits were not enforced on Postgres.** Plain `integer` columns are
  INT4 there, and the row reader only decoded BIGINT, so every per-key and
  per-team RPM, TPM, MCP and A2A limit read as "no limit". The same bug
  returned `null` audit-log ids and token counts. SQLite was unaffected.
- Stats and budget lists order ties deterministically (by name or id)
  instead of in whatever order the database returned them: top tools,
  sessions, agents, keys and users, denials by action, and the usage
  summary's budget lines.
- **Apply (reload) panicked on Postgres.** Its dangling-reference check read
  the teams' `json` column `allowed_models` as text, so publishing providers
  or models failed on every Postgres install with a team. SQLite was
  unaffected.
- **Upstreams behind an internal CA were unreachable.** Upstream TLS trusted
  only the bundled Mozilla roots; it now also trusts the operating system's
  store (`SSL_CERT_FILE` / `SSL_CERT_DIR` honoured).
- `serve` no longer prints the database password in its start banner.
- The build compiles again: the `hmac` 0.13, `scrypt` 0.12 and `blake2` 0.11
  bumps are reverted until they can land together with the code changes
  they need.
- Chart value axes tick on round steps: a peak of 5 labelled 0, 1, 3, 4, 5
  (quarters rounded by the integer formatter); count axes now use whole steps.
- **Single-machine review: `serve` could write a config it then could not
  read.** The model names `serve` seeds come from whatever a local Ollama
  reports, and they were interpolated into the YAML raw. A name YAML reads as
  something else — `a: b` and `- z` end the mapping, `#x` and `[y]` parse as
  another node, `*a` is an alias reference, `no` is YAML 1.1's `false` —
  made the very next step fail on the file the command had just written, on a
  fresh machine, with no way to tell where it came from. Names are written as
  quoted scalars now, so every one of them loads back as itself.
  The banner named the master-key file even when the key came from
  `EINFACHLLM_MASTER_KEY` and no such file had been written or read; that case
  says so instead.
  `serve` set `EINFACHLLM_CONFIG_DIR`, `DATABASE_URL` and
  `EINFACHLLM_MASTER_KEY` after probing Ollama — `setenv` races a concurrent
  `getenv` in the C library, and the probe starts a client whose threads read
  the proxy variables. The three are set before it now.
  The admin SPA handlers stat the filesystem and read their file on the
  request path; both now happen off the runtime.

- **The binary review: a misconfigured provider could kill the connection
  instead of answering.** A provider `base_url` was never checked to be an
  absolute http(s) URL — the check MCP servers already get. On `openai` and
  `anthropic` a scheme-less URL surfaced as an unreachable upstream, but the
  Bedrock signer parses it for the host it signs and did so with `expect`, so
  every request to that model panicked in its request task and the client got
  a dropped connection rather than the error object. The loader refuses such
  a `base_url` now, and the signer reports rather than panics. An empty
  `aws_region`, `aws_access_key_id` or `aws_secret_access_key` was likewise
  accepted and signed a credential scope with no region or no key, which AWS
  answers with a 403 that names none of this; empty now counts as missing,
  like the session token already did.
  A Bedrock event-stream frame whose header block could not be walked to the
  end was treated as a chunk — the default — so an `exception` frame behind
  an unreadable header was reported to the client as a clean end of stream.
  Such a frame is an error now.
  An upstream redirect to another origin carried the credentials reqwest does
  not strip (Anthropic's `x-api-key`, Bedrock's `x-amz-security-token`) and
  the prompt to whatever host the upstream named. The upstream client now
  follows a redirect only within the configured origin, and refuses the hop
  as a transport failure — so an alias still falls back to its next
  candidate rather than relaying the 30x.
  `einfachllm rollup` ignored the configured `rollup.lag_seconds` and always
  used the shipped default, so a cron cycle folded hours the operator had
  asked to stay raw. It reads the config now; `--lag-seconds` still wins.
  `einfachllm serve` created its data directory with the process umask, so on
  a shared machine every local account could read the database and the config
  — which carries provider API keys when they are written in the clear. The
  directories `serve` creates are the owner's alone; one that already exists
  is left as the operator made it.

- **Cross-pod review: peers stopped hearing about revocations, reloads and
  IdP-driven role changes.** The `LISTEN` loop used sqlx's `recv`, which
  reconnects transparently after a dropped connection — so the "clear the
  cache on reconnect" branch never ran and every event published during the
  gap was lost in silence, leaving revoked keys and stale principals served
  until their TTLs. It now reads with `try_recv`, treats the reconnect as the
  signal it is, and drops the principal cache alongside the key cache.
  SIGHUP reloaded only the pod that received it; it now notifies the peers
  like `POST /admin/reload` does, while a peer applying that event still does
  not echo it back, and the reload task survives a failed signal
  registration instead of taking the peer path down with it. An SSO login and
  the SCIM user endpoints rewrite roles and memberships but broadcast no
  `tenancy.changed`, so a demotion in the IdP bit only on the pod that served
  it; all three now broadcast. A SCIM create that adopts an existing user and
  deactivates them in the same call disabled the row without revoking the
  sessions or the API keys, leaving live credentials working on every pod —
  it now deprovisions like every other disable path.
  The admin principal cache gained the generation guard the key cache already
  had (an invalidation racing a resolve no longer resurrects the stale
  principal for a full TTL) and is now genuinely bounded: at the cap it swept
  expired entries and inserted anyway, so a map of live entries grew without
  limit.
  A settlement that could not resolve its principal passed "no policy" as
  `None`, which reads as *inherit the scope default* — a different limit than
  admission sized the bucket with, resetting it to full. Admission likewise
  sized its buckets from a snapshot taken before the client upload and the
  authentication round-trip, and the dispatch loop reused one from before
  seconds of provider timeouts; all three now read the live snapshot at the
  bucket itself. On SQLite, a second process creating the baseline re-ran the
  plain `CREATE TABLE`s and failed its boot instead of re-checking, the audit
  chain's append hand-rolled a `BEGIN IMMEDIATE` the pool never rolls back
  (returning a connection to the pool inside a write transaction), and the
  first-key mint ran its check-then-insert outside the seed's lock.

- **Admin auth review: a key ceiling, TOTP on API-key logins, and
  revocations that reach every pod.** `POST /admin/keys` and `/rotate`
  checked only that the caller reached the team, so a `team_admin` could
  mint a key for an `admin` in their team and sign in with the admin's
  whole role through `POST /admin/login {"api_key"}` — with no second
  factor. Both now refuse (403) a key for a user who reaches anything the
  caller does not (compared team by team, so a lead of another team is
  beyond a lead of this one) and for a disabled user, and an API-key login
  has to pass the user's enrolled TOTP, with the code guesses throttled per
  account like a password login's. Logout and re-enable now notify the other pods
  (`session.revoke`, `user.disable`), so a revoked session or a re-enabled
  user is not served from a peer's principal cache for up to its TTL.
  Password login runs scrypt for unknown usernames too (no timing oracle),
  every invalid API-key login is audited, the admin write bodies are
  capped at `settings.max_request_body_bytes` and reject unknown fields,
  and user ids with whitespace or control characters are refused.
  WebAuthn's CBOR reader is depth-bounded (a nested attestation could
  overflow the stack), the SCIM filter parser no longer panics on a
  non-ASCII byte after the attribute name, SCIM `count` is capped at the
  advertised 200, a SCIM create refuses to adopt a locally managed row,
  and an `own`-scoped grant on a membership row is dropped instead of
  being read team-wide. The SSO logout returns to the configured
  `redirect_url` origin, clears only the cookies the request carried and
  audits a missing state only when a state cookie was present; config
  reloads take the config lock; the session cookie is still found next to
  a nameless or non-ASCII sibling cookie; `setup-status` reports
  `webauthn_enabled` from the config that is in effect.

- **A2A gateway review: an abandoned stream is settled, the ownership
  check reads both spellings, and replies are capped.** A streamed send the
  client abandoned mid-way was neither audited nor billed although the
  upstream had run the task; a guard settles it when the stream is dropped
  (billed once a result had been delivered). The task ownership check read
  `taskId`, `contextId` and `referenceTaskIds` only, while the message was
  forwarded as it came: a 1.0 upstream honouring the proto spelling
  `task_id` could be steered onto another tenant's task past the check, and
  `push_notification_config` slipped past the push refusal; both spellings
  are checked. A message under another JSON-RPC id on the upstream stream
  was relayed byte for byte; it is dropped. A buffered reply and a card were
  read without a cap; both are read under `max_request_body_bytes`. A
  streaming call the upstream answered with plain JSON produced an empty
  event stream; it is relayed as one event, and a stream that ends before
  any result carries a final `-32603` for the request's id. A request
  without an id was answered 202 and executed by nobody; A2A has no
  notifications, so it is refused with `-32600`, as are batches (with a
  message saying so) and a non-object `params` (`-32602`), and an envelope
  fault echoes the request's id. The catalog fetched cards one after
  another with no bound of its own; it fetches them concurrently, ten
  seconds each. The ownership query interpolated the caller's task and
  context ids into SQL; they are bound parameters now. A2A usage rows carry
  the request id and the stream flag. The stats denials panel counted no
  MCP or A2A rate-limit, budget or reach denial; every gateway slug is
  listed. Docs: `/a2a` is now in the API reference.

- **MCP gateway review: the notification listener follows its audience and
  its session, a denied call spends nothing, and an abandoned relay is
  still recorded.** The `GET /mcp` listener treated every upstream 4xx as
  "no stream on offer" — a 404 (session expired) or 401 (token stale) was
  retried every five seconds on the same dead session for good, so no
  `list_changed` ever arrived and the tools cache never emptied; it now
  drops the session and re-mints the token like the POST path. It also
  held the upstream stream after the last client left; it checks its
  audience every five seconds and lets go, and shutdown aborts it. A
  session drop was unconditional, so a 404 to an old session evicted the
  fresh one another task had just negotiated; only the faulted session is
  forgotten, and any HTTP error now forgets it (a session answered with a
  400 was pinned until reload). A buffered upstream reply — a list page, a
  resource — was read without a cap; it is read under
  `max_request_body_bytes`. A streamed `tools/call` that broke before the
  reply closed the client's body with no answer for its id; a final
  `-32603` is sent. A request the upstream makes of its client mid-stream
  (sampling, elicitation) was relayed to a client that cannot answer it,
  hanging the call until the upstream's timeout; it is refused upstream
  with `-32601`. A posted JSON-RPC response was refused with `-32600`
  instead of accepted with 202. `2025-03-26` was echoed as supported
  although its mandatory batching is refused; only `2025-06-18` is. Lists
  fetched every server one after another; they run concurrently. A denied
  `tools/call` — a tool outside the key's or server's allowlist, a server
  out of reach — was refused only after the key, team and policy
  allowances had each spent a unit; authorization runs first now. A
  relayed `tools/call` the client abandoned mid-stream was neither audited
  nor billed although the upstream had run the tool; a guard records it.
  MCP usage rows carried no request id (the audit row does) and `stream`
  false on the relay path. A token mint that failed was retried on every
  call, every `tools/list` server and every listener retry; it backs off
  for ten seconds. The unauthenticated OAuth callback answered an unknown
  server, a static-auth server and a delegated one distinguishably before
  checking the state cookie; the cookie is verified first and every such
  request gets the same page. `authorization_url`, `token_url`,
  `redirect_url` and `base_url` are validated as absolute http(s) URLs,
  and the authorize redirect appends its parameters to a query the URL
  already carries instead of adding a second `?`. Docs: `/mcp` is now in
  the API reference; the audit slugs list the OAuth events; the tools-list
  TTL setting is documented.

- **Observability and audit review: the OTLP exporter delivers, the audit
  surfaces work on Postgres, and the redaction fails closed.** The OTLP
  exporter paired the SDK's own-thread reader with the async HTTP client
  the SDK does not support there; the reader thread died on its first
  export with "there is no reactor running" and no metric or span ever
  left the binary. It uses the blocking client now, and a test posts a
  recorded call to a local collector. `traces: true` alone builds the
  exporter; it was silently ignored without `metrics`. The audit list,
  the deleted-entity list and the chain verification selected a Postgres
  `timestamptz` as text and panicked in the row mapping; every stats
  average or float sum over an integer column decoded to zero on Postgres
  (NUMERIC is not a double) — each is cast now, and every Postgres session
  runs in UTC so rolled-up hours are keyed like the raw tail whatever the
  server's `timezone`. The audit list's `since`/`until` were compared as
  text: an ISO `T` sorted past every row of its day on SQLite, and an
  unparsable value was a 503 on Postgres; they are parsed now (422 when
  they cannot be). The audit archive took its Postgres advisory lock on an
  autocommit statement and released it at once, so every pod archived
  every cycle; the lock lives for the cycle. The SIEM forwarder followed
  redirects, re-sending the collector's headers to the new host and
  counting the hop as delivered; its client follows none. An inference
  audit redaction pattern that hit the engine's backtrack limit panicked
  on the request path; the field is stored as `[REDACTED]` instead, and a
  pattern that does not compile is refused by config validation. A
  webhook delivery failure logged the incoming-webhook URL; a stale pod
  could re-arm a budget alert with the limit it had loaded before a change
  and fire once more; a crossing nobody could claim was not counted as a
  drop; thresholds are evaluated ascending; timeouts and the sweep
  interval are capped so an absurd value cannot panic the worker; an edit
  to `alerts.thresholds` is reported under `restart_required`. Every
  chain verification is audited as `audit.verify`, as documented; the
  login-throttle row carries the account's fingerprint, not the submitted
  name; an inverted export range is refused; a failed admin read is logged
  with its statement.

### Added

- **Multi-pod coverage for the shared limits, and a CI filter that runs it.**
  Nothing asserted that a limit is actually shared between replicas: every
  limiter is built per process over a store handle, so "shared" is a property
  of the store, and the Redis tests all drove a single handle. A limiter that
  bucket-keyed per instance would have passed the whole suite.
  `core/tests/multipod.rs` now runs two limiter instances over two independent
  connections to one Redis and pins the shared allowance for key and team RPM,
  a named policy, the per-model ceiling, TPM debt settled on one pod and met
  on the other, and a provider park published by one pod and polled by the
  other. The CI Redis step dropped its `redis_store` name filter, which had
  been silently skipping any `REDIS_URL`-gated test living anywhere else.
  Metering gained a genuinely concurrent burst — spawned tasks on separate
  worker threads, under a flush that always fails — where the existing test
  replayed one snapshot in a sequential loop and said so.

- **Admin sessions are revocable server-side.** The admin-session cookie
  stays stateless (same `v2.subject.iat.hmac` format, same 12 h window), but
  each user row and the `master_credential` row now carry a
  `session_revoked_at` instant (new migration): a cookie issued at or before
  it is rejected with 401 `not authenticated`, audited as
  `auth.session_revoked`. Logout (`POST /admin/logout`,
  `GET /admin/sso/logout`), the admin disable and the SCIM deactivation stamp
  it; peers follow within the 30 s principal-cache TTL. Pinned by the
  `admin-session-logout-revoked` / `admin-session-disable-revoked` goldens.
- **Amazon Bedrock is served by the binary.** A provider with
  `protocol: bedrock` is routed like an Anthropic one: the OpenAI body is
  translated to the Messages shape, the model id moves into the invoke URL,
  the request is SigV4-signed from the provider's `aws_*` fields (no AWS SDK
  on the request path), and a streamed answer's event-stream frames are
  unwrapped into the same OpenAI chunks an Anthropic target yields, with
  Bedrock's invocation metrics filling any usage gap. The EU rules stay:
  `region: eu` needs an `eu-*` `aws_region` and refuses non-EU inference
  profiles. The providers probe reports a Bedrock provider `not_probeable`.
  Pinned by the `chat-bedrock` / `chat-bedrock-stream` goldens against a
  fake that refuses an unsigned request.
- **The `presidio` guardrail, as a service you run.** A step of that type
  names the `endpoint` of a Presidio Analyzer (the official image, deployed
  next to the gateway) and the binary calls `POST /analyze` per text segment;
  the entity types come back with character spans, so `block`, `redact` and
  `log` all work. Not egress-gated: where the text goes is where the operator
  placed the analyzer. An unreachable analyzer fails closed (502).
- **`gcpsm` reads a service-account key.** Application Default Credentials
  now cover `GOOGLE_APPLICATION_CREDENTIALS`: the binary signs the JWT-bearer
  assertion with the key file and exchanges it at the file's `token_uri`,
  falling back to the GCE metadata server as before; tokens are cached and
  refreshed early. Other ADC sources are still not read.

- **Experimental Rust data plane** (`rust/dataplane`, opt-in, not part of the
  default deployment): a single-binary proxy serving `POST /v1/chat/completions`
  and `GET /v1/models` against the same database and the same config as the
  gateway — the gateway exports a routing snapshot at
  `GET /internal/dataplane/snapshot` (master key, loopback only) with resolved
  targets, prices, credentials, alias policies and the fail-closed gates, and
  marks every model whose routing the data plane does not implement
  `gateway_only`, so there is no second config to keep in sync. `einfachllm
  serve` and the new container entry point `einfachllm gateway` start it as
  the **front** of one process tree: the binary owns the public port, runs
  uvicorn as a supervised child on loopback, serves the hot path itself and
  reverse-proxies everything else (including whatever it must not serve) to
  the child, so the split is invisible from outside and `/metrics` is one
  scrape (data-plane series carry `plane="dataplane"`). The image builds the
  binary in a Rust stage and its `CMD`, like the Helm command, is
  `einfachllm gateway` (`docs/data-plane.md`) — key auth with
  TTL cache and cross-pod `LISTEN/NOTIFY` invalidation, team entitlements, soft
  key/team/org budgets, the router's full ordering pipeline (every routing
  strategy, local-first tiers, session affinity, fallback narrowing,
  health/context/capability demotions, shadow mirroring, provider
  concurrency caps and timeouts) over targets that park on 429 and trip the
  consecutive-failure or error-ratio circuit breaker, OpenAI- and
  Anthropic-protocol targets, write-behind usage metering, in-flight budget
  holds, hash-chained `audit_logs` rows for every denial it decides (on the
  gateway's chain, with the `einfachllm_audit_events_total` counter), and
  Prometheus `/metrics`. Keys or
  teams using gateway features the data plane does not implement (guardrails,
  `ip_allowlist`, content audit, team entitlements naming a model group, and
  the bedrock protocol) **fail closed with 421** so the port choice can never
  strip policy; `bench/dp_conformance.py` pins both implementations to the
  same enforcement outcomes and `bench/rust_dataplane.py` benchmarks them side
  by side. See `rust/dataplane/README.md` for scope, limitations, and measured
  results.
- **The data plane enforces every rate and spend limit.** Key and team
  RPM/TPM, the global per-model `total`/`successful` ceilings, named limit
  policies across the key, member, team, model and provider scopes (a
  conjunction — every applicable scope must pass), their windowed `cost`
  budgets, and a team's inline per-member money ceiling all run in the data
  plane instead of sending the request to the gateway, so the fast path now
  covers the keys that actually carry limits. Refusals match the gateway's
  status, message, scope and `Retry-After` (absent on a cost budget, which
  does not refill on a schedule), and are audited with the same actions.
  With `routing.resilience.redis.url` set the buckets are shared through
  Redis, so a configured limit means one number regardless of replica count
  **and across a mixed rollout** of gateway and data-plane pods — both run
  the same Lua on the same keys. `bench/conformance/limits.py` pins the
  allowance, the refusing scope, the error envelope and the audit row on all
  three planes, and drives a gateway pod and a data-plane pod against one
  Redis to prove they share one bucket rather than getting one each.
- **Brute-force protection on the admin logins.** `POST /admin/login`,
  `POST /admin/login/webauthn/options` and `POST /admin/login/webauthn`
  count credential failures (the 401s, including `totp_required` after a
  correct password) per client IP and per account, like the `/v1` IP
  allowlist derives the address: five failures in 15 minutes block the key
  for 60 seconds, every further failure doubles the block up to one hour,
  and issuing a session clears it. A blocked login answers 429 with
  `Retry-After` and an `auth.login_throttled` audit row. The counter is
  per pod; sharing it across pods (Redis) is a follow-up. The SSO callback
  stays outside: the IdP rate-limits that flow.

### Changed

- **The profiling settings are gone.** `observability.profiling.pyroscope_url`
  and `.application_name` (`settings.pyroscope_*` in the split layout) were
  accepted and did nothing; the binary ships no profiler. **Migration:**
  delete the two lines — a config that still carries them fails the load
  with `unknown config key 'observability.profiling'`. Profile from outside
  (`perf`, Grafana Alloy) as `docs/observability.md` describes.
- **A `presidio` step requires `endpoint`.** The analyzer is no longer
  in-process; a policy step of that type without the analyzer's base URL
  fails the config load (`requires 'endpoint' …`) instead of the first
  request. **Migration:** run `mcr.microsoft.com/presidio-analyzer` beside
  the gateway and point the step at it.
- **One binary.** The gateway is the Rust binary `einfachllm` built from
  `rust/dataplane`; the Python package, its test suite, Alembic and the
  `bench/` conformance harness are deleted. Same config, same `DATABASE_URL`
  spelling, same routes, same admin CLI (`einfachllm admin …`), same Helm
  values. The image is `debian:bookworm-slim` plus the binary, the SPA and
  the example config (no entrypoint script, no `RUN_MIGRATIONS`): its
  `CMD` `einfachllm gateway` migrates the database, seeds the config's
  tenancy into an empty one and serves; the healthcheck is
  `einfachllm health`. The Helm migrate initContainer / hook Job runs
  `einfachllm migrate`. The config is loaded and hot-reloaded by the binary
  itself (`POST /admin/reload`, SIGHUP, the peers' `config.reload` event),
  the usage rollup aggregator runs in it, and `dataplane/tests/golden.rs`
  — the real binary against a fake upstream, every answer pinned in
  `golden_expected.json` — replaced the cross-implementation suites as the
  safety net. **Migration:** there is no path from a database the Python
  gateway created: it carries an `alembic_version` table and no
  `schema_version` row, so the binary refuses it — start from an empty
  database (the config's `tenancy` section seeds it; keys are minted again).
  What a client can see change: an admin body or query the request model
  rejects is a 422 carrying the usual error object (FastAPI's field list is
  gone); an unknown `/v1/…` path is a 404; a team's `allowed_models` entry
  naming an access group grants the group's members (it used to fail
  closed); the `plane` label is gone from `/metrics`; there are no 421
  answers any more.

### Removed

- **Shadow tests (alias traffic mirroring).** The alias `shadow` block, the
  background mirror, `GET /admin/api/stats/shadow`, the request browser's
  `include_shadow` filter, the `shadow` field on request-log and usage-export
  rows, and the SPA's *Shadow tests* page are gone. Migration `bf83af5c9b29`
  strips a stored `shadow` block from every alias record, so existing
  metadata keeps publishing; a YAML seed that still carries one is now
  rejected as an unknown field (delete the block). `usage_logs.shadow`
  stays: rows mirrored before the upgrade remain excluded from every
  aggregate, budget, request list and export.
- The Python implementation (`src/einfachllm`), `tests/`, `alembic/`,
  `pyproject.toml`/`uv.lock`, the `bench/` conformance and benchmark
  scripts and the Benchmark workflow, `docker/entrypoint.sh`, the
  `einfachllm-dataplane` binary name and the front-mode flags
  (`--gateway-url`, `--no-dataplane`, `EINFACHLLM_DATAPLANE_BIN`,
  `--log-level`), the `/internal/dataplane/snapshot` endpoint and the 421
  fail-closed gate.

### Fixed

- **Metering and limits review: settlement charges what was served, and a
  lost acknowledgement no longer double-counts a budget for good.** A
  stream that ended on an upstream error was settled as a success: it
  charged its completion estimate to every TPM bucket and consumed one of
  the model's `successful` ceiling. Only a relayed response settles now. A
  reported usage block of zeros was read as "nothing reported" and charged
  the estimate; embeddings and rerank were charged a completion ceiling
  they have no completion for. Key and team TPM were settled with the
  limits the request was admitted under, so a `tpm_limit` changed while
  the request was in flight reset the live bucket and forgave every
  reservation since; settlement reads the live key now. The provider scope
  of a named policy consumed the provider's RPM and reserved the prompt
  once per candidate, so an alias whose targets share a provider spent it
  twice; the verdict is memoized per provider, and an all-denied answer
  carries the shortest `Retry-After` rather than the last. A usage batch
  whose final commit the database could neither confirm nor deny was
  written off as stranded while its spend also stayed in the local delta,
  over-counting the budget until restart; such batches are re-asked about
  on later flushes and reconciled once the database answers.
  An infinite `tool_call_price` / `tool_prices` / `message_price` passed
  validation and, once held, released to NaN, which no comparison clears
  and which disabled the scope's budget on that pod; config validation
  refuses non-finite prices and the hold refuses non-finite amounts.
  Client attribution headers (`X-EinfachLLM-End-User` and friends) are
  capped at 256 characters before they land in usage rows. A streamed relay
  that failed right after content — an upstream `error` event, a dropped
  upstream connection — could lose the content before the failure: the
  server buffered it, saw the error on its very next poll and closed the
  connection unflushed, so whether a client got the deltas depended on
  whether the upstream frames were already waiting in the socket. The relay
  yields once before it fails, so what was translated is delivered first.

- **Routing review: the dispatch loop reads one snapshot, and health only
  learns from what a provider actually did.** Every `/v1` handler took its
  own config snapshot before the shared pipeline took another, so a reload
  landing in between policed one snapshot's targets with the other's retry,
  deadline and provider-policy settings; the pipeline's snapshot now travels
  with the request. A client that disconnected mid-stream was recorded as a
  provider *success* (resetting the failure count and closing a half-open
  trial on an answer nobody saw through); it now leaves the breaker as it
  was, as documented. A first attempt cut off by `request_deadline_seconds`
  before its own provider timeout was charged to that provider as a breaker
  failure; it is a deadline outcome now and hands a half-open trial back.
  Session affinity kept a pinned session on its target only until the
  health demotion moved a slow-but-serving provider to the back, migrating
  the conversation off its prompt cache and back again a minute later; the
  pinned leader is exempt from that demotion. The context-window demotion
  read only chat fields, so a `/v1/responses` request with a large `input`
  led with a target too small for it; it reads `input`, `instructions` and
  `max_output_tokens` too. `routing: cost` sorted a target priced on one
  side only as unpriced (last); it ranks by the side it names, as billing
  does. A peer cooldown of a size no `Duration` holds (a foreign writer on
  the Redis key) panicked the poll task for the pod's lifetime; peer values
  are adopted up to the pod's own cooldown ceiling. The error-ratio window
  spanned `window_seconds + 1` seconds. The shadow mirror holds its slot in
  the same guard as the live path. Config validation rejects empty model,
  provider, alias and target names (unreachable, since a body cannot name
  them), an alias sharing an access group's name (a team could never be
  granted it), and names the real reason when an alias targets an alias.

- **Provider slots are held by a guard.** A request abandoned mid-dispatch
  (client gone, panic) leaked its concurrency slot for good, and a leaked
  half-open trial kept that provider's breaker half-open until restart. Slots
  now release on drop; a terminal 4xx or a 429 hands a half-open trial back
  instead of consuming it. Retries stop at `request_deadline_secs` (they ran
  on past it, without backoff), one backoff sleep is at most 60 s, and the
  shadow mirror no longer counts a 4xx or 429 on the shadow target as a
  provider failure.
- **Guardrails fail closed on regex exhaustion.** A `patterns` entry that
  exhausted the backtracking budget on a request body was treated as no
  finding and the request went through unguarded; it is a 502 now, like an
  unreachable network guardrail. Guardrails also inspect
  `tool_calls[].function.arguments` and Responses `function_call_output`
  `output`, the text a conversation replays through tools.
- **A client's `max_tokens` counts for at most 1,048,576 tokens** when
  sizing the budget hold and the bill for a response that reported no usage;
  before, one request could pin an org's budget while in flight or bill an
  abandoned stream at billions of tokens.
- **`FORWARDED_ALLOW_IPS=*`** now means every peer, as documented; the
  loopback the launcher prepends had turned it into a literal. IPv4 peers on a
  listener bound to `::` match IPv4 allowlists and proxy entries. An
  `x-api-key` failure on `/v1/messages` is audited under the key's fingerprint.
- **Anthropic streams:** an `event: error` after the 200 fails the relay
  instead of ending it as a billed success; an event that never terminates is
  capped at 16 MiB. `/v1/messages` translates CRLF-framed upstream events.

- **Per-model rate-limit denials now match an alert rule.** The
  `EinfachllmRateLimit429Spike` rule matched `action=~"ratelimit.*"`, and the
  per-model ceiling emits `rate_limit.model` — with an underscore. PromQL
  anchors label regexes, so every `total` and `successful` model denial was
  invisible to alerting on both the Compose and the Helm deployment, while
  `/admin/api/stats/denials` counted them correctly the whole time. The rule
  now matches `rate_?limit[.].*`, which covers the scoped and named-policy
  denials and the per-model one without reaching unrelated surfaces, and the
  emission site names the two rule files that depend on the string.
- **The key detail view no longer calls a policy- or team-limited key
  unlimited.** Each limit row was decided from the key's own column alone, so
  a null there printed "unlimited" — for a key whose named policy, team or org
  was capping it all along. A fresh install with the team set to 120 rpm /
  60,000 tpm / €250 reported all three as unlimited on the very card an
  operator opens to check them. The view now reads
  `GET /admin/api/keys/{id}/effective-limits`, which already returned all of
  this, and lists every ceiling that applies with the scope it comes from;
  "unlimited" is left for the case where nothing bounds that dimension. An
  attached policy the running config no longer defines is called out rather
  than rendered as no limit — it enforces nothing. No arithmetic is invented:
  the scopes are conjunctive and their cost windows differ, so the smallest
  number is not "the" limit and is not presented as one.

- **A reload that orphans a policy reference now says so, on every path.**
  Deleting a `limit_policies:` entry while an `api_keys.limit_policy` or a
  team's `limit_policy` / `member_limit_policy` still names it left that key
  or team running with no policy at all — `PolicyCatalog::resolve` reads a
  dangling name as no policy, so the RPM, TPM and windowed cost ceilings
  simply stopped being enforced, with no denial, no error and no log. The
  loader validates YAML against YAML on every reload, but these references
  live in the database where it cannot see them. `POST /admin/reload` already
  reported them in its response body; SIGHUP and a peer's `config.reload`
  event — the paths a ConfigMap rollout actually uses — reported nothing. The
  check now runs on every reload path and warns on stderr, and a database it
  cannot read is reported as unreadable rather than as a clean bill. It still
  never fails a reload.

- **A negative token count from an upstream no longer refunds a budget.** The
  usage parser passed negative `prompt_tokens` / `completion_tokens` straight
  through, so a broken or hostile upstream could report a negative block and
  the request was metered at a negative cost. The lifetime spend counters
  ignore those (they add only positive costs), but the row still landed in
  `usage_logs`, and the windowed cost budgets sum that column over their
  window — one such response handed the key, its team and its org back budget
  that other requests had spent, for the rest of the window. Every count from
  an upstream is now floored at 0 (`cached_tokens` still clamped to the prompt
  total) on the Chat and the Responses paths alike, and the pricing floors
  again on its own, so no cost, `usage_logs` row or TPM settlement can be
  negative. The floor sits at `meter_usage`, the boundary every path funnels
  through — including the Anthropic and Bedrock streaming finalizer, which
  builds its counts from the translator's running counters and has no usage
  block to parse, and the estimate, whose completion ceiling is a number the
  client named. On the Anthropic and Bedrock translations, counts that floor
  to nothing are read as nothing reported and bill the estimate, the way a
  translated block of zeros already did on that protocol — buffered and
  streamed alike; an OpenAI block that is present is still a report, and bills
  zero. Pinned by the `chat-negative-usage`,
  `chat-negative-usage-anthropic-stream` and
  `chat-negative-usage-anthropic-buffered` goldens.

- **Priced MCP and A2A calls now hold their cost while in flight.** `/v1`
  reserves a request's cost from admission until its spend is registered, so
  concurrent requests see one another. MCP and A2A read the budget and then
  spent, with nothing in between, so every priced call arriving while another
  was in flight read the same pre-call spend and all of them passed — a slow
  upstream widened the window for as long as the call took. Both surfaces now
  take an exact reservation before dispatch (the price is known: the server's
  tool price, the agent's message price) and release it through
  `record_settling` once the spend is registered.

- **Rotating a key no longer resets its inline rate ceilings.** The
  named-policy ceilings already bucketed by the rotation chain, but the key's
  own `rate_limit`, `tpm_limit`, `mcp_rate_limit` and `a2a_rate_limit` bucketed
  by the key id — so a rotation started the successor against an empty bucket,
  and rotating in a loop made the per-minute ceiling whatever the holder
  wanted. During a grace window it was worse than a reset: both keys live,
  each with a full allowance, doubling the ceiling for the length of the
  window. All four inline ceilings now follow the chain, like the named
  policies beside them. Nothing needs migrating — buckets are minute-windowed
  and simply re-form under the chain's id.

- **A retried usage flush can no longer charge a budget twice.** The whole
  batch is one transaction, and a commit can succeed with its acknowledgement
  lost on the way back. The writer saw an error and retried, re-inserting
  every usage row and re-applying every spend delta — turning a network blip
  into a permanent over-charge. Each batch now writes a marker row inside its
  own transaction, keyed by a per-batch id: a redo of a batch that already
  landed collides on that key and the transaction aborts before anything is
  written, and the retry recognizes the marker and reports the success it
  actually was. Markers are pruned after an hour, far beyond the seconds a
  retry can span. Adds the `usage_flushes` table (migration `c4a2e8f60b13`).

- **A lost usage row no longer forgives the spend behind it.** A request's
  cost counts against its budget from the moment it is recorded until the
  flush makes it durable. Both loss paths then took the money back out: a
  full queue dropped the event and released its pending delta, and a flush
  that failed every retry fell through to the same release. The result was
  that a database under enough trouble to stall the writer handed out
  unmetered spend against a limited budget, for as long as the trouble
  lasted. The row is still droppable — it is chargeback detail, and the
  `dropped` counter reports it — but the pending delta now stays, so the
  budget keeps seeing requests it was supposed to bound. A new
  `einfachllm_stranded_spend` gauge reports how much cost is being carried
  with no row behind it. The retained spend lives for this process's
  lifetime; carrying it across a restart needs the durable settlement ledger.

- **An upstream that reports no usage no longer serves requests for free.**
  Every finalizer read the `usage` block inside an `if let Some(...)` with no
  else, so a response without one was delivered and then billed zero tokens
  and zero cost — on every budget, indistinguishable from a genuinely free
  call. All six now fall back to the request's own estimate (prompt at ~4
  characters/token, completion from the request's ceiling or
  `tpm_default_max_completion_tokens`) priced at the serving provider's rate,
  across buffered and streamed chat, Responses, the Messages protocol,
  embeddings, and a stream that broke or was abandoned. Requests that were
  never served still bill nothing.
- **A usage row says whether its figures were measured or estimated.** New
  `estimated` column on `usage_logs`, surfaced by the usage-log read and the
  chargeback export, so a synthesized figure is never mistaken for one the
  upstream reported. It records the fact only, never the content it was
  derived from, and is `null` on rows written before the column existed, since
  some of those are estimates too and nobody recorded which. This is the first
  migration on the Rust side; the baselines are untouched, as
  `docs/migrations.md` requires.
- **A settled request is covered from admission to spend without a gap.**
  Every terminal path released the budget hold and then registered the
  pending spend, leaving a window in which the request counted against
  neither, so a request arriving in it read a budget with the money missing.
  The reservation now outlives the registration.
- **A concurrent burst no longer passes one TPM allowance together.** Every
  TPM check verified the bucket and took nothing from it, leaving the tokens
  to land only after the response — so every request arriving in that window
  read the same pre-request level and a burst of *N* requests all passed a
  nearly exhausted limit. Admission now takes the request's prompt estimate
  out of the bucket, the way the lifetime budgets already reserve their
  worst-case cost, and settlement adds the rest. The total charged per request
  is unchanged; only the moment the prompt half lands has moved earlier.
  Admission is still soft, so a single request whose estimate dwarfs the limit
  is served against an idle bucket. The prompt is what gets reserved because
  debt is clamped at one capacity, which makes a larger reservation
  unrefundable.
- **A Redis that is down at boot no longer pins the limits per-replica for
  good.** The shared bucket store connected eagerly at startup and a failure
  there dropped it entirely: the limiters were built without the resilient
  wrapper, so nothing was left to probe and only a restart could restore
  cross-pod limits, however healthy Redis became a second later. The store is
  now built from the URL and connects on first use, so a server that is down
  at boot is the same case as one that goes away later, and the existing
  5-second probe reconnects it. Provider-cooldown sharing still binds at boot
  and still needs a restart; the log line and the docs now say so.
- **A Redis outage no longer swallows a request's token debt.** The shared
  bucket store discarded the result of its settlement script and the store
  trait could not report a failure at all, so a Redis outage that started
  after admission dropped that request's TPM debt and its per-model
  `successful` debit on the floor, and the resilient wrapper never even
  noticed the outage. Settlement now returns a result: a refusing primary
  latches the wrapper and the same debit batch is replayed once against the
  per-pod fallback, so the debt lands where the following admissions read it.
  Settlement stays fire-and-forget behind the delivered response.
- **A per-minute limit no longer admits two concurrent requests.** The
  per-pod bucket store verified an admission batch and consumed it under two
  separate locks, so two requests arriving together could both read the same
  last token and both be served. Verify and consume now run under one lock,
  which is what the Redis store's Lua script has always done. Every
  per-minute limit meters through this store: key and team RPM and TPM, the
  per-model `total` and `successful` ceilings, named and provider policies,
  and the MCP and A2A limits. All-or-nothing, denial order and the retry hint
  are unchanged.
- **Provider limit policies are checked per fallback candidate.** A
  provider over its named policy (RPM, TPM or windowed cost) is skipped and
  the router tries the next candidate of the alias; the local 429 comes only
  when every candidate is denied, as documented. TPM is settled against the
  provider that served the request, the cost verdict is computed once per
  provider per request, and a denial returns its concurrency slot and
  half-open breaker trial. A candidate denied locally followed by an upstream
  429 is still reported as upstream exhaustion. Pinned by the
  `chat-provider-rpm-*`, `embeddings-provider-cost-fallback` and
  `responses-provider-cost-denied` goldens.

### Security

- **Low-severity and operational hardening (security audit L-01 … L-10).** A
  round of defense-in-depth fixes, none of them a change to the happy path:

  - **Bedrock EU sovereignty check completed (L-01).** On a `region: eu`
    Bedrock provider, an `upstream_model` that is a non-EU cross-region
    inference profile is refused at config load for every form it can take —
    `us.`/`apac.`/`us-gov.`, `au.`/`jp.`/`ca.`, `global.`, an upper-case
    prefix (`US.` was a bypass) and a non-`eu-*` ARN, whose own region beats
    `aws_region`. An `eu-*` ARN is checked too: its `inference-profile/` id
    must not carry a non-EU prefix (`…:eu-central-1:…/global.…` routes
    worldwide), and an `application-inference-profile` ARN is refused, since
    its routing cannot be read at load. `eu.` profiles, bare foundation-model
    ids and EU foundation-model ARNs still load.
  - **SSO logout redirect target validated (L-02).** A discovery document's
    `end_session_endpoint` is used only when it is `https`, or `http` when
    the configured issuer is itself `http`; anything else (`javascript:`, a
    scheme-relative or relative value, cleartext behind an https issuer) is
    dropped and the logout clears the local session without the IdP hop.
  - **Delegation cache invalidated on membership loss (L-03).** An SSO login
    that drops a team, and a SCIM group membership removal, now clear the
    local key cache, so a `dg:` delegation entry cannot outlive the
    membership that justified it until `key_cache_ttl_seconds`.
  - **IPv4-mapped IPv6 canonicalized (L-04).** `::ffff:a.b.c.d` and `a.b.c.d`
    are one address for the trusted-proxy set, `ip_allowed` and the login
    throttle's per-IP bucket, and `::1` joins `127.0.0.1` in the loopback
    peers `serve`/`gateway` always trust.
  - **SIEM and alert header injection closed (L-05).** A syslog `app_name`
    may not contain spaces, CR or LF (it is one RFC 5424 header field), the
    frame builder sanitizes it again, and an alert email subject drops control
    characters from the value it interpolates.
  - **`?`-rewriter is literal-aware; audit filters are bound (L-06).**
    Postgres placeholder rewriting no longer rewrites a `?` inside a string
    literal, a double-quoted identifier or a `--`/`/* */` comment (and an
    apostrophe in a comment no longer opens a literal), and every client-supplied audit filter value (`actor`,
    `action`, `target`, team visibility) travels as a bound parameter instead
    of an interpolated literal.
  - **MCP and A2A detail hardening (L-07).** OAuth `expires_in` is clamped
    (an absurd value can no longer overflow a duration), a user id equal to
    the internal `<deployment>` MCP sentinel is refused, an A2A agent card no
    longer reflects the client's `Host` header (it uses
    `a2a_public_base_url`, else a fixed loopback base), a Vertex service
    account's `token_uri` must be an allowed `http(s)` endpoint, and
    `azure_tenant_id` may not contain `..`, be a lone `.`, or start or end
    with a dot.
  - **Bootstrap file modes and the `serve` banner (L-08).** An existing data
    directory's master-key file, config and SQLite database (with its `-wal`
    and `-shm` files, and with URL options such as `?mode=rwc` stripped from
    the path) are tightened to `0600` when read or opened. A config or
    database the process cannot chmod (a read-only mount, another owner) is
    warned about on stderr and does not stop `serve`. `serve` no longer prints the master key to
    stdout — it prints the path. The API key is still printed once, on the
    run that mints it: it is stored hashed and can never be read back.
  - **Docs CSP tightened (L-09).** The VitePress site shares the admin origin,
    so its Content-Security-Policy now sets `connect-src 'none'` (the SPA
    keeps `'self'`, which it needs for the API): a script injected into a
    docs page cannot call `/admin/api` with the session cookie or read the
    Playground key out of `sessionStorage`.
  - **Miscellaneous (L-10).** A non-2xx upstream body on
    `/v1/messages/count_tokens` is rewrapped in the gateway's own detail
    instead of relayed verbatim; the upstream `model` in a mismatch warning
    and its audit target is capped at 64 characters; a refused
    `POST /admin/users/{id}/password` writes a denial audit row; every
    `Cookie` header is read (HTTP/2 may split them), by the admin session
    and the MCP OAuth state cookie alike; MCP OAuth callback pages
    carry the admin CSP; a disabled user cannot advance a passkey's sign
    counter and a cross-origin `clientDataJSON` is refused; the legacy
    plaintext MCP-token fallback applies only to values that are not `enc:`
    shaped; `deploy/k8s-bootstrap` verifies the SHA-256 of the kubectl, helm
    and k3d binaries it installs (their versions, kubectl's included, are
    pinned and no longer overridable from the environment) and passes
    secrets over stdin instead of argv.

- **A placeholder `EINFACHLLM_MASTER_KEY` is refused at startup.** The master
  key authenticates the whole admin surface and is the root of the credential
  encryption, so a key shorter than 32 characters or with fewer than 8
  distinct characters (`secret`, `token`, `changeme`, a truncated paste) now
  stops `serve`, `gateway` and the bare server form with an error and a
  suggested generation command. **Action:** existing deployments that set a
  short placeholder must supply a real key; one generated by `serve`
  (`token_urlsafe(32)`) and the `docs/secrets.md` recommendation already
  pass. The Helm chart refuses to render a `secrets.masterKey` that breaks
  the same rules, so an install fails instead of crash-looping, and the
  Compose examples no longer fall back to a placeholder (`secret`,
  `change-me`): `EINFACHLLM_MASTER_KEY` must be set. Changing the key
  afterwards still invalidates the `enc:` credentials bound to it, as
  documented.

- **`GET /metrics` requires the scrape token by default.** The Prometheus pull
  endpoint was deliberately unauthenticated, on the reasoning that scrapers
  send no auth header and the series carry no content or key material — but
  they do carry per-team spend, model names and error rates, and an ingress
  rule is the only thing that was keeping them internal. The endpoint now
  answers `401` unless the request carries
  `Authorization: Bearer <observability.exporters.prometheus.token>`, and
  fails closed with `503` when the exporter is enabled with no token
  configured. **Action:** set `token` (a `${...}` secret ref) and give the
  scrape job `authorization: { credentials: <token> }`; a deployment whose
  scraper cannot send a header sets the new
  `observability.exporters.prometheus.require_auth: false` to keep the old
  behaviour, and keeps the endpoint network-gated. A *disabled* exporter now
  answers `404` as documented, rather than serving the registry to anyone who
  asks: the route was registered unconditionally and never read `enabled`.
  The gate is read off the boot snapshot, since `observability` is a
  restart-only section — a reload cannot rotate the token or reopen the
  endpoint before the restart it reports as pending. The shipped config sets
  `require_auth: false` explicitly, so the bundled compose stack keeps
  scraping over its own network.

- **Deleting a user now takes their login credentials with them.** The delete
  removed the `users` row, their memberships and their keys, but left the
  `admin_credentials` row (password hash, TOTP secret and its replay counter)
  and every `webauthn_credentials` row in place. A tenancy id is
  operator-chosen and reusable — that is why a key delete writes a
  `deleted_entities` tombstone rather than assuming ids are unique over time —
  and both login paths resolve a credential by user id alone
  (`_login_password`, `webauthn_login`). So recreating a deleted id, which
  offboarding-then-rehiring or a simple naming convention makes ordinary, handed
  the new person's account to whoever held the old one's password or passkey.
  Both credential rows are now deleted in the same transaction as the user.
  **Action:** an operator who has deleted users on an earlier version should
  check for orphans —
  `SELECT user_id FROM admin_credentials WHERE user_id NOT IN (SELECT id FROM
  users)` and the same for `webauthn_credentials` — and delete them.

- **A per-team role no longer confers gateway-wide authority.** A user holding
  `users:write` at `team` scope (`team_admin`) could patch their own membership
  to `role: admin` and, in the next request, read and write the config YAML,
  create organizations and trigger a reload — all 403 a moment earlier. Config
  write is enough to point a model at an attacker-controlled `base_url`, so
  this was full compromise of the gateway from a team-scoped role. Two defects
  made it possible and both are closed: `compile_team_grants` collapsed an
  `all`-scoped grant to `team` instead of dropping it (and `require_permission`
  checks only that a permission is *held*, so permissions no endpoint filters
  by team were enforced gateway-wide however narrowly they were granted), and
  the membership endpoints let a team-scoped caller assign any role, including
  one they do not hold. Permissions that are not team-enforceable are now
  dropped on the resolution path — which also neutralises membership rows
  already stored — and rejected at authoring time with an explanation.
  `catalog:read` and `playground:use` stay assignable per team: global,
  read-only, no tenant data. The ceiling applies to **every** caller, with no
  exemption for an `all`-scoped `users:write` grant: the master key and an
  `admin` hold every permission and pass it on their own merit, but a scoped
  operator token may carry `users:write` while being denied `keys:write` and
  `tenancy:write` — exempting it would have let it assign `team_admin` to a
  service user it controls and reach the denied permission through that user's
  credential. The ceiling covers what a membership *confers*, not just an
  explicit override role: a membership with `role: null` means the target's
  base role applies in that team, so adding a user whose base role is
  `team_admin` hands them `keys:write` there with no override to inspect.
  **Action:** a `tenancy.yaml` seed or SSO group
  mapping that assigns `admin` (or any role carrying `config:write`,
  `reload:write`, `tenancy:write` or `providers:read`) as a *per-team* role now
  fails config load; assign it as the user's base role instead.

### Added

- **Config editing is off in a cluster, and guarded against concurrent edits
  everywhere else.** Two deployments want opposite things from the new forms. A
  small team running Compose or `einfachllm serve` wants them; a GitOps shop
  must not have them, because the config there is a ConfigMap rendered out of
  Git and a saved change is reverted by the next sync — the operator sees
  "saved", then watches it disappear. The mount was already read-only, but only
  as long as whoever wrote the manifests kept it that way, so this is now a
  deliberate switch: `EINFACHLLM_CONFIG_EDITOR`, defaulting to off inside a pod
  (detected via `KUBERNETES_SERVICE_HOST`) and set to `"off"` by the Helm chart.
  The pages say *why* they are read-only — turned off, in a cluster, or a
  read-only directory — instead of greying out with no explanation.

  Where editing is on, every config write may now carry the revision it was
  based on: a content hash the GET returns and the UI sends back, compared
  against the file *inside* the config lock. Two people editing at once no
  longer means one of them loses their work silently — the second gets a 409
  telling them to reload. It catches an edit from another pod, from `einfachllm
  admin config-set`, or from someone with an editor on the node, not just a
  second browser tab. The field is optional, so existing scripts keep working;
  the entry and settings forms were already safe against each other, since each
  splices into the file as it is at that moment.

- **A Settings page for the handful of values you actually change.** Currency,
  the routing timeouts, retries and circuit-breaker numbers, the upstream model
  check, the secure-session-cookie switch and the maximum key lifetime — as a
  form, with each field showing its YAML path, whether the default is currently
  in force, and whether changing it needs the master key. `GET`/`PATCH
  /admin/api/config/values` back it, writing the value into its own line and
  leaving the rest of the file, comments included, alone.

  Curated on purpose, not generated: the ~50 remaining settings are documented
  in Python comments a form cannot read, and every label needs an English *and*
  a German string or the build fails. SSO, SCIM, roles, guardrails, exporters
  and spend policies stay raw YAML on the Config page, where a GitOps
  deployment expects them. Every value offered here hot-reloads — a test asserts
  none of them is one of the restart-only settings — so "applied" is true rather
  than optimistic, and a second test asserts every path exists in the config
  layout so the hand-written list cannot drift.

- **Providers, models and aliases are editable as forms, not YAML.** Add, edit
  and remove, all three, for all three. The
  Providers page was a read-only table, so adding a provider meant hand-writing
  YAML on the Config page — the one thing a single developer running the gateway
  on their own machine has no appetite for. It now has add, edit and remove,
  with a one-click start from the built-in EU provider catalog that fills in
  everything but the environment variable holding the key.

  Models and aliases had an add-only form that wrote three fields; it now edits
  and removes too, and carries the prices, context length and capabilities that
  were missing — the numbers that drive spend, budgets and cost reports, which
  a model added through the UI silently did without. The form no longer builds
  YAML in the browser: appending after a section header is easy in a string,
  finding an existing entry's exact line range is not, and that logic belongs
  where there are tests rather than in untested TypeScript rewriting the user's
  config file.

  Behind it, `POST`/`PATCH`/`DELETE /admin/api/config/items/{providers|models|aliases}`
  take an entry as JSON and splice it into the config file's text, leaving
  every other entry and every comment outside the edited entry byte for byte
  alone — in a seeded
  config those comments are the user's documentation, and regenerating the
  document from parsed YAML would delete all of it. Line surgery can go wrong in
  ways that still parse, so each edit states the parsed document it means to
  produce and re-parses its own output to confirm it; a mismatch refuses instead
  of writing. That check cannot see comments, though — they are not in a parsed
  document — so an entry carrying comments between its own fields is refused
  outright rather than silently rewritten without them, as are sections written
  in flow style.

  An update **merges** rather than replaces, one level deep, and clearing a field
  is an explicit `remove`. A form renders a subset of the schema — a model also
  carries `access_groups`, `limit_policy`, `parameter_override`; a provider
  carries per-provider timeouts and the `aws_*` credentials; an alias carries
  `shadow` and `policy.session_affinity` — and replacing the whole entry deleted
  every one of them on an unrelated edit. Dropping `access_groups` turns a gated
  model into one any key can reach, so this is merge-by-default. Settings work
  the same way: an emptied field is a `reset` that deletes the key so the schema
  default applies, not a `null`, which is a value for the nullable settings and a
  validation error for the rest. Entry keys are matched as a path, so a model
  named `vendor/model` is addressable.

  Nothing new became writable: only `routing` list sections are addressable, and
  the result goes through the same authorization, dry-run and atomic write as a
  raw save — tenancy stays the database's, `access` and `governance` stay closed
  to a scoped operator token, a read-only config directory still answers 409,
  and a config that would not load never reaches disk. Saving applies in the
  same action, because a config that is live but not on disk silently reverts on
  the next restart. Everything outside those sections — SSO, SCIM, custom roles,
  guardrails, exporters, limit policies — stays raw YAML on the Config page.

- **The Performance page drills into one model or provider.** Picking a model
  (from the new selectors, or by clicking a row) rescopes the page to that
  model's traffic: a detail block with every number the aggregate has —
  requests, req/s, avg latency, p50/p95/p99, TTFT, errors and the 4xx/5xx split
  — over the per-provider breakdown for that model, which answers which backend
  is the slow one. Picking a provider does the mirror image. Backed by new
  optional `model` / `provider` filters on `GET /admin/api/stats/performance`;
  both are group labels only — the team scope still comes from the
  authenticated principal.

- **`einfachllm serve` ends its first run at a request you can make.** It now
  mints one API key — the seeded tenancy implies exactly one team and user —
  and prints it with a ready-to-paste `curl` naming a model the config actually
  defines. Before, a first run printed only the master key, which administers
  the gateway and never calls `/v1`, so the documented next step was minting a
  key in an admin UI that a source checkout does not build. The key is minted
  only into a database with no keys yet (the same first-run test the setup
  wizard uses), so pointing `DATABASE_URL` at an existing deployment mints
  nothing; the secret is stored hashed and shown once, like every other key.

- **A machine with no local model runtime gets a provider that can answer.**
  When nothing responds on the Ollama endpoint and `MISTRAL_API_KEY` is in the
  environment, the seed writes a Mistral provider (EU) and one model instead of
  an Ollama template nothing can serve. A key for a non-EU provider is
  deliberately ignored: the seeded organization sets `allow_non_eu: false`, so
  seeding one would build a config whose every request is refused. With neither
  available the seed is unchanged, and `serve` now says so in its banner —
  which endpoint went unanswered, and the two commands that fix it — instead of
  leaving a gateway that advertises a model and fails every request to it.

- **`GET /v1/models/{model}`** — the OpenAI `models.retrieve` endpoint, which
  SDKs and tools (Open WebUI, LangChain, Continue) call to validate a model
  before the first request and which previously 404'd. It answers only for
  names `GET /v1/models` would list for the key, so a configured-but-forbidden
  name is indistinguishable from an unknown one. Model ids containing slashes
  work unescaped.

- **Upstream connection-pool settings** `upstream_max_connections` (default
  1000), `upstream_max_keepalive_connections` (100) and
  `upstream_keepalive_expiry_seconds` (30) size the shared HTTP client the
  gateway speaks to providers (and guardrail/MCP/A2A upstreams) with. The
  previous httpx defaults (100 connections, 20 keepalive, 5 s idle expiry) are
  sized for a scripting client, not a gateway: a streaming completion holds its
  connection for the whole generation, so 100 was a hard ceiling on concurrent
  upstream requests per pod — request 101 waited on the pool — and the 5 s idle
  expiry paid a fresh TCP+TLS handshake to the provider after every lull.
  Restart-only, like the client itself. See `docs/configuration.md`.

- **`einfachllm serve`** — a console entry point that runs the gateway as a
  local app for a single user or a small team: `uv tool install einfachllm &&
  einfachllm serve` needs no Docker, no Postgres and no hand-written YAML. The
  first run creates a per-user data directory (`EINFACHLLM_HOME`, else the OS
  convention), seeds one `einfachllm.yaml`, generates a master key into a 0600
  file, runs the Alembic migrations against a local SQLite database and opens
  the admin UI on `127.0.0.1`. A running Ollama is probed once while seeding, so
  its installed models land in `routing.models`. Existing files are never rewritten, and an
  explicit `EINFACHLLM_CONFIG_DIR` / `DATABASE_URL` / `EINFACHLLM_MASTER_KEY`
  still wins — the same command runs against an existing deployment. Wheels
  now carry the admin SPA and the migration scripts so an installed gateway
  can migrate and serve the UI on its own. See the README.
- **Amazon Bedrock provider** (`protocol: bedrock`). Claude models on Bedrock
  Runtime, including Frankfurt (`eu-central-1`), are now a native target for
  `/v1/chat/completions` and the `/v1/messages` ingress — streaming and
  buffered, with tool calling and prompt-cache accounting. Bedrock carries the
  same Anthropic Messages payloads, so only the AWS envelope is new: SigV4
  signing (stdlib, no boto3 in the request path), the model id in the URL, and
  event-stream framing for streaming responses. Credentials are the new
  `aws_region` / `aws_access_key_id` / `aws_secret_access_key` /
  `aws_session_token` provider fields (`${...}` references, like every other
  secret); the AWS credential chain is not consulted. Two sovereignty rules are
  enforced at config load: a `region: eu` Bedrock provider must sign for an
  `eu-*` region, and its models may not be `us.`/`apac.` cross-region inference
  profiles. Bedrock's own invocation metrics back up token metering where a
  model stops emitting Anthropic `usage` blocks. See `docs/configuration.md`,
  which also covers pricing Bedrock model ids — they differ from the Anthropic
  API names, and an unpriced model silently costs 0.
- Provider health: a new `not_probeable` status for providers with no
  credential-free endpoint (Bedrock), instead of reporting a healthy provider
  as permanently in `error`.
- **`GET /admin/api/orgs`, `/orgs/{id}`, `/teams/{id}`, `/users/{id}`**: the
  tenancy read surface was missing single-object and (for orgs) any lookup at
  all, so nothing could refresh, import, or detect drift on that state.
  `TeamOut` also gained the eight fields (`rpm_limit`, `tpm_limit`,
  `mcp_rpm_limit`, `limit_policy`, `guardrail_policy`, `allowed_models`,
  `member_budget`, `member_budget_period`) that were writable but unreadable.
- **`PATCH /admin/keys/{id}`** now covers `name`, the model/MCP/A2A
  allowlists, `ip_allowlist`, `audit_content`, `risk_class`, `use_case` and
  `expires_at` — previously only 5 of 18 key fields were patchable, so
  changing anything else meant minting a new secret.
- **`ectl.py tenancy-sync --file desired.yaml`**: reconciles live
  orgs/teams/users/memberships against a file in the shape of
  `config/tenancy.yaml` — creates and updates, never deletes. The Helm chart
  can run it as a `post-install,post-upgrade` hook Job
  (`tenancySync.enabled`/`tenancySync.desiredState`), so tenancy managed in
  Git actually reaches Postgres under ArgoCD instead of being silently
  ignored past the first boot.
- **`cache_control` passthrough** (Anthropic prompt caching): caching markers
  on system blocks, content parts and tool definitions survive the
  translation to Anthropic-protocol upstreams — from both the OpenAI-dialect
  ingress and `/v1/messages` (double translation) — and are stripped from
  OpenAI-protocol dispatch, where a strict upstream may reject the unknown
  key. Previously the markers were silently dropped, forfeiting the
  cached-input discount the `cache_ratio` metering and `session_affinity`
  exist to exploit.
- **`parameter_drop`** on model entries: client params removed before
  dispatch (e.g. `[logit_bias, reasoning_effort]`) for upstreams that reject
  parameters they do not know — a 400 there is terminal, with no fallback.
  Applied before `parameter_override`; reserved keys are rejected at load.

- The OpenAI→Anthropic translation now carries image content (`image_url`
  parts become Anthropic `image` blocks, data URLs and plain URLs alike),
  `tool_choice: "none"`, and `parallel_tool_calls: false`
  (→ `disable_parallel_tool_use`). Previously images and these tool controls
  were silently dropped on `protocol: anthropic` targets.
- Streamed requests to Anthropic-protocol targets honor
  `stream_options.include_usage`: the final OpenAI usage chunk is synthesized
  from the translated stream (Anthropic reports usage natively but has no such
  chunk). `/v1/messages` streaming now reports real `input_tokens`/
  `output_tokens` in the closing `message_delta` instead of zeros.
- The `upstream_model_check` warning now also covers Anthropic-protocol
  targets (response `model` / `message_start`), not just OpenAI ones.
- **`GET /admin/api/stats/top/sessions`** and a matching **Top sessions**
  dashboard table: usage grouped by the `X-EinfachLLM-Session` attribution
  header, so a single agent run (an opencode/Kilo Code task, one conversation)
  can be costed on its own. The header was already recorded per request and
  exported in the usage CSV, but nothing aggregated it — pricing one task meant
  minting a throwaway API key or summing the export by hand.
- **`GET /admin/api/usage/sessions`** and a **By session** table on the
  self-service usage page: the same per-session breakdown for end users, scoped
  to their own keys by the existing `costs:read` grant. Previously an enduser
  could reach their own per-session numbers only as raw rows in the CSV export.

### Fixed

- **Deleting a team or a user works on Postgres.** Both endpoints keep the
  entity's `api_keys` rows on purpose — they are billing and audit records, and
  a `deleted_entities` tombstone records what the id meant — and then delete
  the parent row. The key rows carried foreign keys to `teams` and `users`,
  which Postgres enforces, so `DELETE /admin/api/teams/{id}` and
  `DELETE /admin/api/users/{id}` raised an IntegrityError and answered 500 for
  any entity that had ever been issued a key; `?cascade=true` did not help,
  because revoking a key does not remove its row. It looked correct in
  development and in the test suite only because both run on SQLite, which does
  not enforce foreign keys unless the connection asks it to. The two
  constraints are dropped (migration `a9c4e7b2d1f3`), matching `usage_logs`,
  `inference_audit` and `tool_call_logs`, which already carry none for the same
  reason: the billing record outlives the org chart. Tenancy is still validated
  at mint time, against the rows. The suite now runs these deletes with SQLite's
  enforcement switched on, so the gap that hid this is closed.

- **The bundled `config/einfachllm.yaml` boots again without HashiCorp Vault.**
  Every provider in it referenced `${vault:secret/data/einfachllm/gateway#…}`,
  so the two commands the README documents for a local run — `docker compose up
  --build` and `uvicorn einfachllm.main:app` — both aborted at startup: without
  the `[vault]` extra with `the vault secret backend requires hvac`, and with it
  (the image ships it) with `could not resolve a 'vault' secret reference`,
  because the base compose file runs no Vault. The references are plain
  `${ENV_VAR}` again, which is what `docker-compose.vault.yml`'s own header
  already described as the default, and `docker-compose.yml` passes each
  variable through with a placeholder default so a smoke test needs none of
  them set. Sourcing any of them from Vault is unchanged — point the reference
  at `${vault:…}` (docs/secrets.md); the master key still comes from Vault
  under that overlay.

- **A `fallback: false` alias no longer fails a request it could have served.**
  The per-key/per-org sovereignty ceiling was applied *after* the router had
  already narrowed such an alias to its single target, so whenever that target
  was the non-EU one the request was refused — even though the alias held an
  EU target the caller was allowed to use. Under `weighted` (or `least_busy`,
  `latency`, session affinity) this failed intermittently for the same alias
  and key. The ceiling is now part of routing eligibility, applied alongside
  the alias's own `policy.allow_non_eu` before the strategy picks, so a
  no-fallback alias selects from what the caller may actually use. An alias
  with no permitted target still returns `403 region_blocked` as before.

- **`GET /v1/models` no longer lists models the key cannot reach.** The listing
  applied the team's model grant and the key's allowlist but not the
  sovereignty ceiling, so a key that may not egress outside the EU was offered
  models whose every target is an `other`-region provider — turning a policy
  decision into a 403 the caller had to go find in the logs. An alias with
  `fallback: true` keeps its place as long as one EU or local target remains;
  one with `fallback: false` serves exactly its leader, so only that target
  counts wherever config alone decides which it is (`priority`, `round_robin`,
  `cost`). The check now runs for unrestricted keys too: an alias whose own
  `policy.allow_non_eu` is false while every target is non-EU is refused for
  everyone, and listing it advertised a model no key could call.

- **OpenAI-compatible upstream requests carry a `Content-Length` again.** The
  request body is buffered in full before dispatch, but was handed to httpx as
  a one-shot async iterator, which frames it as `Transfer-Encoding: chunked`.
  The Anthropic and Bedrock adapters already sent bytes; only the OpenAI path —
  the one that carries local providers — was chunked, which strict and
  HTTP/1.0-era OpenAI-compatible servers reject.

- **Cross-pod cache invalidation can no longer be dropped silently.** The
  LISTEN/NOTIFY dispatcher scheduled coroutine handlers with a bare
  `asyncio.create_task`; the event loop only weak-references tasks, so an
  unreferenced one can be collected before it runs. The two async handlers are
  `tenancy.changed` (refresh the snapshot, clear every cached principal) and
  `config.reload`, so a dropped dispatch left a peer pod serving the grants a
  role demotion had just removed. Failures inside those handlers were also
  never logged — the `try/except` covered only scheduling — so a peer pod that
  failed to refresh went on serving stale entitlements with no signal.

- **`einfachllm_sink_dropped_total` now counts events a sink lost, not just
  events it refused.** A flush that exhausted its DB retries dropped the batch
  with nothing but a log line, and a shutdown drain that timed out was equally
  uncounted — so a database outage lost compliance events while the drop metric
  read zero. Every queue-backed sink reports (usage writer, audit log,
  inference-content audit, SIEM forwarder, Langfuse exporter), the shutdown
  path counts the in-flight batch as well as the queued items (excluding the
  stop sentinel, which is not an event), and the batcher itself counts any
  batch whose flush raises.

- **The SIEM feed carries `team_id` and `request_id`.** Both are on the
  `audit_logs` row and both were dropped from the mirror, so a security team
  could neither scope a rule to one tenant nor pivot from an event to the
  gateway request that produced it. Content-free, like the rest of the feed;
  sent as RFC 5424 SD-PARAMs (omitted when absent) and as JSON fields.

- **Every `einfachllm admin` subcommand appears in `--help`.** argparse omits a
  subparser from the listing when it has no `help=`; eight were invisible that
  way, `mint` among them, so a first-time operator could not discover how to
  create a key.

- **A Bedrock stream that fails mid-answer is no longer delivered as a success.**
  Bedrock raises throttling and model errors *inside* a 200 response, as an
  event-stream exception frame. Those frames were skipped, so the client got a
  truncated answer that looked complete, the request was metered as `success`,
  and the provider stayed "healthy" in the circuit breaker. The frame headers are
  now parsed: an exception, a checksum mismatch, or a body that ends mid-frame
  breaks the response like any other mid-body failure — metered as an error,
  counted against provider health, and no `[DONE]` sent. Both event-stream
  checksums are verified, so a corrupt frame cannot silently desync the ones
  after it.
- **`GET /admin/api/teams` 500** on databases upgraded through `e1d07b56fa71`:
  that migration added `teams.allowed_models` as nullable with no default, and
  a non-empty DB ignores `tenancy.yaml`, so team rows predating it kept
  `NULL` where the model and `TeamOut` require a list — the admin Teams view
  failed to load. Migration `a7d2ad5df10e` backfills those rows to `[]` and
  makes the column `NOT NULL` with a `'[]'` server default; the read path
  tolerates a legacy `NULL` as unrestricted.
- `max_completion_tokens` (the current OpenAI name; `max_tokens` is
  deprecated) is honored on Anthropic-protocol targets — previously the
  response was silently capped at the 1024-token default — and counted by the
  TPM estimate and context-window-aware routing.
- Anthropic `cache_creation_input_tokens` (prompt-cache writes) are metered:
  folded into `prompt_tokens`/`tokens_in` at the input price. Previously
  cache writes were not counted at all, under-recording spend exactly on
  cache-heavy agent traffic.
- Explicit JSON `null`s for `temperature`, `top_p` and `stop` are omitted
  from the Anthropic body instead of forwarded (Anthropic 400s on them);
  non-string `stop` entries are filtered.
- SSE streams using CRLF line endings no longer stall the Anthropic stream
  translation or silently disable the usage-metering tap.
- `/v1/messages` error responses keep the pipeline's `Retry-After` hint and
  `x-request-id` correlation header.

- **Streaming billing bypass**: `stream_options.include_usage` is now forced on
  every streamed OpenAI-protocol dispatch. Previously a client-supplied
  `stream_options` (`{}` or `include_usage: false`) suppressed the upstream
  usage chunk and the request settled at cost 0 against key/team/org budgets.
  The forced usage-only chunk is stripped from the client's stream unless the
  client asked for it, so client-visible output is unchanged either way.
- An Anthropic-protocol 2xx whose body breaks mid-read (or arrives as
  non-JSON) is now a transient provider failure: the circuit breaker records a
  failure instead of a success, and the request falls back to the next alias
  target instead of surfacing an unhandled 500.
- A `/v1/responses` stream that dies mid-body is now recorded as an error
  outcome (`upstream_broken_stream`), matching the chat relay, so truncated
  responses appear in error rates.
- Shadow mirroring honors the sovereignty ceiling: a shadow target on a
  non-EU provider is skipped unless the key **and** its org **and** the
  alias's policy allow non-EU egress — a mirror carries the real prompt, so
  it is bound by the same egress policy as the served request.
- The config editor's dry-run validation now includes `mcp.yaml`, `a2a.yaml`
  and `tenancy.yaml`: previously an edit that deleted a `limit_policy` (or
  custom role) one of them still referenced saved "green" and crashed the
  next reload — and the next pod restart — at `load_config`.
- `settings.model_rate_limits` keys are validated against configured
  model/alias names at load. The shipped config limited `gemma`, which named
  no configured model, so the limit never applied; it now keys the two real
  gemma models.
- Shipped config cleanups: the `eu-only` example alias actually forbids
  non-EU egress now (`allow_non_eu: false`); the local models' prices in
  `pricing.json` moved from the billing fields to
  `reference_input_price`/`reference_output_price` (local models are
  legitimately free — billing them burned real budgets, broke
  `routing: cost` and left the local-savings estimate inert); private dev
  endpoints replaced with neutral hostnames.

### Changed

- **One `config/einfachllm.yaml` replaces the six split config files.** The
  document is grouped into seven sections by the question each answers —
  `runtime`, `routing`, `governance`, `access`, `observability`, `upstreams`,
  `tenancy` — instead of `providers.yaml` / `models.yaml` / `tenancy.yaml` /
  `settings.yaml` / `mcp.yaml` / `a2a.yaml`, whose `settings.yaml` had grown into
  ~50 unrelated flat keys. Field names inside `providers`, `models`, `aliases`
  and `tenancy` are unchanged; the flat settings keys moved (`end_user_header` →
  `runtime.headers.end_user`, `circuit_breaker_failures` →
  `routing.resilience.circuit_breaker.failures`, and so on —
  `src/einfachllm/config/layout.py` is the complete map).

  **Migration.** The split format is still read when `einfachllm.yaml` is absent,
  so existing deployments keep working untouched. To move:
  `einfachllm admin config-merge --dir config` writes the merged document (a YAML
  dump cannot carry comments — re-add yours), then delete the split files. Having
  both in one directory is refused at startup rather than merged: a split file
  next to the single file would be edited and never read.

  The config editor's per-file write rules became per-section rules over the same
  boundaries: the `tenancy` section is never writable (the DB owns tenancy), and `access` / `governance` — which carry `custom_roles`, the login
  switches and the spend policies — stay closed to scoped operator tokens. A save is compared semantically, so reformatting or re-commenting a
  protected section is still allowed.

- **The shipped `config/einfachllm.yaml` is an example again, not a
  deployment.** It carried one contributor's real setup — private hostnames, a
  personal provider mix, that
  org's name and teams, and nine models whose prices were vendored for those
  accounts. None of it was reachable, adaptable or even meaningful for anyone
  else, and it is what the Docker image bakes in and `docker compose` mounts.
  It now carries one provider per region — local Ollama, Mistral (EU), OpenAI
  (non-EU) — four models across them, and two aliases: `chat` (local first, EU
  cloud on failure) and `eu-only`. The tenancy seeds org `acme` with teams
  `platform` / `research` / `usecase` and one service user, which is what the
  README's own mint command and the Postman collection already assumed. Model
  prices are marked in the file as illustrative placeholders: they are wired
  into budgets, cost reports and the `cost` strategy, and nothing validates
  them against a provider's real rates.

- **`einfachllm serve` seeds that same one file.** A first run wrote the four
  split files, so a local install started life in the superseded format —
  matching no line of docs/configuration.md and needing `config-merge` before
  the documentation applied to it. It now writes one grouped `einfachllm.yaml`.
  Existing local installs are untouched: a directory that already holds a split
  file is left exactly as it is, since seeding the single file beside it is the
  one combination the loader refuses to start on.

- **`budget_spend_cache_ttl_seconds` defaults to `5` (was `0`).** The
  pre-request budget check no longer reads Postgres on every request for a
  budgeted key; the key/team/org spend row is cached in-process for the TTL.
  Budgets are soft already, and back-to-back / concurrent requests are still
  gated immediately by the in-memory unflushed delta and the in-flight holds;
  a usage-writer flush invalidates the flushed key/team/org scopes' cached
  reads, so cost this pod persisted is never hidden behind a cache — the TTL
  only bounds how stale spend flushed by *other pods* may be. Set it to `0`
  to restore the fresh read per request.
- Request bodies on `/v1/*` ingress are buffered into a `bytearray` instead of
  growing a `bytes` object per chunk, which re-copied the whole buffer each
  time — ~0.5 s of pure copying for a 10 MiB large-context request body is now
  ~15 ms.

- **The admin CLI ships inside the package as `einfachllm admin`.** `ectl.py`
  lived next to the package (`tools/ectl.py`) and had to be copied wherever it
  ran — into the Docker image, out of a repo checkout. It is now
  `einfachllm.admin_cli`, hanging off the existing console script: same
  actions, same flags, same environment variables, but available from
  `uv tool install einfachllm`, inside the image and via `kubectl exec`. Two of
  its commands (`config-validate`, `tenancy-sync`) import `einfachllm.config`
  to reuse the schema the server enforces; inside the package they can no
  longer drift from it, and `mypy` covers the code for the first time. The Helm
  tenancy-sync Job calls the console script instead of `python /app/ectl.py`.
  **Migration:** replace `python tools/ectl.py <action>` (or `python
  /app/ectl.py <action>`) with `einfachllm admin <action>` in scripts and CI.

- **Model prices moved from `pricing.json` into `models.yaml`.** Prices are now
  per-entry fields (`input_price`, `output_price`, `context_length`,
  `reference_input_price`, `reference_output_price`) on each model, and the
  display currency moved to `settings.currency` (default `EUR`, unchanged). The
  old table was keyed by `upstream_model`, which forced every entry sharing an
  upstream model to share one price — wrong as soon as the same model is served
  both locally (free) and by a cloud provider (paid). One entry, one price.
  Prices stay vendored and hand-authored; nothing is fetched at runtime.

  **Migration:** for each `pricing.json` key, find the `models.yaml` entries
  whose `upstream_model` matches and copy the price fields onto them (an
  upstream model used by several entries is written on each, which is the
  point — they can now differ). Move `currency` to `settings.yaml`, then delete
  `pricing.json`. The gateway still warns at startup about unpriced cloud
  models, now naming the model entry rather than the upstream id. A leftover
  `pricing.json` is ignored, not an error; `config/pricing.json` also no longer
  appears in the admin Config editor, and deployments must drop the
  `--set-file config.pricing\.json=...` line from their Helm invocation.

- Relicensed from MIT to **Apache-2.0**. Same permissions, plus an explicit
  patent grant and an explicit statement that trademarks are not licensed —
  the two clauses enterprise legal reviews look for. Everything stays open
  source; no feature moves behind a paywall. The 0.1.0 release and everything
  before it remain available under MIT. Contributions now carry a Developer
  Certificate of Origin sign-off (`git commit -s`); there is still no CLA and
  no copyright assignment. See `docs/licensing.md`.

## [0.1.0] - 2026-08-11

First public release. The gateway has been running in production against a
self-hosted cluster; this tag is the point at which the source became public,
not the point at which the code became usable.

### Added

**Inference API**

- OpenAI-compatible `/v1/chat/completions`, `/v1/embeddings`, `/v1/rerank`,
  `/v1/models`, and `/v1/responses` (passthrough to upstreams that serve it
  natively), with streaming and buffered responses.
- Anthropic-native `/v1/messages` ingress — Claude Code and the Anthropic SDKs
  work against the gateway by pointing `ANTHROPIC_BASE_URL` at it.
- MCP gateway: SSE pass-through, a `GET /mcp` server-push stream, per-key
  tool-level allowlists, and `tools/call` counted against rate limits.
- A2A gateway: one `POST /a2a/{agent}` endpoint per configured agent plus a
  `GET /a2a/agents` catalog, recognising both the A2A 0.3 and 1.0 JSON-RPC
  vocabularies. Tasks are bound to the team that created them, so a
  task-scoped call from another tenant answers `-32001 TaskNotFound` and never
  reaches the upstream. Agent Cards are rewritten to the gateway's transports
  and security schemes so a client cannot route around auth, audit, budgets, or
  region enforcement; push-notification configs and `ListTasks` are refused
  rather than proxied. Metered through a dedicated `a2a_rpm` limit dimension.
- `X-EinfachLLM-Routed-Provider` / `-Model` response headers expose the target
  a request actually landed on.

**Sovereignty and routing**

- A key or team marked `allow_non_eu: false` can never route to a non-EU
  provider — enforced in the router, not by convention.
- Alias targets with fallback and retry across providers, `routing: latency`
  (fastest target first), and shadow traffic.
- Routing config (providers, models, aliases) lives in YAML loaded into memory
  and hot-reloads via `POST /admin/reload` or the in-UI config editor.

**Identity and access**

- API keys in Postgres only, always hashed, revocable at runtime.
- Orgs, teams, users, and memberships in the database, authored through the
  admin API and SPA; `tenancy.yaml` seeds an empty database once.
- OIDC/ADFS single sign-on with group→team mapping and self-service keys.
- SCIM 2.0 provisioning including Groups and `externalId` filtering.
- Custom RBAC roles, assignable per team.
- Admin login with per-user passwords, TOTP 2FA, and passkeys; the master key
  can be retired.

**Cost and limits**

- Per-key, per-team, and per-member budgets with spend holds, cross-pod
  tracking, and rollup-accelerated windowed checks.
- Rate limits per key/team and per model, with optional Redis for exact
  cross-pod counting.
- Budget threshold alerts over webhook and email; self-service cost views;
  chargeback export.

**Compliance and observability**

- Audit logging with retention, hash-chained rows for tamper evidence, a SIEM
  feed, and a scheduled archive to S3-compatible object storage.
- Guardrail pipeline: on-prem PII/DLP with gated SaaS moderation.
- Telemetry export via OTLP, Langfuse, and a Prometheus `/metrics` endpoint.
  No telemetry leaves the deployment unless an operator configures it.
- Request-id correlation across the request lifecycle.

**Operations**

- Helm chart with autoscaling, PodDisruptionBudget, NetworkPolicy, topology
  spread, external or in-chart Postgres, and a migration Job mode.
- Docker Compose base plus optional Redis, Keycloak SSO, Prometheus/Grafana,
  and Vault overlays.
- Alembic-managed schema migrations.
- Pluggable secret backends: environment, Vault (default), AWS, and GCP.
- First-run setup wizard and an admin SPA with four color schemes and an EN/DE
  language switch.
- `ectl` agent skill for config, key, and query operations.
- Public website under `site/`: a landing page and an end-user handbook for
  people handed an `ein_…` key rather than asked to operate the gateway,
  German first with an English version. Built with VitePress and published to
  GitHub Pages; `docs/` is mirrored into it at build time and stays the single
  source of truth for the operator reference.

### Security

- Authorization decisions derive only from the authenticated API key looked up
  in the database — never from client-controlled input such as the `Host`
  header, a reconstructed `url.path`, or body fields. Auth is enforced at the
  handler through FastAPI dependencies rather than a separate path-matching
  layer that could diverge from real routing.
- The `/metrics` endpoint is unauthenticated by design and returns 404 unless
  the exporter is enabled; network-gate it (see `docs/observability.md`).

Versions 0.2.1 and earlier were private development releases and were never
published; their notes above are kept as historical documentation.
