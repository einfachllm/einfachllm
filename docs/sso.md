# Single sign-on (OIDC / ADFS)

The gateway can authenticate admin-UI users against an OIDC identity provider
(ADFS 2016+, Keycloak, Entra ID, …). The model is deliberately
simple: **one team per IdP group** (a team may list several groups). Members of
a mapped group sign in with their corporate credentials, are provisioned
just-in-time, and then self-mint API keys for their team(s) via the normal Keys
page. Users whose groups map to no team are rejected.

## Configuration (`access.sso`)

The `access.sso` block itself (issuer, client, claims, `default_role`) is
configuration. The YAML below is the block as the first-start seed writes it; on
an initialized database edit the same object on the Config page (see
[database-metadata.md](database-metadata.md)). **Group → team mappings are not**:
they belong to the team in the database and are authored there (Teams page →
team → *SSO groups*, or `sso_groups` on `POST`/`PATCH /admin/api/teams`). A new
mapping takes effect at the next login or SCIM sync — no reload, no draft, no
config version.

`group_mappings` below is the **seed** for an installation that predates the
`team_sso_groups` table: it is imported once at boot and marked in
`config_imports`, so a later restart neither re-imports nor resurrects a
mapping an admin deleted. On a fresh install you may omit it and add the
groups on the team instead.

```yaml
access:
  sso:
    issuer: "https://adfs.corp.example/adfs"   # discovery at {issuer}/.well-known/openid-configuration
    client_id: "d3f1…"
    client_secret: "${env:SSO_CLIENT_SECRET}"  # optional; omit for a public client (PKCE-only)
    redirect_url: "https://gateway.corp.example/admin/sso/callback"
    scopes: [openid, profile, email, allatclaims]   # allatclaims: ADFS only, see below
    username_claim: upn        # ADFS default; Keycloak: preferred_username
    groups_claim: groups
    default_role: member
    group_mappings:
      - group: "LLM-TeamA"
        team: teama
      - group: "LLM-Platform-Admins"
        team: platform
        role: team_admin       # optional: the role this user holds IN `platform`
```

| Field | Default | Notes |
| --- | --- | --- |
| `issuer` | required | OIDC issuer URL. Verified against the ID token's `iss`, and against the `issuer` the discovery document itself names — a document served under that URL but claiming another issuer is refused (`idp_invalid`) and nothing is cached. |
| `client_id` | required | Verified against the token's `aud`. |
| `client_secret` | `null` | `${…}` secret ref recommended. `null` = public client; PKCE (S256) is always used either way. |
| `redirect_url` | `null` | The exact callback URL registered at the IdP. Required for login: with no value the routes fail closed (500 `sso.redirect_url must be set`) because deriving it from the request `Host`/`X-Forwarded-Proto` would let a spoofed header redirect the authorization response. Also supplies the origin for RP-initiated logout. |
| `scopes` | `openid profile email` | Add `allatclaims` for ADFS. |
| `username_claim` | `upn` | Becomes the gateway user id, normalized to lowercase. The account behind it is recognized by `sub`, see below. A token without a non-empty string under this claim is rejected (`claims_invalid`). |
| `groups_claim` | `groups` | The claim carrying the group list: a JSON array or a single string; any other type means "no groups". |
| `email_claim` | `email` | Claim read into the user's `users.email`; absent or non-string = no email. |
| `require_email_verified` | `true` | When `username_claim` is `email` (case-insensitive), the ID token must assert `email_verified: true` or the login is refused (`claims_invalid`). On by default: the address becomes the gateway user id, so an unverified one would let another account at the IdP claim a known user's id. Only an explicit `false` takes the claim as asserted. Irrelevant for any other username claim. |
| `default_role` | `member` | The user's **base** role — it applies in every mapped team that names no role of its own. Builtin roles or an `access.custom_roles` name. |
| `group_mappings` | `[]` | **Seed only**, optional — imported once into the team records (see above). Each `team` is a team id in the database; a mapping naming an unknown team at import time is skipped with a boot warning, and a login whose every mapped team is unknown is denied with `no_mapped_group`. A mapping's optional `role` replaces the user's base role **inside that team only**. Two mapped groups pointing at the same team: the first one (in group-name order) that names a role wins for it. A role that cannot be assigned per team — it grants a gateway-wide permission no endpoint filters by team — is rejected here, both at config load and by the team API. |

## Group mappings on the team

`sso_groups` is a list of `{group, role}` on the team read
(`GET /admin/api/teams`, `GET /admin/api/teams/{id}`) and write
(`POST /admin/api/teams`, `PATCH /admin/api/teams/{id}` — a `PATCH` carrying
`sso_groups` replaces the list, like `allowed_models`). Deleting the team
deletes its mappings; a mapping can therefore never point at a deleted team.

Rules enforced when a team is written; the one-time config seed applies the
same role checks at load:

- An IdP group maps to **one** team. A second team naming it gets a 409 naming
  the current owner.
- The optional `role` is a **per-team** grant: it must resolve and be
  team-relative (no `own` scope, no gateway-wide permission such as
  `config:write`), exactly like a membership role. `null` = `default_role`.
- A mapping is a deferred membership grant, so it passes the same **grant
  ceiling** as adding a member: the team-scoped grants it confers — those of
  `default_role` plus the mapping's `role` — must all be held by the caller
  in that team, or the write is a 403 naming what it would grant. A
  `tenancy:write` holder therefore cannot map their own IdP group to
  `team_admin` and sign in again with `keys:write`. A role-less mapping is
  checked against `default_role` (the builtin `member` grants nothing
  team-scoped, so it always passes).
- Group names are trimmed and must be 1–256 characters; the list rejects
  duplicates.

Because the login reads the table directly, an added group works on the next
sign-in and a removed one stops granting access then (the membership is
rewritten on every login). SCIM reads the same rows, so group push and login
agree.

Removing an `access.custom_roles` entry that a mapping still names fails the
publication (`POST /admin/reload`, the SPA's **Apply**) with a
dangling-reference error, the same way a team's `limit_policy` does; a SIGHUP or
peer reload only logs the warning and keeps the running configuration. A
mapping must never provision a role that no longer resolves.

## Semantics

- **YAML members are inert**: because memberships are rewritten on every login
  (below), a per-team governance file's `members:` list cannot hold. With an
  `sso:` block configured, `einfachllm admin tenancy-sync` skips those members and syncs
  only the team's governance fields; the team's `sso_groups` are the way in. See
  [configuration.md](configuration.md#members-and-sso).
- **JIT provisioning**: on every successful login the user row
  (`users.source = "sso"`) and their team memberships are rewritten from the
  current group claims against the team mappings in the database. Moving someone between AD groups takes effect at their
  next login. The base role is part of that rewrite: it is set back to
  `default_role` every time, and a mapping's `role` lands on the membership row
  of its own team — so a user mapped to `role: team_admin` shows the base role
  `member` with `team_admin` on that one team, in the admin user list and in
  their own session alike.
- **No mapped group → no login** (302 to `/admin/app?sso_error=no_mapped_group`,
  where the SPA's login page shows the reason; audit event `auth.sso_denied`
  with a coarse reason). `default_role: admin` would hand every mapped user every
  permission at `all` scope; keep the default `member` and grant roles per
  mapping.
- A local disable of an SSO/SCIM row is not undone by an SSO login (it is
  refused, `user_disabled`); only SCIM `active: true` or an admin re-enable
  clears it — offboard IdP users in the IdP.
- **the DB owns tenancy**: a username already held by a **locally
  managed** user — one authored through the admin API/SPA or seeded from
  the `tenancy` seed, i.e. any row whose `source` is neither `sso` nor `scim` —
  cannot be taken over by SSO (`user_conflict`). SSO never edits
  operator-managed tenancy; config reloads never delete SSO users.
- **A username belongs to one account at the IdP.** The first single sign-on
  binds the user to the ID token's `sub`; a later one under the same username
  with another `sub` is refused (`identity_mismatch`), so a name the IdP gives
  to somebody new does not open the old account. For a new person, delete the
  old user (disable first) and let them sign in. For the same person with a
  recreated IdP account, `DELETE /admin/api/users/{id}/sso-identity`
  (`tenancy:write`) releases the binding: it ends the user's sign-ins, and the
  next single sign-on under the username binds again. Another `issuer` or
  `client_id` in the configuration binds everyone anew at their next login.
- **Group loss revokes keys**: at re-login, the user's API keys in
  every team they no longer map to are revoked automatically (audit event
  `key.revoke.group_loss`), with the same immediate cache invalidation as a
  manual revoke. Caveat: over the *login* channel the gateway only sees group
  changes **at login** — for push-based offboarding (the IdP deactivates or
  deletes the user and their keys die immediately, no login required),
  configure SCIM provisioning: see [scim.md](scim.md). Without SCIM, mint SSO
  users' keys with `expires_at` or revoke via the Keys page / `einfachllm admin`.
- **Disabled users cannot log in** (`user_disabled`): a user blocked via
  `POST /admin/users/{id}/disable` or a SCIM deactivation is refused at the
  callback before any membership re-sync, and their existing sessions stop
  resolving within seconds.
- One user's mapped teams must all belong to one organization (tenancy
  invariant); logins spanning orgs are rejected (`org_conflict`).
- **Single logout (RP-initiated)**: for an SSO user "Sign out" ends the IdP
  session too. `POST /admin/sso/logout` revokes the session, clears the local
  cookies and answers `{"redirect_url": …}`, where the UI then goes: the
  provider's `end_session_endpoint` with the `client_id`, the
  `id_token_hint` from its httpOnly cookie (seamless, no IdP confirmation) and
  `post_logout_redirect_uri=<origin>/admin/app`, where `<origin>` comes from
  the configured `redirect_url` — there is no request-derived fallback. If the
  IdP publishes no end-session endpoint (or no `redirect_url` is configured),
  the local session is still ended and `redirect_url` is `/admin/app`.
  Master-key and password sessions log out locally as before.
- **SSO-only mode**: set `access.login.password: false` to switch off local
  username/password and passkey login — people must come through the IdP
  (403 + audit `auth.login_method_disabled` otherwise), the SPA hides the
  form, and the master-key login remains as the operator break-glass. API
  keys never open an admin session. See
  [admin-auth.md](admin-auth.md#sso-only).
- The only outbound calls are to the issuer **you** configured (discovery,
  JWKS, token endpoint), via the shared HTTP client.
- **Only signature keys verify**: a JWK whose `use` is anything but `sig`
  (an encryption key, say) or whose `alg`, when present, is not the token's
  algorithm is never used, and the token is refused outright rather than
  triggering a key-set refetch. An absent `use`/`alg` is unrestricted, per
  RFC 7517.
- **Key rotation** heals a *stale* key set only: an unknown `kid` triggers one
  immediate JWKS refetch. A refetch that completes after a reload changed the
  issuer is discarded, so the old IdP's keys are never installed (or used to
  verify) under the new issuer.

## Testing without ADFS (or any Microsoft/Okta account)

### 1. Hermetic tests (CI)

The crate's unit tests in `rust/dataplane/core/src/oidc.rs` cover the flow —
state cookie, PKCE, ID-token validation against a fixture JWKS, group→team
mapping — with pre-minted tokens and a seeded discovery/JWKS cache. No network,
no container.

### 2. Click through the real browser flow with Keycloak

Keycloak stands in for ADFS (same protocol, same group-claim shape). Copy the
overlay template to its gitignored live name first:

```bash
cp docker-compose.sso.yml.example docker-compose.sso.yml
docker compose -f docker-compose.yml -f docker-compose.sso.yml up --build
```

This starts Keycloak on `http://localhost:8080` (admin console: admin/admin)
and imports a ready realm: client `einfachllm-gateway`, groups
`LLM-Platform-Admins` and `LLM-Platform-Users`, users **adminsso / adminsso**
(in the admins group) and **kilocode / kilo**. (The demo users are deliberately
NOT named after a seeded `tenancy` user: a username already held by a locally
managed user is rejected at SSO login with `user_conflict` — locally managed
identities can never be taken over by the IdP.) Add to `config/einfachllm.yaml`
**before the first start** — the file only seeds an uninitialized database;
afterwards edit the `access.sso` block on the Config page:

```yaml
access:
  login:
    session_cookie_secure: false   # plain-http dev
  sso:
    issuer: http://localhost:8080/realms/einfachllm
    client_id: einfachllm-gateway
    client_secret: dev-secret-not-for-production
    redirect_url: http://localhost:8000/admin/sso/callback
    username_claim: preferred_username
    group_mappings:
      - group: LLM-Platform-Admins
        team: platform
        role: team_admin
      - group: LLM-Platform-Users
        team: platform
```

Then open `http://localhost:8000/admin/app` → "Sign in with your organization"
→ log in as kilocode → you land on the dashboard as a `member` of `platform`
and can mint a key on the Keys page; adminsso lands as `team_admin` of the
same team. To test group changes, move a user between groups in the Keycloak
console and re-login.

### 3. Production ADFS setup.

On the ADFS server (2016+), in the AD FS management console:

1. **Application Groups → Add**: template *Server application accessing a web
   API*.
   - Client identifier: your `client_id`; note the generated **client secret**.
   - Redirect URI: `https://<gateway>/admin/sso/callback`.
   - Web API identifier: same `client_id` (so `aud` matches).
2. On the Web API's **Issuance Transform Rules**, add *Send Group Membership as
   a Claim* — or a custom rule mapping **Token-Groups – Unqualified Names** to
   the outgoing claim type `groups` (one rule per relevant group, or the
   catch-all Token-Groups rule).
3. Under **Client Permissions**, permit the scopes `openid` and `allatclaims`
   (without `allatclaims` ADFS strips custom claims from the ID token).
4. Gateway config: `issuer: https://<adfs-host>/adfs` (discovery lives at
   `/adfs/.well-known/openid-configuration`), `username_claim: upn`, and the
   scopes list including `allatclaims`.

AD group naming: create one group per gateway team (e.g. `LLM-TeamA`) and add
it to that team's SSO groups (or list it in the one-time `group_mappings`
seed).

### 4. Okta

Okta is a standard OIDC provider — no special-casing needed:

1. **Applications → Create App Integration**: *OIDC — Web Application*.
   Sign-in redirect URI: `https://<gateway>/admin/sso/callback`. Note the
   client id + secret.
2. **Groups claim**: in the app's *Sign On* tab (or the authorization server's
   claims), add a `groups` claim to the **ID token** with a filter matching
   your gateway groups (e.g. regex `LLM-.*`).
3. Gateway config:

```yaml
access:
  sso:
    issuer: https://<your-org>.okta.com        # or your custom auth server issuer
    client_id: "0oa…"
    client_secret: "${env:SSO_CLIENT_SECRET}"
    redirect_url: https://<gateway>/admin/sso/callback
    username_claim: email     # Okta ID tokens carry email; preferred_username via profile scope
    group_mappings:
      - group: LLM-Platform
        team: platform
```

For push-based deprovisioning from Okta (deactivate → keys revoked without a
login), add SCIM on top: [scim.md](scim.md).

---

## Developer SSO & MCP OAuth 2.1

When `access.oauth.enabled: true` is configured, the gateway acts as an OAuth 2.1
authorization server for developer CLIs, coding agents, and remote MCP clients
(RFC 9728 protected-resource metadata, RFC 8414 server metadata, RFC 8628 device
authorization, PKCE S256, RFC 7591 dynamic client registration, and RFC 7009
revocation):

```yaml
access:
  oauth:
    enabled: true
    issuer: https://gateway.example.com
    access_token_ttl_seconds: 3600
    refresh_token_ttl_seconds: 86400
    device_code_ttl_seconds: 300
    allow_dynamic_registration: true
    trusted_redirect_hosts: [claude.ai]   # default: none
```

Anyone who reaches the gateway can register a client, under any name. The
approval page therefore says that the app is unverified and names who receives
the access. A registered client may send its users back to a program on their own
device (a loopback address such as `http://127.0.0.1:8765/callback`, or an app
scheme such as `cursor://…`). To let a hosted client in, list the exact host of
its callback URL under `trusted_redirect_hosts`; subdomains are not included.
Clients that registered earlier are held to the same list. Removing a host stops
new approvals; sign-ins already approved stay valid until they are revoked.

### CLI login (`einfachllm login` / `token` / `logout`)

Developers sign in once in the browser via the device flow and obtain
short-lived, auto-refreshing tokens stored in `~/.config/einfachllm/auth.json`
(override with `EINFACHLLM_AUTH_FILE`):

```bash
einfachllm login --url https://gateway.example.com
einfachllm token --url https://gateway.example.com   # prints a fresh Bearer token (Claude Code apiKeyHelper)
einfachllm status --url https://gateway.example.com  # identity, limits, budgets and recent usage
einfachllm models --url https://gateway.example.com  # models this credential may use
einfachllm usage --url https://gateway.example.com --window 24h  # spend and budget headroom
einfachllm logout --url https://gateway.example.com  # revokes the grant chain at the gateway
```

`status`, `models` and `usage` also accept `--api-key` / `EINFACHLLM_API_KEY`
to use a static key instead of the stored OAuth token, and `--json` to print
the gateway's response unchanged. They read `GET /v1/me` and `GET /v1/models`
([api.md](api.md#get-v1me)).

Tokens act as the user in the selected team, within the granted scopes: `llm`
(`/v1`, `/v1beta`), `mcp` (`/mcp`) and `a2a` (`/a2a`). The endpoints are listed
in [api.md](api.md#oauth-endpoints); whether a login, a key or a workload token
fits your agent is in [api.md](api.md#which-credential-for-an-agent). Refresh tokens rotate on every use with reuse
detection. A new password, or user/team deprovisioning, revokes live OAuth
grants immediately.

Any program can ask for a device login under any name. The approval page
therefore shows the name as unverified, with the requested scope and the code.
Approve only a sign-in you started yourself, when your own terminal shows the
same code; deny one that someone sent you.

### Stdio MCP bridge (`einfachllm mcp-bridge`)

Modern MCP clients connect directly to `https://gateway.example.com/mcp` using
Streamable HTTP + OAuth 2.1. For desktop or IDE agents that only speak local
**stdio** MCP, configure them to spawn `einfachllm mcp-bridge`:

```bash
einfachllm mcp-bridge \
  --url https://gateway.example.com \
  --session my-session \
  --skill approved-skill-id
```

`mcp-bridge` forwards newline-delimited JSON-RPC over stdin/stdout to
`POST /mcp` (and subscribes to `GET /mcp` SSE notifications unless `--no-sse`
is passed). Clients of both MCP revisions work
([api.md](api.md#mcp-revisions)); for `2026-07-28` the bridge sets the headers
that repeat the body. It authenticates with `--api-key` / `EINFACHLLM_API_KEY` or the
auto-refreshing `einfachllm login` token store. All gateway policies
(`tool_access`, `arg_rules`, region ceilings, guardrails, audit, and session
metering) apply transparently.
