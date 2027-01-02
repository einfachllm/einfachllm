# Admin login: passwords, TOTP, passkeys

Admin-UI auth without the shared master key: every human signs in as
themselves — password, optionally a TOTP second factor, optionally passkeys —
and every admin action in the audit trail names the person, not `master`.

No new dependencies to install: passwords are scrypt, TOTP is RFC 6238 and
passkey verification is built into the binary.

## Retiring the master key as the daily login

1. **Create the admin user** (master session): Users page or
   `POST /admin/api/users` — a local human user with role `admin`.
2. **Set their initial password**:
   `POST /admin/users/{id}/password {"new_password": "..."}` (requires
   `tenancy:write`; also the reset path when someone forgets theirs) — or
   send them an [invite link](#invite-links) and let them choose it.
3. **The admin signs in as themselves** (Login → Password tab), changes the
   password under **Security**, and enrols TOTP and/or a passkey there.
4. **Flip the switch** in the configuration (`access.login.master_key: false`
   — the Config page on an initialized database, or the YAML seed on a fresh
   install):

   ```yaml
   access:
     login:
       master_key: false
   ```

   From then on `POST /admin/login` rejects the master key (403, audited
   `auth.login_method_disabled`) and the SPA hides the tab.

This switch covers the login page only: the master key still works as a Bearer
credential on the admin API. To turn it off there too, remove it from the
deployment ([Running without a master key](#running-without-a-master-key)). CI
and automation should use scoped operator tokens rather than carrying the
master key; see below. The flag is part of the live metadata and applies on publication (**Apply**
reload). An accidental UI lockout is recovered with the master key as a Bearer
credential (`einfachllm admin config-edit`, or `config-set` with the corrected
document, then `einfachllm admin reload` or `POST /admin/reload`). Editing
`einfachllm.yaml` after the first start has no effect.

## SSO-only

To have every person sign in through the IdP, switch local credentials off in
the same `access.login` section:

```yaml
access:
  login:
    password: false   # no username/password, passkey or invite links
    master_key: false # optional: no master-key login (still the API Bearer)
```

`password: false` requires the `access.sso` block. Password and passkey
login answer 403 (`password login is disabled — sign in via SSO`, audited
`auth.login_method_disabled`). Creating an invite answers 409, and checking
or redeeming one answers 403, including links minted while the switch was
on. Stored passwords and passkeys stay in the database and work again if
the switch is turned back on; admins can still set a password in the
meantime. The switch applies on reload, and the login page and the Users
page follow it.

## Running without a master key

The master key alone is enough to start. Once the gateway is set up, we recommend
a separate encryption key: you can then change the master key at any time, or
turn it off.

By default `EINFACHLLM_MASTER_KEY` does two jobs: it opens the admin UI and
API, and it encrypts what the gateway stores (provider credentials, MCP
sign-ins, second factors, stored conversations) and signs sessions.
`EINFACHLLM_ENCRYPTION_KEY` takes over the second job. Nobody can sign in with
it. Once it is set, the master key can be left out, and then nothing on the
login page or the admin API accepts one: administrators use SSO or their
personal login, and automation uses
[operator tokens](#scoped-operator-tokens).

Both keys can come from a
[vault or secret manager](secrets.md#keeping-the-gateways-keys-in-a-vault).

Start with the master key, set up SSO or a personal `admin` user, and then:

1. Back up the database. Generate a key with
   `head -c 32 /dev/urandom | base64` and set it as
   `EINFACHLLM_ENCRYPTION_KEY`, next to the master key. It has the same minimum
   strength and must differ from the master key.
2. Restart every replica. Everybody signs in again once. New values are now
   encrypted with the new key, and older ones are still read with the master
   key.
3. Run `einfachllm rekey` with the gateway's environment (for example
   `docker compose exec gateway einfachllm rekey`). It moves the stored values
   to the encryption key, may run beside the gateway, and can be repeated. It
   exits with an error and lists what it could not open; enter or connect those
   again, then repeat it.
4. Check that an `admin` can sign in **without** the master key: through SSO,
   or with their own password. Replace the master key in scripts with operator
   tokens.
5. Remove `EINFACHLLM_MASTER_KEY` and restart every replica. Sessions opened
   with the master key end; personal sessions stay.

The gateway refuses to start without the master key while a credential it needs
is still stored under it, and prints a warning when no enabled `admin` user
exists.

**The way back in.** If no administrator can sign in any more, set a new
`EINFACHLLM_MASTER_KEY`, restart, repair the login, and remove it again. Any
new strong value works, since the stored values do not depend on it.

Keep a copy of the encryption key outside the deployment. Without it the
stored credentials cannot be read; see
[secrets.md](secrets.md#admin-ui-credentials-on-shared-postgresql-enc).

What still needs a master key: `einfachllm admin tenancy-sync` and the Helm
chart's `tenancySync` job, because they create users. `einfachllm serve` always
keeps one in its data directory.

## Scoped operator tokens

Operator tokens authenticate only the admin API. They are returned once,
stored as a SHA-256 hash, expire after at most 365 days, and carry an explicit
list of RBAC permissions, for the whole instance or, with `teams`, for the
named teams only. They cannot sign into the SPA or manage other operator
tokens. The master key and signed-in full admins create them, in the admin UI
under **Security** or through the API:

```bash
curl -X POST "$GATEWAY/admin/operator-tokens" \
  -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" \
  -H 'content-type: application/json' \
  -d '{"name":"deployment CI","permissions":["config:write","reload:write"],"expires_in_days":90}'
```

Use the returned `ein_op_…` value as the Bearer credential. List metadata with
`GET /admin/operator-tokens`; revoke with
`DELETE /admin/operator-tokens/{id}`.

### A token that creates API keys

A script that creates keys for its users needs `keys:write`, which is given
only together with `teams`:

```bash
curl -X POST "$GATEWAY/admin/operator-tokens" \
  -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" \
  -H 'content-type: application/json' \
  -d '{"name":"key provisioning","permissions":["keys:write"],"teams":["platform"],"expires_in_days":90}'
```

The token creates, changes, rotates and revokes keys in those teams. It creates
and rotates them only for ordinary members who belong to no other team; other
users need an administrator. All permissions of a token with `teams` must be
ones that can be limited to a team. Deleting a team takes it out of the tokens
that name it.

### What an operator token may not hold

"Cannot widen its authority" only holds if the token cannot issue a credential
a human can log in with. One permission is therefore refused at mint (422), and
two are narrowed:

| Permission | Why | Escalation it would allow |
| --- | --- | --- |
| `keys:write` | only with `teams`, see above | a key acts as its user, so a token is held to ordinary members of its own teams |
| `tenancy:write` | refused | create a user with role `admin` (or reset one) via `POST /admin/users/{id}/password`, then log in |
| `config:write` | the `access` and `governance` sections are read-only for operator tokens, no `${...}` reference may be copied out of them, a credential may not be sent to a host it was not used with, and `transport: stdio` MCP servers cannot be added, changed or removed | `access.custom_roles` / `access.login.master_key` are the authorization model — editing them is granting yourself a role; a protected reference (the SCIM token, the SSO client secret) copied into a provider's `api_key` is sent to whatever that provider's `base_url` names, and so is a provider's own key once its `base_url` moves; a stdio server runs a command on the gateway host |

Automation that must author tenancy keeps using the master key. `config:write` still writes every
non-protected section — `routing`, `upstreams`, `runtime` and `observability` —
which is what a deploy token needs.

The host rule works on references, since the document never shows a value. A
reference goes only to the hosts (scheme, name and port) that the draft or a
published version used it with; anything else is a 403. That includes a
reference no version has used yet, which could name anything in the gateway's
environment or secret manager. To add an entry or move one to another host, send
the credential itself in the same request (`api_key`,
`google_service_account_json` or `azure_client_secret` next to `entry`). An MCP
server whose users sign in (`flow: authorization_code`) cannot be moved to
another host at all. The same rules hold for a user whose role has
`config:write` but not every permission.

The host rule holds for the master key and full admins too, in every section: a
credential that is in use goes to a new host only when it is entered again in
the same change, otherwise the save is a 400. They have two more options: a
reference to the environment or a secret manager that no published version uses
yet may go to any host, and an MCP server whose users sign in may move
([its stored sign-ins are then removed](configuration.md#moving-an-mcp-server)).

The same escalation exists for humans: a key acts on `/v1` as its user with
everything that user reaches, so `POST /admin/keys` and `POST /admin/keys/{id}/rotate`
also refuse (403) a key for a user who reaches anything the caller does not,
team by team — a `team_admin` cannot mint a key for an `admin` who happens to
be in their team, nor for a member who leads another team — and for a
disabled user, whose key would work again the day they are enabled. A key
minted or rotated by somebody else never uses its user's personal MCP
connections ([configuration.md](configuration.md#per-user-connections-oauthuser)). API
keys do not open an admin session: `POST /admin/login {"api_key": …}` is
answered 400.

`GET /admin/session` and successful login responses report both `permissions`
(the widest scope, suitable for navigation) and `permission_reach` (the exact
`everything`, `teams`, `own` and `own_in` reach for each granted permission;
`own` covers the caller's own rows in every team, `own_in` only inside the
listed teams, from an `own` grant on a per-team role). Team
membership alone does not confer write access: a per-team role replaces the
base role inside its team, so one person may manage keys or memberships in one
team and be an ordinary member in another. The UI uses this exact reach for
those controls; the backend independently enforces it on every operation.
They also carry `hidden_pages`, the navigation pages an administrator left out
for the whole instance (`access.admin_ui.hidden_pages`, see
[configuration.md](configuration.md)). The UI drops those pages from the
sidebar and redirects their URLs; it is display only and grants or removes no
permission.

Selection data for writes does not depend on `tenancy:read`:

- `GET /admin/api/key-options` requires `keys:write` and returns only selectable
  team IDs/names. With `?team_id=…`, it also returns eligible owner IDs for that
  team, excluding disabled users and users above the caller's credential-grant
  ceiling. Own-scoped callers see only themselves as an owner. A caller with
  team- or org-wide `keys:write` also gets `cache_policies` (`{name, body}`,
  the cache policies a key can attach) and, with `?team_id=…` on a team in
  that reach, `team_cache_policy` (the team's attachment, which a key
  without one inherits) — the key's cache selector needs no `policies:read`.
- `GET /admin/api/users/{id}/membership-options` requires `users:write` and
  returns writable teams in the selected user's organization. Existing
  memberships remain removable within reach; new memberships are offered when
  the caller may grant either the base role there or at least one explicit
  per-team role. Each team carries `default_allowed`: whether adding the user
  with `role: null` (the base role applies) is within the caller's ceiling. IdP-managed users remain managed by the identity provider.

These endpoints do not widen the general team/user inventory or expose user
emails, roles, or budgets. Discovering users through the Users page still
requires `tenancy:read`; the membership selector operates on an already
visible or known user. Every submitted mutation rechecks authorization.

Note what this does *not* bound: `config:write` authors routing, so such a
token can point a model at a different provider endpoint. That is the
permission working as intended, not an escape — scope it to tokens you would
trust with the routing table.

## Optional 2FA for the master key itself

You do not have to retire the master key to harden it: a master session can
enrol TOTP under **Security**, and from then on `POST /admin/login` with the
master key additionally requires a code (same `totp_required` marker and
replay protection as the per-user path). Notes:

- Enrolment state lives in its own single-row table (`master_credential`) —
  the key is deployment config, not a tenancy user.
- Disabling the second factor re-authenticates with the master key itself.
- The **Bearer** path is not TOTP-gated because that would break non-interactive
  callers. Automation uses a short-lived scoped operator token instead.
- Passkeys stay per-user: a WebAuthn credential needs a user handle, and a
  shared-secret "user" defeats the point of attributing logins to people.

## Passwords

- scrypt (N=2¹⁴, r=8, p=1), per-password salt, self-describing stored form —
  parameters can be raised later without invalidating existing hashes.
- Minimum 12 characters; changing your own requires the current one.
- Only **local human** users get passwords. Service users (agents among
  them, see [api.md](api.md#agents)) authenticate with API keys; IdP-sourced users (sso/scim) are refused (409) — their lifecycle
  *and offboarding* belong to the IdP, and a local password would outlive an
  IdP deprovisioning.
- The username is the user id. It is matched exactly as typed first (ids may
  hold capitals: `Carol` signs in as `Carol`), then lowercased (`DAVE` signs
  in as `dave`). Password and passkey login resolve it the same way, and the
  login throttle counts `Carol` and `carol` as one account.
- A new password ends the user's sign-ins: every console session (but the one
  that changed it) and every OAuth token of their coding agents, which then sign
  in again. This holds for the user's own change, an admin's reset and an invite
  link. API keys stay valid; revoke them on the Keys page.
- Five failed logins within 15 minutes block the client address and the account,
  first for a minute, then twice as long per further failure, up to an hour
  (429). An address the account signed in from within the last 30 days is not
  held by the account's block, only by its own, so failures from elsewhere do
  not keep the owner out. Each pod counts and remembers for itself, in memory.
- Login failures are a uniform 401 (no username oracle) and audited
  (`auth.login_invalid`); an unknown username costs the same scrypt
  verification as a wrong password, so the response time is no oracle either.

## Invite links

Instead of choosing a password for someone, an admin can send them a link
with which they set it themselves — for a new user, or as the reset path.

- **Mint**: Users page → *invite*, or
  `POST /admin/api/users/{id}/invite` with an optional
  `{"send_email": true}` (requires `tenancy:write`). The answer is
  `{user_id, url, expires_at, email_sent}` (201). The link is shown this
  once; with `send_email` it also goes to the user's address through the
  [`runtime.smtp`](configuration.md) relay, in German and English. A relay
  that refuses the message is a 502, and no invite remains.
- **Redeem**: the link opens `/admin/app/invite`, which names the username
  and asks for the new password. It needs no session.
  `POST /admin/invite/check {"token"}` says whose invite a token is,
  `POST /admin/invite/accept {"token", "new_password"}` sets the password
  (the usual 12-character minimum) and spends the invite.

Requires `access.invites.base_url`, the public address of the gateway the
link points at (409 without it; a mailed invite additionally needs
`runtime.smtp`). The origin is operator config, never the request's Host
header, so a forged Host cannot point the link elsewhere.

- The token is 32 random bytes. Only its SHA-256 is stored, like an API key,
  so a database dump holds no usable link. It travels in the URL fragment
  (`…/admin/app/invite#token`), which browsers never send to a server, so it
  stays out of access logs and `Referer` headers. The page drops it from the
  address bar once read.
- One open invite per user: minting a new one replaces the old. A link is
  valid for `access.invites.ttl_hours` (default 24) and redeems exactly once.
- Only local, enabled human users can be invited (404 for an unknown user, 409
  for a service user, an IdP-managed user or a disabled one). A link
  dies with its user: disabling the user stops it from redeeming, and
  deleting the user deletes it, so someone created later under the same id
  cannot use an old link. Every unusable link — unknown, spent, replaced,
  expired, or its user no longer eligible — gets the same 404.
- Redeeming sets the password and nothing else. It does not sign the user
  in, so an enrolled TOTP is still asked at the next login.
- Audited as `user.invite` (the admin; status `error` when the mail failed)
  and `auth.invite_accepted` (the user).

## TOTP second factor

- RFC 6238: SHA-1, 6 digits, 30-second steps, ±1 step drift — compatible with
  every authenticator app; enrolment shows the secret and the `otpauth://`
  URI for manual entry.
- Two-step enrolment: the secret is inert until a first valid code confirms
  the app holds it. From then on `POST /admin/login` answers `totp_required`
  (401) until the code is supplied.
- **Enrolment re-authenticates the primary factor.** `POST
  /admin/security/totp/setup` and `POST /admin/security/totp/confirm` both
  take `{"password", "totp_code"}` (the code only when TOTP is already
  enrolled, and it is consumed like a login code); a human session without a
  correct password is refused with 403 before the secret is minted or
  activated, so a hijacked session alone cannot enrol its own second factor.
  The check runs behind the login throttle (IP and account) and a refusal is
  audited as `auth.reauth_invalid`. The master key is exempt — it
  authenticated *as the master key* on that request, and a deployment secret
  has no second factor to ask for.
- **Replay-proof**: the verified counter is persisted as a high-water mark
  before the session is issued — a used code (or any earlier one) never logs
  in again.
- Disabling TOTP requires the password (a hijacked session alone cannot
  weaken login). An admin reset for a locked-out user: set a new password via
  `POST /admin/users/{id}/password` — TOTP stays; if the authenticator itself
  is gone, remove the row from `admin_credentials` (deliberately not an API).
- **Encrypted at rest** under a key derived from `EINFACHLLM_ENCRYPTION_KEY`
  (without one, from `EINFACHLLM_MASTER_KEY`) and bound to its account. After a
  change of that key the stored secrets cannot be read, and a sign-in that needs one is refused (503). An admin's
  password reset then ends that user's TOTP as well, and they enrol again. For
  the master key's own TOTP, call `DELETE /admin/security/totp` with the new
  key as bearer and `{"master_key": …}` as body.

## Passkeys (WebAuthn)

Explicit opt-in via the configuration (`access.webauthn`; the YAML below is the
seed shape) — the relying-party identity is operator config, never derived from
request headers (a client-controlled Host must not decide what the right origin
is):

```yaml
access:
  webauthn:
    rp_id: llm.example.com          # the registrable domain
    origin: https://llm.example.com # exactly what the browser sends
```

- Registration from an authenticated session (Security page), assertion at
  login (username → passkey button). Registration re-authenticates first:
  `POST /admin/security/webauthn/register/options` takes
  `{"password", "totp_code"}` (the code only when TOTP is enrolled, and it is
  consumed like a login code) and answers 403 before any challenge is minted,
  so a hijacked session alone cannot plant a passkey, and a mistyped password
  never leaves a credential on the authenticator. The check runs behind the
  login throttle (IP and account) and a refusal is audited as
  `auth.reauth_invalid`. ES256 and RS256 credentials;
  `attestation: "none"` — we trust the authenticated session that registered
  the key, not a vendor certificate chain.
- Challenges travel across pods in a signed, short-lived httpOnly cookie
  (master key, same construction as the SSO state) and are single-use: a
  completed ceremony records the challenge's hash in
  `webauthn_consumed_challenges`, so a replay inside the cookie's lifetime
  fails, even for an authenticator that reports no sign counter.
- Clone detection: a sign-count regression fails the assertion, and a
  stored non-zero counter never falls back to 0 (an authenticator that
  reports no counter at all cannot be clone-detected);
  login-options responses are shaped identically for unknown usernames and
  for accounts without a passkey (no account oracle): `allowCredentials` then
  carries one deterministic synthetic credential id (an HMAC of the username
  under the master key), so the list is never empty and repeats across tries.
- The attestation and authenticator data are decoded by a bounded CBOR
  reader (32 levels); a deeper document is rejected as malformed.
- A passkey login is complete on its own, so TOTP is not stacked on top: the
  ceremony asks for `userVerification: "required"` and the server rejects a
  registration or assertion without the user-verified flag. A security key
  without a PIN or biometric cannot register or sign in; re-register such a
  key after setting a PIN on it.
- Removing a passkey re-authenticates too: `DELETE
  /admin/security/webauthn/{credential_id}` takes the same
  `{"password", "totp_code"}` body, so a hijacked session cannot quietly
  delete the factors that would otherwise catch it. A removal that names a
  credential the session does not own is a 404 either way — the check never
  distinguishes "another user's passkey" from "no such passkey".

## Login throttle

Five failures inside 15 minutes block an IP (an IPv6 client by its /64 prefix)
or an account for 60 seconds. Each further failure while blocked doubles the
block, up to one hour. A blocked attempt is a 429, audited as
`auth.login_throttled`.

The throttle also guards the re-checks of a signed-in user: changing the own
password, enrolling or disabling TOTP, and adding or removing a passkey. It is
per pod, so a fleet of N pods allows N times as many failures.

## Allowed addresses

`access.admin_allowed_ips` limits the admin API and every sign-in to the listed
IP addresses and networks. The default, an empty list, allows every address.
Set it on the Settings page, which also shows the address the gateway sees for
you, or in the configuration:

```yaml
access:
  admin_allowed_ips: [203.0.113.7, 10.0.0.0/8, "2001:db8::/32"]
```

It applies on reload. The list covers everybody who uses the admin UI, so
include the networks of ordinary users too, not only those of admins.

| Covered | Not covered |
| --- | --- |
| the admin API, with a session, an operator token or the master key | `/v1`, `/mcp` and `/a2a` ([keys have their own list](configuration.md#source-ip--the-ip-allowlist)) |
| password, passkey and single sign-on logins, invite links | `/scim/v2`: the identity provider calls it with its own token |
| the browser approval of `einfachllm login`, and connecting an MCP server through OAuth | `/health`, `/metrics`, the login page with what it shows before a sign-in, and the static files of the UI and the docs |

A request from any other address gets a 403 and the audit event
`auth.admin_ip_denied`. A session that is already open stops working there as
well. Signing out works from everywhere.

**Behind a proxy**, the gateway has to know the proxy, or every caller seems to
come from the proxy's address: name it in `FORWARDED_ALLOW_IPS`
([Source IP](configuration.md#source-ip--the-ip-allowlist)). While the proxy is
unknown, or `FORWARDED_ALLOW_IPS` is `*`, a list cannot be saved. Command line
tools and CI jobs that use the admin API need an allowed address too. Loopback
is not an exception: list `127.0.0.1` if you administer the gateway on its own
host.

**You cannot lock yourself out by saving or publishing a list**: one that does
not contain your own address is refused with a 422. If the list is wrong later,
for example because your address changed, set
`EINFACHLLM_ADMIN_ALLOWED_IPS` on the gateway and restart it. The variable
replaces the configured list while it is set:

- `EINFACHLLM_ADMIN_ALLOWED_IPS=*` allows every address,
- `EINFACHLLM_ADMIN_ALLOWED_IPS=198.51.100.4,10.0.0.0/8` allows these.

Correct the list on the Settings page, remove the variable and restart. An
empty value counts as not set; one that is not a list of addresses stops the
start. On Kubernetes, set it through the chart's `extraEnv`.

## Authentication order and body size

The session and login routes authenticate from the request head **before**
buffering the body, and cap that body at 64 KiB (an over-limit request is a
413). The login routes (`/admin/login`, `/admin/login/webauthn/options`,
`/admin/login/webauthn`) and the invite routes (`/admin/invite/check`,
`/admin/invite/accept`) are unauthenticated by nature; the 64 KiB cap bounds
the buffer there too. A request
that arrives without a valid credential therefore cannot make a pod buffer an
upload on a session route, and no route buffers past 64 KiB before a
credential or a throttle decision.

## Audit trail

`auth.login` (per-user subject as actor), `auth.login_invalid` (password /
totp / webauthn as target), `auth.reauth_invalid` (password / totp as target:
a failed re-authentication of a signed-in user), `auth.login_throttled`,
`auth.login_method_disabled`, `auth.admin_ip_denied` (actor `master` when the
master key it carried was the right one), `auth.password_set`, `auth.invite_accepted`, `auth.totp_enrolled`,
`auth.totp_disabled`, `auth.passkey_registered`, `auth.passkey_removed`,
`auth.operator_token_invalid` (distinct from `auth.master_invalid`, so an
expired CI token does not read as an attempt on the master key),
`operator_token.mint`, `operator_token.revoke` — all content-free, all
riding the tamper-evident chain. Every one of them carries the caller's address
([compliance.md](compliance.md#what-is-logged--and-what-never-is)), and
[alerts](alerts.md#admin-events) can notify you about the important ones.
