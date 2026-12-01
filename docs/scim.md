# SCIM 2.0 provisioning (Entra ID / Okta / Keycloak)

The gateway exposes a SCIM 2.0 server (`/scim/v2`, RFC 7643/7644) so the IdP
pushes joiner/mover/leaver events. Its main job is **push-based offboarding**:
when someone is deactivated or deleted in the IdP, the gateway disables the user
and **revokes all their API keys immediately**, with the same cache
invalidation and cross-pod notify as a manual revoke. No login is required, so
this closes the SSO caveat that group changes and removals only took effect at
the user's next sign-in.

## Responsibilities

- **SCIM owns the lifecycle**: create, deactivate (`active: false` / DELETE),
  reactivate.
- **SSO login owns teams and roles**: every login re-syncs memberships from the
  verified group claims. A SCIM payload that carries `groups` (Keycloak's SCIM
  client does; Entra and Okta do not by default) is mapped through the same
  team-owned `sso_groups` records; without it, a created user gets the SSO
  `default_role` and joins their teams at first login.

## Configuration (`access.scim`)

SCIM requires a configured `access.sso` block: it reuses the SSO identity
normalization (lowercased `userName` = gateway user id), the teams'
`sso_groups`, and `default_role`. The YAML below is the seed shape; on an
initialized database edit the block on the Config page (see
[database-metadata.md](database-metadata.md)).

```yaml
access:
  scim:
    enabled: true
    token: "${env:SCIM_TOKEN}"   # dedicated bearer secret, ≥ 16 chars — never a literal
```

The token is a machine credential scoped to `/scim/v2` only: it is **not** the
master key, grants nothing on the admin API, and is compared in constant time.
Rotate it like any other secret ref (update the backing secret, then
`POST /admin/reload`). With `enabled: false` or no `access.scim` block the routes
return 404, so an unconfigured deployment exposes nothing.

## Endpoints

| Route | Behavior |
| --- | --- |
| `GET /scim/v2/Users?filter=userName eq "…"` | Match users by `userName` (what Okta and default Entra send). An unmatched filter returns an empty 200 list. `startIndex` defaults to 1, `count` to 100 and is capped at 200, the `maxResults` the ServiceProviderConfig advertises. Per RFC 7644, `startIndex` below 1 reads as 1 and a negative `count` as 0; a non-integer is a 400 `invalidValue`. |
| `GET /scim/v2/Users?filter=externalId eq "…"` | Match by the IdP's immutable anchor; Entra prefers it over `userName`. Matched verbatim (opaque id, no normalization). Any other filter form → 400 `invalidFilter`. |
| `GET /scim/v2/Users/{id}` | Read one user. |
| `POST /scim/v2/Users` | Create (JIT row with `users.source = "scim"`). An existing SSO-JIT row with the same identity is adopted; a username already provisioned over SCIM or held by a locally managed user conflicts (409), because local authoring wins. |
| `PUT /scim/v2/Users/{id}` | Replace only the attributes carried: `externalId`, `emails`, `active`, `groups`. An absent attribute is left unchanged. |
| `PATCH /scim/v2/Users/{id}` | RFC 7644 operations, including the dialects IdPs actually send: Entra (`"op": "Replace"`, `path: "active"`, string booleans `"True"/"False"`), Okta (no path, value object), and multi-op lists. |
| `DELETE /scim/v2/Users/{id}` | Deprovision: disable + revoke all keys, 204. The row is kept so history stays attributable; a later re-provision re-uses it through `PUT`/`PATCH active: true` (a second `POST` for the same `userName` answers 409). |
| `GET /scim/v2/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes` | Discovery documents (Entra probes these). |

SCIM sees only IdP-provisioned rows (`source` `"scim"`/`"sso"`); locally managed
users are not its resource.

## Deactivation semantics

`active: false` (or DELETE) in one transaction:

1. `users.disabled = true`: admin sessions stop resolving, SSO login is
   refused, `/v1` rejects the user's keys.
2. Every non-revoked API key of the user is **hard-revoked** (audit
   `key.revoke.scim_deprovision` per key, plus `scim.user.deactivate`), with a
   transactional `pg_notify` so all pods drop their cached copies immediately.

Reactivation (`active: true`) re-enables the user only; revoked keys stay
revoked and must be re-minted. For a *temporary* block that preserves keys, use
the admin endpoint `POST /admin/users/{id}/disable` instead.

## IdP setup

**Entra ID**: Enterprise application → Provisioning → mode *Automatic*;
Tenant URL `https://<gateway>/scim/v2`, Secret token = your `scim.token`.
Entra anchors each user on its immutable `externalId` (objectId) and matches by
`externalId eq` first, then `userName eq`; the gateway persists the anchor on
create/update and echoes it on every resource. **UPN renames are rejected in
v1**: a create or PUT whose `externalId` matches an existing row under a
different `userName` — or a PUT carrying a new `userName` — answers 409 with an
actionable message, instead of forking the person's keys and memberships across
two user rows. To rename, delete the old user (offboarding semantics) and let
the IdP re-provision, or ask the gateway admin.

Entra uses these filters and PATCHes `active` on soft-delete or disable. Group
provisioning can stay unmapped (see [Group push](#group-push)).

**Okta**: application → Provisioning → SCIM connector; base URL
`https://<gateway>/scim/v2`, auth mode *HTTP Header* with the bearer token;
unique identifier field `userName`. Enable Create/Update/Deactivate. Leave
"Group Push" off.

**Keycloak**: Keycloak has no built-in SCIM client; use the
`scim-for-keycloak` extension pointed at `https://<gateway>/scim/v2`. It sends
`groups` inline on create/update, which the gateway maps through the teams'
`sso_groups` records — the same mappings a login uses.

## Delivery and reliability

The gateway has no queue, so it cannot silently lose a deactivation. SCIM is a
synchronous HTTP call: the handler commits the disable flag, the key revocations
and the cross-pod notify in **one database transaction before returning
200/204**. There are two outcomes:

- **Success response** → the keys are already revoked in Postgres. There is no
  "accepted, processing later" state.
- **Timeout / 5xx / unreachable** → either the transaction never committed or it
  committed and only the response was lost; the IdP sees a failed delivery.
  Retrying is the IdP's job, which is how SCIM is designed: the client owns the
  delivery guarantee. Replays are safe (`PATCH active: false` and `DELETE` are
  idempotent), and atomicity rules out a half-applied state such as a disabled
  user with live keys.

Retry behavior per IdP:

- **Entra ID** provisions in ~40-minute cycles, retries failed operations in
  later cycles with backoff, and periodically reconciles desired state against
  the endpoint, so a deactivation missed during an outage is re-applied once the
  gateway is reachable. Prolonged failure quarantines the provisioning job **with
  an admin alert**, and retries continue on a slower schedule.
- **Okta** retries failed provisioning tasks, then parks persistent failures as
  error tasks in the admin console for manual retry: visible, not silent.
- **Keycloak** (scim-for-keycloak) has the weakest retries; after a long gateway
  outage, trigger a manual re-sync from the plugin.

Residual risk: if the IdP exhausts its retries *and* nobody acts on its alert,
the leaver's keys keep working. Defense in depth:

- set `access.max_key_lifetime_days` so every new key expires and an unnoticed
  leaver's key dies on its own (see [configuration.md](configuration.md));
- monitor the IdP's provisioning job health (Entra quarantine, Okta error tasks)
  in your existing alerting;
- the SSO login path remains a second net (group loss revokes keys at login),
  and manual revoke via the Keys page or `einfachllm admin` is the fallback.

Load is not a failure mode: the SCIM handler is a small async DB transaction, so
heavy `/v1` traffic does not block it. Only a real outage or an unavailable
database produces failed deliveries, which land in the retry path above. Any pod
behind the load balancer can serve the call; state lives in Postgres and the
revoke broadcast reaches the other pods.

## Group push

A SCIM `Groups` resource covers the one case SSO-login group sync cannot:
**identities that hold team membership but never sign in interactively**, such
as service accounts and machine users managed in the IdP. For people who do log
in, membership still syncs from verified group claims at every login; group push
only delivers the same change without waiting for one.

How it maps:

- A Group's `id`/`displayName` **is** the IdP group name and resolves to a team
  through that team's `sso_groups` (Teams page). The mapping is a database
  record, read on every SCIM call, and member diffs resolve against
  `team_membership`.
- **Unmapped groups are accepted and ignored** (Okta pushes every group it
  manages): `GET` returns an empty-member resource, `PATCH` is a 200 no-op.
- Members are IdP-sourced users only, mirroring the Users resource; a locally
  managed user's membership belongs to the gateway admin (409).
- Removing a member (or diffing them out with `replace`) revokes their keys in
  the lost team, the same result as an SSO re-login, audited as
  `key.revoke.group_loss`.
- `DELETE /Groups/{name}` (unlinking the push on the IdP side) touches nothing:
  deleting a link must not offboard a team.

| Endpoint | Behavior |
|---|---|
| `GET /scim/v2/Groups` (+ `filter=displayName eq "…"`) | Mapped groups with their IdP-sourced members. |
| `POST /scim/v2/Groups` | Okta creates the group before pushing — echoed, nothing stored. |
| `PATCH /scim/v2/Groups/{name}` | `add`/`remove`/`replace` on `members` — both Okta (`value: [{value}]`) and Entra (`members[value eq "…"]` path) shapes. |
| `DELETE /scim/v2/Groups/{name}` | 204, no effect on memberships. |

IdP setup: in Okta, enable **Push Groups** for the groups mapped on a team; in
Entra, provision the groups alongside users. Groups not mapped on any team may
be pushed freely — they do nothing.

## Migration

Uses the `users.disabled` column, which is part of the schema baseline every
install starts from.
