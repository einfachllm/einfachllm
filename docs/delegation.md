# Acting on behalf of a human (delegation)

An agent can call the gateway **for a person**: next to its own credential
(its API key or workload token) it sends that person's access token. The
gateway checks that the token was issued to this agent, resolves the person to
a gateway user who may delegate to it, and then narrows the call to what the
agent **and** the person may do. The usage row names the person as the
delegator; the agent's team still pays.

Without the header nothing changes: the agent acts with its own rights. With a
header that does not check out, the call is refused; it never falls back to
the agent's own rights.

Not sure this is what you need? See
[Which credential for an agent](api.md#which-credential-for-an-agent).

## How it fits together

1. A person uses an app that calls the agent with the person's token.
2. The agent exchanges that token at the IdP for one whose **audience is the
   gateway** (Entra ID On-Behalf-Of, Keycloak token exchange). The IdP writes
   the agent's client id into the new token (`azp`, or RFC 8693 `act.sub`).
3. The agent calls the gateway with its own key in `Authorization` and the
   exchanged token in `EinfachLLM-On-Behalf-Of`.
4. The gateway verifies the token, checks that its actor is the client id
   bound to the agent's key, resolves the person, and intersects the rights.

The person's token is never forwarded to any upstream.

## 1. Trust the IdP

Config editor, section `access`, then reload:

```yaml
access:
  delegation:
    header: EinfachLLM-On-Behalf-Of          # the default
    issuers:
      - id: entra-prod
        issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
        audience: <client id of the gateway's app registration>
        discovery: true
        user_claim: upn                     # the claim holding the gateway user id
        max_token_lifetime_seconds: 7200
      - id: keycloak
        issuer: https://sso.example/realms/acme
        audience: einfachllm-gateway
        discovery: true
        user_claim: preferred_username
```

The issuer fields are those of
[workload issuers](workload-identity.md#1-trust-the-clusters-issuer)
(`discovery` / `jwks_uri` / `jwks`, `algorithms`, `max_token_lifetime_seconds`;
key sets fetched at boot and reload, refreshed in the background). `user_claim`
names the claim that carries the person's **gateway user id**; its value is
lowercased, as SSO login does. A person is looked up, never created.

## 2. Bind the agent's key to its client id

The key the agent uses gets the agent's client id at that IdP:

```bash
curl -X POST https://gateway.example/admin/keys \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"team_id": "support-bot", "user_id": "support-bot", "name": "support-bot",
       "delegation_client": {"issuer": "entra-prod",
                             "client_id": "<the agent app registration client id>"}}'
```

`PATCH /admin/keys/{id}` sets or (with `null`) clears it; a rotation keeps it;
the Keys page has the two fields. For a provisioned agent, `delegation_client`
goes into the first key of `PUT /admin/api/agents/{id}`. A workload key can
carry a binding too.

## 3. Say who may delegate to the agent

An agent lists the teams whose members may delegate to it:

```bash
curl -X PATCH https://gateway.example/admin/api/users/support-bot \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"delegation_teams": ["support"]}'
```

Empty, the default, means nobody. A person may delegate when they are an
enabled human user of the agent's organization and a member of one of these
teams. The first matching team (by id) is the **delegating team**.

## 4. What a delegated call may do

| | Bound by |
| --- | --- |
| Models | the agent key's allowlist and team entitlement **and** the delegating team's entitlement |
| MCP tools | the agent's tool-access ladder **and** the person's side: the org ceiling, the delegating team's ceiling and the person's personal tool policy. Deny wins on either side. |
| A2A agents, IP allowlist, region | the agent key's, unchanged |
| Limits and budgets | the agent's member policy in its team (the person is not charged) |
| MCP servers with per-user OAuth | use the person's connection, not the agent's |

## 5. IdP setup

### Microsoft Entra ID (On-Behalf-Of)

- Register the gateway as an API (Expose an API, a scope such as
  `access_as_user`) and set `accessTokenAcceptedVersion` to `2` in its
  manifest, so tokens for it are v2 tokens: `iss` is
  `https://login.microsoftonline.com/<tenant-id>/v2.0` and `aud` is the
  gateway app's client id.
- Register the agent as a confidential client that may call that scope.
- The agent redeems the person's token (whose audience is the agent) at the
  token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  `requested_token_use=on_behalf_of`, `assertion=<the person's token>` and the
  gateway's scope. The result carries the agent's client id in `azp`.
- The gateway user id: if SSO keys users by `upn`, add `upn` as an optional
  claim of the gateway app's access tokens and set `user_claim: upn`. `oid` is
  stable but is a GUID, so it only fits when gateway user ids are object ids.

### Keycloak (standard token exchange)

- A client for the gateway (`einfachllm-gateway`), used as the audience.
- The agent is a confidential client with **Standard token exchange**
  enabled; the person's token it receives must list the agent in `aud`.
- Make the gateway an available audience for the agent (a client scope or an
  audience mapper), then exchange: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
  `subject_token=<the person's access token>`,
  `subject_token_type=urn:ietf:params:oauth:token-type:access_token`,
  `audience=einfachllm-gateway`. The result carries the agent in `azp` and the
  person in `sub` and `preferred_username`.
- Keycloak's RFC 8693 delegation (`act` claim) is a preview feature; the
  gateway accepts `act.sub` when present but does not need it.

## Refusals

| Status | `type` | Message | Audit action | Cause |
| --- | --- | --- | --- | --- |
| 401 | `authentication_error` | `invalid delegation token` | `auth.delegation_<reason>` | not a token of a configured issuer (`issuer`), or it fails verification (`signature`, `audience`, `expired`, `lifetime`, `claims`, `unknown_kid`, `algorithm`, `issuer_unavailable`) |
| 403 | `delegation_not_bound` | `delegation not bound to this agent` | `auth.delegation_unbound` | the token's actor is not the client id bound to the key, or the key has no binding |
| 403 | `delegation_not_permitted` | `delegation not permitted` | `auth.delegation_denied` | the person is unknown, disabled, of another organization, not a human, or in none of the agent's delegation teams (one message for all) |

The audit actor is the agent's key id.

## Where the person shows up

- Every usage row of a delegated call carries `delegator_id`; it is deleted
  with the row after the usage retention window.
- The request log (`GET /admin/api/usage/logs`, and a request's detail) shows
  it as `delegator` to all-scope readers; team-scoped readers see `null`,
  since the person may sit in a team they cannot reach.
- Audit rows keep the key id as actor; they join to the usage row through
  `request_id`.
- Across an A2A hop, the person travels in the agent chain: the called
  agent's calls name them as `delegator_id` too ([agent-chains.md](agent-chains.md)).
