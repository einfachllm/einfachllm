# Workload identity

An agent running on Kubernetes can authenticate with its own **projected
ServiceAccount token** instead of a static API key. The gateway verifies the
token against the cluster's signing keys and treats it as the credential of
one key: the key bound to the token's subject. Nothing else about the key
changes: its team pays, its allowlists and tool policy apply, its id is the
audit actor, and revoking it stops the workload at once.

No secret is created, copied or stored. A token is valid for minutes to hours,
only for the gateway's audience, and the kubelet rotates it.

Not on Kubernetes, or acting for a person? See
[Which credential for an agent](api.md#which-credential-for-an-agent).

## 1. Trust the cluster's issuer

Add the cluster as a workload issuer (config editor, section `access`, then
reload):

```yaml
access:
  workload_identity:
    issuers:
      - id: prod-cluster
        issuer: https://oidc.prod.example      # the tokens' exact `iss`
        audience: einfachllm                   # what pods request as audience
        discovery: true                        # {issuer}/.well-known/openid-configuration
        max_token_lifetime_seconds: 86400
```

| Field | Meaning |
| --- | --- |
| `id` | The name a key binding refers to. |
| `issuer` | The `iss` of the cluster's ServiceAccount tokens, exactly. `kubectl get --raw /.well-known/openid-configuration` shows it as `issuer`. |
| `audience` | Must appear in the token's `aud`. Use a value only the gateway accepts; never the API server's own audience. |
| `discovery` / `jwks_uri` / `jwks` | Exactly one: OIDC discovery at the issuer URL, a JWKS URL, or a static key set (for a cluster whose issuer the gateway cannot reach: paste the output of `kubectl get --raw /openid/v1/jwks`). |
| `algorithms` | Default `[RS256, ES256]`; RS384/RS512/ES384 may be added. Symmetric and `none` are never accepted. |
| `max_token_lifetime_seconds` | Tokens whose `exp` − `iat` is longer are refused. Default one day, at most seven. |

Managed clusters usually publish their issuer publicly (EKS, GKE, AKS with the
OIDC issuer enabled). A self-managed API server serves discovery to
authenticated callers only by default; either allow anonymous reads of the two
discovery documents (the built-in ClusterRole
`system:service-account-issuer-discovery`, bound to the group
`system:unauthenticated`) or configure the key set statically. With a static
key set, a key rotation in the cluster needs a config change; the gateway's
`auth.workload_unknown_kid` refusals say when.

The gateway fetches each issuer's keys when it boots and on every reload, and
refreshes them every ten minutes in the background; a request never waits for
a fetch. If a refresh fails, the last good keys stay in use for up to a day,
then the issuer's tokens are refused until a fetch succeeds. Static API keys
are never affected.

## 2. Bind a key to the workload

A workload key is a key without a secret. Bind it to the ServiceAccount's
subject, `system:serviceaccount:<namespace>:<name>`:

```bash
curl -X POST https://gateway.example/admin/keys \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"team_id": "support-bot", "user_id": "support-bot", "name": "support-bot (prod)",
       "allowed_models": ["gpt-eu"],
       "workload": {"issuer": "prod-cluster",
                    "subject": "system:serviceaccount:agents:support-bot"}}'
```

or on the Keys page, credential "Workload identity". For an agent provisioned
by a platform, the same `workload` goes into the first key of
`PUT /admin/api/agents/{id}` ([api.md](api.md#provisioning-an-agent-in-one-call)).

One binding is one key: an agent running in two clusters, or under two
ServiceAccounts, has two keys. A binding cannot be edited; revoke the key and
create another. A revoked key keeps its binding until it is deleted.

## 3. Mount the token in the pod

```yaml
apiVersion: v1
kind: Pod
spec:
  serviceAccountName: support-bot
  containers:
    - name: agent
      volumeMounts:
        - name: gateway-token
          mountPath: /var/run/secrets/einfachllm
          readOnly: true
  volumes:
    - name: gateway-token
      projected:
        sources:
          - serviceAccountToken:
              audience: einfachllm          # = the issuer's `audience`
              expirationSeconds: 3600
              path: token
```

## 4. Send the token, re-read it

The token goes where a key goes: `Authorization: Bearer <token>` on `/v1`,
`/mcp` and `/a2a`. The kubelet rewrites the file before the token expires,
so a client must read the file **per request** (or at least after a 401); a
client that reads its credential once at start fails after the first token
expires.

OpenAI SDK (Python), with an `httpx` auth hook:

```python
import httpx
from openai import OpenAI

TOKEN = "/var/run/secrets/einfachllm/token"

class WorkloadToken(httpx.Auth):
    def auth_flow(self, request):
        with open(TOKEN) as f:
            request.headers["Authorization"] = f"Bearer {f.read().strip()}"
        yield request

client = OpenAI(
    base_url="https://gateway.example/v1",
    api_key="workload",  # replaced by the hook on every request
    http_client=httpx.Client(auth=WorkloadToken()),
)
```

Google ADK: `McpToolset(..., header_provider=…)` can return the current token
for `/mcp`; for `/v1` pass a client or per-call headers that read the file the
same way. The agent template in
[einfachllm-agents](https://github.com/einfachllm/einfachllm-agents) does both
(a `before_model_callback` sets the header per model call).

## Refusals

Every refusal answers like an unknown key (401 `invalid API key`) and is
audited with its reason, so the per-action audit metric counts them:

| Audit action | Meaning |
| --- | --- |
| `auth.workload_unbound` | A valid token whose subject no live key is bound to (none created, or revoked). |
| `auth.workload_audience` | The token's `aud` does not hold the issuer's audience. |
| `auth.workload_expired` | Expired, or not yet valid (`nbf`), beyond 30 seconds of clock skew. |
| `auth.workload_lifetime` | Lifetime over the issuer's maximum, or `iat` in the future. |
| `auth.workload_claims` | `exp`, `iat` or `sub` missing, or the token malformed. |
| `auth.workload_unknown_kid` | No key for the token's `kid`. One refetch per issuer per minute, then refused without a fetch. |
| `auth.workload_signature` | The signature does not verify. |
| `auth.workload_algorithm` | An algorithm the issuer does not allow. |
| `auth.workload_issuer_unavailable` | No key set yet, or the last good one is older than a day. |

A JWT whose `iss` names no configured issuer is not a workload token: it is
looked up as a key, and is none (`auth.invalid_key`).

## What it does not cover

- A deleted pod's token stays valid until its `exp`: the gateway verifies
  offline and does not ask the API server. Short lifetimes bound this.
- kagent's per-session `actorJwt` is not accepted, by decision: it is a
  runtime-specific format, not a standard, and names a session, not an agent.
  Agents on kagent mount a ServiceAccount token like any other workload.
- Tokens are for the data plane (`/v1`, `/mcp`, `/a2a`), not the admin API.
