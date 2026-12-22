# Error messages

## What an error looks like

All errors use the OpenAI envelope, so your existing error handling keeps
working:

```json
{
  "error": {
    "message": "model 'gpt-4o' not allowed for this key",
    "type": "model_not_allowed",
    "request_id": "b1f0c9d2-…"
  }
}
```

Branch on **`type`, not the status code**. Two errors sharing a status can
demand completely different reactions — most visibly at 429.

Every response to a `/v1` call also carries an `X-Request-Id` header. Quote it when reporting a
problem: it points your operator at the record of that exact request.

## The table

| Status / `type` | What happened | What to do |
| --- | --- | --- |
| 401 `authentication_error` | key missing, wrong, revoked, expired, or its user is disabled | check the `Authorization: Bearer ein_…` header, else request a new key |
| 400 `invalid_request_error` | the request body does not fit | read the message — usually a missing field or a wrong type |
| 400 `content_policy_violation` | a content rule of your organization blocked the request | adjust the content; if it is a false positive, raise it with your operator |
| 403 `model_not_allowed` | the model is not enabled for your key or your team | use one from [`GET /v1/models`](./models) |
| 403 `region_blocked` | the model runs in a region your organization has closed | expected behaviour — pick a model in an open region |
| 403 `access_suspended` | an administrator has stopped all access for your team or organization | nothing you can fix, and a new key will not help — ask your operator |
| 403 `ip_not_allowed` | the source IP of your call is not on the key's IP list | call from an allowed network; otherwise ask your operator |
| 403 `permission_error` | your role does not cover this call | mostly admin endpoints, not `/v1/*` |
| 404 `model_not_found` | the gateway does not know that model name | check the spelling, else it has to be configured |
| 429 `rate_limit_exceeded` | requests or tokens per minute exceeded | wait and retry; `Retry-After` says how many seconds |
| 429 `insufficient_quota` | a budget is exhausted | retrying will not help — talk to your operator |
| 4xx/5xx `upstream_error` | the provider rejected the request (4xx) or failed (5xx) | on 5xx or a timeout retry with backoff; on 4xx read the message — the provider discarded the request |
| 503 `service_unavailable` | a guardrail rule of your grant is not (or no longer) defined — a configuration error | tell your operator; waiting will not help |

## Handling errors properly

The three groups that call for different reactions:

```python
from openai import APIStatusError

try:
    answer = client.chat.completions.create(model="mistral-large-eu", messages=messages)
except APIStatusError as err:
    kind = err.type

    if kind == "rate_limit_exceeded" or (kind == "upstream_error" and err.status_code >= 500):
        ...  # retry, with exponential backoff
    elif kind in {"insufficient_quota", "model_not_allowed", "region_blocked",
                  "access_suspended", "content_policy_violation"}:
        ...  # retrying is pointless: report, or fall back to an allowed model
    else:
        ...  # your own request is wrong: log it and fix it
```

::: danger Never retry blindly
Only `rate_limit_exceeded` and an `upstream_error` with a 5xx status are safe to
retry. A loop over `insufficient_quota`, `model_not_allowed` or a 4xx
`upstream_error` runs forever, because nothing changes without operator action.
:::

## Common cases not in the table

**Everything returns 404 although the key is right.** Check the base URL. It has
to end in `/v1`. If it points at `https://host` only, the SDK calls
`https://host/chat/completions` — a path that does not exist.

**The answer arrives, but from a different model than expected.** You called an
alias, and it routed to a different target — a fallback or the load balancing.
The `X-EinfachLLM-Routed-Provider` and `X-EinfachLLM-Routed-Model` headers say
which one.

**Streaming stops mid-answer.** Usually a timeout somewhere on the path (proxy,
load balancer). Give your operator the `X-Request-Id`; it points them at the
record of exactly that request.
