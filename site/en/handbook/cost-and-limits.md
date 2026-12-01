# Cost and limits

Every request costs money and counts against two independent ceilings: a
**budget** (a spending ceiling, total or per period) and a **rate limit**
(throughput per minute). Both are set for you; you can inspect them, not change
them.

## Seeing your own spend

Sign in at `https://llm.your-org.example/admin/app` and open **My usage**. You
see only what you are entitled to: your own numbers as a regular user, your
team's as a team admin. That narrowing happens on the server, not in the
display.

![Usage view with headline figures and budgets](/img/ui-usage-en.png)

What is there:

- spend, request count, tokens and average latency over the selected window,
- a time series,
- a per-model breakdown — the quickest way to spot what eats the budget — plus a
  per-session table when your application sets the session header,
- the budgets that apply to you, with spend and ceiling.

For chargeback the raw rows export as CSV or JSONL, scoped exactly like the
views above.

## Budgets

Budgets are hierarchical: organization, team, key and individual member can each
carry a ceiling, sometimes additionally per model. All apply at the same time —
only what fits into every one of them gets through.

A budget entered directly on the key, team or organization is a total amount; it
does not reset automatically. Additional budgets per period (day, week, month)
are set by your operator through policies; there the period rolls over on its
own.

When a budget is exhausted the gateway answers **429 `insufficient_quota`**.
Retrying does **not** help — the money is spent until your operator raises the
budget or, for a per-period budget, the period rolls over.

Before that happens the gateway notifies the responsible people — via webhook
(Slack, for instance) or email — once a configured threshold is crossed. It
evaluates the total budgets of key, team and organization; per-period budgets
send no alert. If you hit a budget unexpectedly, your operators usually know
already.

## Rate limits

Independent of money there are throughput ceilings: requests per minute (RPM)
and tokens per minute (TPM) — per key, per team and per team member, sometimes
additionally per model.

Exceeding them returns **429 `rate_limit_exceeded`**. The limits are defined per
minute and refill continuously; the `Retry-After` header, when the gateway knows
it, says how many seconds until the next sensible attempt.

::: tip Back off, don't hammer
Exponential backoff (1 s, 2 s, 4 s, 8 s) with a little jitter gets through
faster than a tight retry loop — and does not add load to the gateway.
:::

The two 429 cases look identical by status code but mean opposite things:

| Response | Cause | Correct reaction |
| --- | --- | --- |
| 429 `rate_limit_exceeded` | too fast | wait, retry |
| 429 `insufficient_quota` | budget empty | talk to your operator; retrying is pointless |

Distinguish them in your error handling via `error.type`, not the status code.

## Spending less

The effective levers, in order of impact:

1. **A smaller model for simple work.** Classification, extraction and
   formatting rarely need the largest model.
2. **Shorter prompts.** Context you send on every request, you pay for on every
   request.
3. **Set `max_tokens`.** Caps the outliers.
4. **Read the per-model breakdown.** The biggest line item usually comes from a
   single call path.

![By-model table with requests, tokens and cost](/img/ui-usage-models-en.png)
