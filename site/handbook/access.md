# Access and API key

## Where the key comes from

Keys are issued by whoever runs the gateway — either by hand in the web UI, or
by you, when your role allows it in the web UI. Sign in at
`https://llm.your-org.example/admin/app` (single sign-on, password, or an
existing key) and mint one for yourself under **Keys**.

A key looks like this:

```
ein_8fJ2kQ9mT4xR7vB1nL6pC3wY5hZ0sDgA2uEoIqKtXbC
```

A key always starts with `ein_`, followed by 43 characters from letters, digits,
`-` and `_` (47 characters in total).

**You see it exactly once.** The gateway stores only a cryptographic
fingerprint, never the key itself. If you lose it, nobody can look it up for
you — it gets replaced.

## Keeping it safe

The key is a password. It identifies you, it hangs off a budget, and requests
made with it are attributed to you.

::: tip Three rules
1. Put it in an environment variable or a password manager, not in source code.
2. Never commit it to git — not even briefly, on a branch.
3. Never ship it in a browser application where users can read it.
:::

The usual shell setup:

```bash
export EINFACHLLM_API_KEY="ein_…"
export EINFACHLLM_BASE_URL="https://llm.your-org.example/v1"
```

For day-to-day work put both into your project's `.env` file and add that file
to `.gitignore`.

## If the key leaks

Report it immediately. Keys can be revoked or rotated while the gateway is
running, with no restart; a revoked key is rejected from the next request on —
in a multi-server deployment it can take up to the key-cache time (30 seconds by
default).

The same applies when you leave: if your organization connects user management
to its identity provider, deactivating your account revokes your keys too.

## What the key carries

A key has settings attached that were configured for you and that you cannot
change:

- **allowed models** — a list on the key; when it is empty the key does not
  restrict anything (your team can still limit models);
- **budget** — a spending ceiling for you, your team and your organization,
  depending on the setup as a total or per period;
- **rate limits** — requests and tokens per minute;
- **region rule** — which regions requests may go to (set for the whole gateway or on
  the organization; all are open by default).

Which of these apply to you is visible in the web UI — see
[Cost and limits](./cost-and-limits).
