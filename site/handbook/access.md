# Access and API key

## Where the key comes from

Either whoever runs the gateway gives you a key, or you create one yourself. For
that you need an account in the web UI:

1. Sign in at `https://llm.your-org.example/admin/app` with single sign-on, your
   password or a passkey. An `ein_…` key does not sign you in.
2. Open **Keys** and click **Add key**. If the button is missing, your role does
   not allow it; ask your operator for a key.
3. Copy the key. Below it, **Connect a client** shows ready-made
   [settings for your tool](./tools).

No account? A key alone is enough for API calls and tools.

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

These rules apply to every request you make with a key:

- **allowed models** — a list on the key; when it is empty the key does not
  restrict anything (your team can still limit models);
- **budget** — a spending ceiling for you, your team and your organization,
  depending on the setup as a total or per period. A second key does not give
  you a second budget;
- **rate limits** — requests and tokens per minute, shared by all your keys in
  a team;
- **region rule** — which regions requests may go to (set for the whole gateway or on
  the organization; all are open by default).

Your budgets are visible in the web UI — see
[Cost and limits](./cost-and-limits). Next step: your
[first request](./first-request).
