# Try it in the browser

You do not have to write code to try a model. The gateway ships a web UI, and
in it a playground.

## Signing in

Open

```
https://llm.your-org.example/admin/app
```

Depending on how your organization set things up there is a single sign-on
button and/or the **Password** tab for the username and password your operator
set up for you; afterwards you can add a passkey under **Security**. The
**Master key** tab is for operators. Your `ein_…` key does not sign you in —
it is the credential for your applications and for the playground. Without an
account you cannot open the playground; ask your operator for one.

![Sign-in screen with username and password](/img/ui-login-en.png)

::: warning As a regular user you will not see everything
The navigation hides areas you lack permission for — configuration, user
management and the audit log belong to the operators. As a member without an
additional role the navigation has seven entries: **My usage**, **Requests**,
**Sessions**, **Models**, **Playground**, **Overview** and **Keys**. Your own
credentials are managed at the bottom via **Security**.
:::

## The playground

The playground assembles a request for you, without code:

1. Paste your `ein_…` key and hit **Load** — the model dropdown fills with exactly the
   models your key may use.
2. Pick a model. **Compare another model** puts up to three models side by
   side; each answers the same prompt.
3. Write a message and send it.

![Playground: two models answer the same prompt, with measurements](/img/ui-playground-en.png)

Under **Settings for …** each model keeps its own values for what you would
otherwise set in the request body: system prompt, `temperature`, `top_p`,
`max_tokens` (maximum response length), stop sequences, `reasoning_effort` and
JSON mode. **Stream response** toggles between streaming and a single
response.

## What the playground tells you

Every answer comes with measurements that stay invisible in a plain SDK call:

| Reading | Meaning |
| --- | --- |
| Round-trip latency | total duration of the request |
| Time to first token | how quickly a streamed answer starts |
| Prompt / completion tokens | what the request consumed |
| Cost (≈) | estimated cost of this request — only for directly called models with configured prices; for aliases the value shows `—` |
| Served by … | which target actually answered |
| Request id | the `X-Request-Id` to quote in support requests |

That makes the playground more than a toy: it is the fastest way to compare two
models on the same task, by cost and by latency, before you commit one to your
application.

## From playground to code

**Code Snippet** renders the current request as a ready-to-run call — with the
gateway's base URL and your parameters. The key appears in it as a placeholder
(`$EINFACHLLM_API_KEY` and `EINFACHLLM_API_KEY` respectively); copy it,
substitute your key, done.

The key you type stays in the browser tab (`sessionStorage`) and is cleared when
the tab closes and on sign-out. It is not stored in your user account.
