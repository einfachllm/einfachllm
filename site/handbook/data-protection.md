# Data protection

The most common question asked of an LLM gateway: *what happens to what I
type?* This page answers it as concretely as possible without knowing your
particular installation.

## What einfachllm logs by default

The audit log is **content-free**. It records *that* something happened, not
*what* was in it:

- timestamp,
- the acting identity (key id, user id),
- the event (sign-in, key minted, model denied, budget exceeded …),
- the object acted on (a model name, a key id, a path).

**Never included:** prompt or response content, keys in the clear, passwords,
tokens. That is not a setting but a property of the design — the payload the
audit sink receives does not contain request or response bodies.

For billing, numbers are recorded in addition: model, token counts, cost,
timestamp. On top of that come the attribution tags you set yourself in the
`X-EinfachLLM-*` headers (end user, agent, session). Also without content.

## When content is stored

The gateway can store prompts and answers in three places. All three are **off by
default**, and your operator decides about them:

- **Content audit** (`audit_content`): a separate log of prompts and answers, for
  organizations that are legally required to keep one, such as operators of
  high-risk systems under Annex III of the EU AI Act. It is switched on per team
  or per key and has its own retention period. If your operator allows it for
  the team, this content can also be exported to a Langfuse server.
- **Response cache**: keeps answers for a team or key, so that an identical
  request does not have to be paid for twice.
- **Conversation state** for the Responses API: keeps earlier turns, encrypted
  and for a limited time, so that an application can refer back to them.

::: tip A question worth asking
"Is content audit, the response cache or conversation state active for my key or
my team?" If so, treat your prompts like archived documents.
:::

## Where your data goes

The gateway forwards your request to a model provider — the one configured for
the model you picked. That can be a server in your own data centre or a cloud
provider anywhere in the world.

The decisive point: every provider runs in a named region — your own servers
or a continent — and a request **cannot** reach one whose region is not open to
your organization. **All regions are open by default**, so data can leave the EU
unless your operator has closed the other regions. If a region is closed, you get
[403 `region_blocked`](./errors). The rule is enforced in the gateway, not in
the application — no header and no request field can work around it.

Which target actually answered is in the `X-EinfachLLM-Routed-Provider` and
`X-EinfachLLM-Routed-Model` response headers.

## What the gateway does not do

- **No telemetry.** It reports nothing to the developers or to a vendor. There
  is no callback channel.
- **No SaaS dependency.** It runs in an air-gapped network.
- **No training on your data.** The gateway trains nothing. What the provider
  behind the model does with the data is governed by their contract — ask about
  it when you use a cloud model.

## What you should do yourself

A gateway is not anonymisation. Personal data you put in a prompt goes to the
model provider — region-checked, but in full. Some installations run guardrails
that detect personal data and block or redact the request; do not rely on that
without checking.

When in doubt, ask your operator which of the following applies to your access:

| Question | Why it matters |
| --- | --- |
| Which regions are open to my organization? | determines the data region |
| Is any content stored? | determines whether prompts are kept, and for how long |
| Which guardrails run on my requests? | explains unexpected blocks |
| How long is usage data retained? | relevant for subject access requests |
