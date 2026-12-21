# Agent chains: who called whom, for whom

When one agent calls another through the gateway's `/a2a`, the called agent
then makes model, tool and agent calls with its own key. Without a chain,
those calls look like the second agent acting alone: the person the first
agent worked for, and the first agent itself, are gone. A **chain** carries
both across the hop, so the second agent's calls are attributed to the run
they belong to.

A chain does two things:

- **Attribution**, for every agent with a linked identity: the run is named
  on usage rows and spans.
- **Narrowing**, for a **chain-only** agent only ([below](#chain-only-agents)):
  the agent may act only within a chain, and there only as far as every agent
  before it and the person at the start of the chain may.

For an agent that is not chain-only the chain is attribution only: its
rights stay its own key's, and the chain is no security boundary for it.

How this compares with the other ways to authenticate:
[Which credential for an agent](api.md#which-credential-for-an-agent).

## How it works

1. Agent A sends to `/a2a/b`. The A2A agent `b` has a linked identity, a
   service-user agent with `a2a_agent: b` ([api.md](api.md#agents)), in A's
   organization.
2. Before forwarding, the gateway writes a **chain node**: the hop (B's
   identity), the caller (A's key), the person A acted for (if A's call was
   [delegated](delegation.md)), the depth, and a lifetime.
3. The gateway forwards the send with a random **handle** in the
   `EinfachLLM-Chain` header. A's own chain or delegation headers are never
   forwarded.
4. While working on the send, B adds that header, unchanged, to its own calls
   (`/v1`, `/mcp`, `/a2a`), next to its own key.
5. The gateway resolves the handle to the node. B's usage rows then carry the
   node (`chain_id`, `chain_depth`) and the person at the start of the chain
   (`delegator_id`). If B sends on to another linked agent, that send gets a
   node of its own, one deeper, with the same person.

A handle is a lookup key, not a credential. It resolves only together with a
key of the hop's own identity, so a leaked handle is useless without B's key.
Who acted for whom always comes from the node the gateway wrote, never from
the request.

No node is made when the A2A agent has no linked identity, or when that
identity belongs to another organization (a person's name does not cross a
tenant boundary).

## The called agent's part

B must take the handle from the incoming A2A request and send it, unchanged,
on every call it makes to the gateway while working on that request: model
calls (`/v1`), tool calls (`/mcp`), sends to other agents and their card
fetches (`/a2a`). Keep it per request, not per conversation: two requests in
one conversation carry different handles.

An agent that is not chain-only and does not copy the header still works; its
calls are simply not attributed to the chain. A chain-only agent's calls
without it are refused.

### Google ADK

Verified end to end against the gateway with `google-adk` 2.15.0 and
`a2a-sdk` 1.3.1: two chain-only ADK agents behind `/a2a`, model calls through
`LiteLlm`, tools through `McpToolset`, and the first agent sending to the
second through a `RemoteA2aAgent` wrapped as an `AgentTool`. Every call reached
the gateway inside its chain, at depth 1 and 2. No change to ADK is needed;
this module carries the handle:

```python
"""einfachllm agent chains for Google ADK: carry the chain handle the gateway
sends with an A2A request onto the agent's own model, MCP and A2A calls.

    to_a2a(agent, agent_executor_factory=chain_executor_factory)
    LlmAgent(..., before_model_callback=chain_model_headers,
             tools=[McpToolset(..., header_provider=chain_headers)])
    RemoteA2aAgent(..., config=A2aRemoteAgentConfig(
        request_interceptors=[chain_interceptor],
        card_request_interceptors=[chain_card_interceptor]))
"""

from google.adk.a2a import _compat
from google.adk.a2a.agent.config import (
    A2aCardRequestConfig,
    CardRequestInterceptor,
    RequestInterceptor,
)
from google.adk.a2a.converters.request_converter import (
    convert_a2a_request_to_agent_run_request,
)
from google.adk.a2a.executor.a2a_agent_executor import A2aAgentExecutor
from google.adk.a2a.executor.config import A2aAgentExecutorConfig
from google.adk.agents.readonly_context import ReadonlyContext
from google.genai import types

HEADER = "EinfachLLM-Chain"
_KEY = "einfachllm_chain"  # per request, in the invocation's custom_metadata


def chain_converter(context, part_converter):
    """The A2A request converter: keep the handle for this request only."""
    run = convert_a2a_request_to_agent_run_request(context, part_converter)
    headers = context.call_context.state.get("headers", {}) if context.call_context else {}
    handle = headers.get(HEADER.lower())
    if handle:
        run.run_config.custom_metadata = {**(run.run_config.custom_metadata or {}), _KEY: handle}
    return run


def chain_executor_factory(runner):
    """For `to_a2a(..., agent_executor_factory=...)`."""
    return A2aAgentExecutor(
        runner=runner, config=A2aAgentExecutorConfig(request_converter=chain_converter)
    )


def _handle(invocation_context):
    if invocation_context is None:
        return None
    return ReadonlyContext(invocation_context).custom_metadata.get(_KEY)


def chain_headers(ctx):
    """For `McpToolset(header_provider=...)`."""
    handle = ctx.custom_metadata.get(_KEY) if ctx else None
    return {HEADER: handle} if handle else {}


def chain_model_headers(callback_context, llm_request):
    """For `LlmAgent(before_model_callback=...)`: model calls through LiteLlm."""
    handle = callback_context.custom_metadata.get(_KEY)
    if handle:
        config = llm_request.config = llm_request.config or types.GenerateContentConfig()
        config.http_options = config.http_options or types.HttpOptions()
        config.http_options.headers = {**(config.http_options.headers or {}), HEADER: handle}
    return None


async def _before_a2a_request(invocation_context, a2a_request, params):
    handle = _handle(invocation_context)
    if handle:
        if params.client_call_context is None:
            params.client_call_context = _compat.ClientCallContext()
        context = params.client_call_context
        # Where ADK puts its own request headers: service parameters on
        # a2a-sdk 1.x, httpx kwargs on 0.3.
        if _compat.IS_A2A_V1:
            context.service_parameters = {**(context.service_parameters or {}), HEADER: handle}
        else:
            state = dict(context.state or {})
            http_kwargs = dict(state.get("http_kwargs") or {})
            http_kwargs["headers"] = {**(http_kwargs.get("headers") or {}), HEADER: handle}
            state["http_kwargs"] = http_kwargs
            context.state = state
    return a2a_request, params


async def _before_card_request(invocation_context):
    handle = _handle(invocation_context)
    return A2aCardRequestConfig(headers={HEADER: handle} if handle else None)


# For `A2aRemoteAgentConfig(request_interceptors=[...])`: sends to another agent.
chain_interceptor = RequestInterceptor(before_request=_before_a2a_request)
# For `A2aRemoteAgentConfig(card_request_interceptors=[...])`: the remote card
# is fetched through the gateway too, and a chain-only agent needs the handle
# there as well.
chain_card_interceptor = CardRequestInterceptor(before_request=_before_card_request)
```

Wiring an agent served with `to_a2a`:

```python
from google.adk.a2a.utils.agent_to_a2a import to_a2a
from google.adk.agents import LlmAgent
from google.adk.models.lite_llm import LiteLlm
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset

from einfachllm_chain import chain_executor_factory, chain_headers, chain_model_headers

agent = LlmAgent(
    name="support_bot",
    model=LiteLlm(model="openai/<alias>", api_base="https://<gateway>/v1", api_key=AGENT_KEY),
    tools=[McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url="https://<gateway>/mcp", headers={"Authorization": f"Bearer {AGENT_KEY}"}),
        header_provider=chain_headers,
    )],
    before_model_callback=chain_model_headers,
)
app = to_a2a(agent, host="0.0.0.0", port=8080, agent_executor_factory=chain_executor_factory)
```

A `RemoteA2aAgent` that sends to another agent through the gateway takes
`httpx_client=httpx.AsyncClient(headers={"Authorization": f"Bearer {AGENT_KEY}"})`
and `config=A2aRemoteAgentConfig(request_interceptors=[chain_interceptor],
card_request_interceptors=[chain_card_interceptor])`.

Notes from the run:

- The handle is kept in the invocation's `custom_metadata`, which ADK builds
  per request. Session state does not work: a session spans requests, and the
  A2A executor drops a converter's `state_delta`.
- Sub-agents wrapped as an `AgentTool` receive the caller's `custom_metadata`
  and send the same handle; agents reached by transfer share the invocation.
- At startup `to_a2a` builds the agent card and lists the MCP tools outside
  any request. For a chain-only agent the gateway refuses that listing
  (audited `auth.chain_required`), and the card shows no MCP tools; requests
  work as usual. Pass a static `agent_card` to `to_a2a` to avoid it.
- ADK copies `custom_metadata` onto its events, so the handle is stored with
  the agent's session and appears in the reply's metadata. It is useless
  without the agent's key and expires with its node.
- The A2A interceptor follows ADK's own header path, in ADK's private
  `_compat` module; check it after an ADK upgrade. Model calls were verified
  through `LiteLlm`; other ADK model classes are not covered here.

### kagent

Read from `kagent-adk` 1.0.1, not run against a cluster:

- **Tool calls**: kagent copies the headers an MCP tool reference allows
  (`allowed_headers` in kagent's agent config) from the incoming A2A request
  onto that tool's calls. Allowing `EinfachLLM-Chain` there attributes the
  agent's tool calls to the chain. kagent keeps request headers in session
  state, set at the start of each request, so two concurrent requests in one
  conversation can see each other's handle.
- **Model calls** carry only the model's static headers, never a request's.
  A kagent agent therefore cannot be chain-only (its model calls would be
  refused), and its model calls are not attributed to the chain.
- **Remote agents** (kagent's A2A tools) pass on only `Authorization`.

### Other runtimes

Any runtime works that can read a header of the incoming A2A request and add
it to its outgoing HTTP calls for the duration of that request. Check that the
copy is per request, and that card fetches through the gateway carry it too.

## Chain-only agents

Mark an agent `chain_only` when it should never act on its own authority:

```bash
curl -X PATCH https://<gateway>/admin/api/users/support-bot \
  -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" \
  -d '{"chain_only": true}'
```

(also on `POST /admin/api/users`, in `PUT /admin/api/agents/{id}` on create,
in a tenancy file's `agent` block, and on the Users page.) Then:

- **Every key** of the agent must send a live handle on every call, `/v1`,
  `/mcp` and `/a2a` alike; without one it is refused (403 `this agent acts
  only within a chain`). The flag sits on the agent, not on a key, so no
  second key escapes it. An agent that also works on its own (a schedule)
  needs a second identity for that.
- **Its rights within the chain** are the intersection of
  - its own key's (allowlists, team entitlement, tool-access ladder),
  - the key of every agent before it on the chain, root first, and
  - the person at the start of the chain, if the root call was
    [delegated](delegation.md): that person's personal tool layer and the
    delegating team's ceilings, as on a delegated call.

  Deny wins everywhere. The region ceiling is the strictest on the chain.
- **Guardrails**: every participating team's guardrail policy (the agent's
  own team, every ancestor team on the chain, and the delegating team if the
  root call was delegated) runs on `/v1`, `/mcp` and `/a2a` calls — including
  outgoing A2A messages and returned task results/artifacts
  ([guardrails.md](guardrails.md#a2a-messages)).
- **Upstream identity**: an MCP server with per-user delegated OAuth sees the
  chain's person, as on a delegated call.
- **Live**: every part is read on each call. Revoking a key before the
  agent, disabling the person, or removing them from the delegating team
  refuses the next call below at once.
- **Other organizations** cannot reach it: a send from another org is
  answered like an agent outside the key's reach (404 `unknown A2A agent`).

Budgets do not change: each agent's team pays for its own calls.

## Lifetime

A node lives at most `access.chains.max_lifetime_seconds` (default one hour),
never longer than its parent node, and never longer than the delegated
person's token on the call that started the chain. It ends early when the
gateway relays a terminal task state for the send that made it (completed,
failed, canceled, rejected). A task the agent keeps working on after the
reply (input-required, long-running) keeps its node until it expires.

## Configuration

```yaml
access:
  chains:
    header: EinfachLLM-Chain       # the handle's header
    max_depth: 4                   # deepest chain (1-16)
    max_lifetime_seconds: 3600     # a node's longest life (60-86400)
```

Every field is optional; the defaults above apply.

## Refusals

| Where | Answer | Audit action | Cause |
| --- | --- | --- | --- |
| any surface | 403 `chain not valid for this agent` (type `chain_not_valid`) | `auth.chain_invalid` | the handle is unknown, expired or ended, or was made for another identity (one message for all) |
| any surface | 403 `a chain handle and a delegation token cannot be combined` (type `chain_with_delegation`) | `auth.chain_ambiguous` | both headers on one call: a handle already carries its person |
| any surface | 403 `this agent acts only within a chain` (type `chain_required`) | `auth.chain_required` | a chain-only agent's key without a handle |
| any surface | 403 `chain not valid for this agent` (type `chain_not_valid`) | `auth.chain_invalid` | for a chain-only agent also: a key before it was revoked, or the chain's person was disabled or left the delegating team |
| `/a2a` send | 404 `unknown A2A agent` | `a2a.chain_foreign` | the called agent is chain-only and in another organization |
| `/a2a` send | JSON-RPC `-32012` `agent chain loop: the agent is already on this chain` | `a2a.chain_loop` | the called agent's identity is already on the chain's path |
| `/a2a` send | JSON-RPC `-32012` `agent chain too deep` | `a2a.chain_depth` | the new node would be deeper than `max_depth` |
| `/a2a` send | JSON-RPC `-32603` `agent chain unavailable` | `a2a.chain_backend` | the node could not be written: the send is refused, never forwarded without it |

The audit actor is the presenting key's id. Calls without a handle are
unaffected.

## Where the chain shows up

- **Usage rows** carry `chain_id` and `chain_depth`, and `delegator_id` is
  the chain's person. The request log (`GET /admin/api/usage/logs`) shows
  `chain_id` and `chain_depth`; `delegator` keeps its all-scope rule
  ([delegation.md](delegation.md#where-the-person-shows-up)).
- **Traces**: with `observability.otel.traces`, the gateway's spans of a
  chained call carry `einfachllm.chain.id` and `einfachllm.chain.depth`, never
  the person. A chain and its spans find each other even where the client's
  trace broke at a hop; the trace itself stays a correlation label and is
  never read as a chain.
- **Chain nodes** (`a2a_chains`) are kept as long as usage rows
  (`usage_retention_days`), then deleted (`a2a_chains.purge`). Node ids and
  handles are random, so a deleted node reopens nothing.
