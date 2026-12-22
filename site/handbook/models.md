# Available models

## Which models may I use?

Ask the gateway. The list is already filtered to your key — what you see here
is what you may call:

```bash
curl "$EINFACHLLM_BASE_URL/models" \
  -H "Authorization: Bearer $EINFACHLLM_API_KEY"
```

```json
{
  "object": "list",
  "data": [
    {
      "id": "mistral-large-eu",
      "object": "model",
      "created": 1763078400,
      "owned_by": "einfachllm",
      "kind": "model",
      "region": "eu"
    },
    {
      "id": "fast",
      "object": "model",
      "created": 1763078400,
      "owned_by": "einfachllm",
      "kind": "alias",
      "region": "eu"
    }
  ]
}
```

`created` is the gateway's start time in seconds since 1970 — not a model date.
The card also carries, as far as the gateway knows them: region (`local`, a
continent such as `eu`, or `mixed`), context window, maximum output length, capabilities and prices.

The same key-filtered list appears in the [playground](./playground) once you
load your key there. The **Models** page in the web UI shows the gateway's whole
catalog instead — including models your key may not call.

## Models and aliases

Two kinds of name sit side by side in that list, and the difference matters:

- **A model** (`kind: model`) points at exactly one target at exactly one
  provider.
- **An alias** (`kind: alias`) is a name behind which your operator configured
  one or more targets — say a local model with an EU provider as a fallback.

To your code both look identical: a name in the `model` field. The difference
shows up in operation — with an alias a request can fail over to another target
when the first one does not answer.

::: tip Prefer aliases when they exist
Names like `fast`, `cheap` or `default` are chosen so that the model behind
them can be swapped without you touching any code.
:::

## Which target actually answered?

Successful responses carry the real path in their headers:

```
X-EinfachLLM-Routed-Provider: mistral-eu
X-EinfachLLM-Routed-Model: mistral-large-latest
```

Content-free metadata — useful when you want to know whether a fallback kicked
in.

## A model is missing from the list

One of two reasons:

1. **It is not enabled for your key or your team.** Calling it returns 403
   `model_not_allowed`. The allowlist can be widened for you.
2. **It is not configured in the gateway at all.** Calling it returns 404
   `model_not_found`. A provider or model has to be added to the configuration.

If you need a model that runs in a certain region, your organization may have
closed that region — see [Data protection](./data-protection).
