# Gateway-held Responses state (`previous_response_id`)

Native Responses targets relay `previous_response_id` opaquely and the upstream
provider owns the conversation. Translated Chat-Completions targets keep no
server-side response state, so the gateway can own it instead when
`runtime.responses_state.enabled` is on. While it is off (the default), such a
model refuses `previous_response_id` with a `400`.

## Configuration

```yaml
runtime:
  responses_state:
    enabled: true          # default false
    ttl_seconds: 86400     # default 86400 (1s .. 30d)
```

Enabling requires `EINFACHLLM_MASTER_KEY`; without a cipher the feature fails
closed with `503 service_unavailable` instead of storing content in the clear.
Both fields are ordinary reloadable runtime settings (the `runtime` section,
not one of the protected `access`/`governance` sections): a change is picked up
by `POST /admin/reload` without a restart.

## Scope and behaviour

- One state owner per model. A model whose region-eligible targets are all
  translated uses the gateway store; an all-native model keeps provider state.
  A model mixing native and translated targets refuses `previous_response_id`
  with a `400` and asks for full `input` or a dedicated model.
- `store` defaults to `true`; `store: false` accepts and reconstructs a previous
  turn (if one is named) but persists nothing for the new response.
- A translated response carries `"store"`, echoes `"previous_response_id"`, and
  the HTTP response has `X-EinfachLLM-Response-State: gateway|none`. Native
  targets report `provider` when the feature is enabled.
- Storing is best effort: if the snapshot cannot be stored (database error,
  the size cap, or the key/team revoked while the request ran) the answer is
  still served but does not claim storage. A buffered response then reports
  `"store": false` and `X-EinfachLLM-Response-State: none`. A stream reports
  `"store": false` on its terminal `response.completed`/`response.incomplete`
  event; its header and earlier lifecycle events are already sent and still
  say `gateway`/`true`, so a streaming client should read the terminal event.
  A follow-up naming that id gets the unknown/expired `400`.
- `/v1/models` (and `/v1/models/{model}`) expose `"response_state":
  "gateway" | "provider" | "none"` per model over the caller-eligible targets.
- The gateway stores the raw `input` items and guarded `output` items as one
  snapshot per `resp_...` id, scoped to the owning team and key rotation
  lineage. Another key/team gets `403 permission_error`; an unknown or expired
  id gets `400 invalid_request_error` asking for the full conversation in
  `input`. `instructions` are not carried across turns (OpenAI semantics).
- Rows are encrypted (AES-256-GCM under a domain-separated HKDF key derived
  from the master key, AAD binds id + owner), expire after the TTL, are capped
  at 1000 per scope (oldest evicted) and 16 MiB per snapshot. A periodic sweep,
  team deletion, and revocation of the last live key in a lineage purge them.
  A key counts as live while it is not revoked and not expired (the same
  expiry boundary as authentication), so an expired rotation predecessor does
  not keep a lineage's state.
- A store, a key revocation or rotation and a team deletion are serialized per
  key lineage and per team (Postgres advisory locks; SQLite write transactions
  are already serial). A store re-checks inside its transaction that the team
  exists and the lineage still has a live key, so a request admitted before a
  revocation or team deletion cannot write a transcript after that purge.

## Storage

Table `response_state` (migration `c7e4a9d2b615`): `response_id` primary key,
`team_id`, `scope_kind`, `scope_id`, `model`, ciphertext `body`, `created_at`,
`expires_at`. Key rotation reuses the same `scope_id` (the lineage root), so a
rotated key continues the conversation; revoking the last live key of the
lineage deletes its rows.
