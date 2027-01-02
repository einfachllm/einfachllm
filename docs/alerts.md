# Budget alerts and admin alerts

Budgets enforce silently: without alerts, the first anyone hears of an
exhausted budget is a 429. Budget alerts add the actionable half —
"team X hit 80% of its monthly budget" pushed to a channel someone reads,
before work stops.

Alerts are **opt-in and off by default**. They cover the money windows of the
`budget` policies attached to a **team**, its **members** and an
**organization** — every window of every such policy, so a €500/month calendar
window and a €1500 lifetime window on the same team each alert on their own
thresholds. A **team member** (`user × team`) is a scope of its own, resolved
like the enforcement does: the team's `member_budget_policy`, else the member
budget default; a team that names `unlimited` has no member alerts. Its spend
is per (user, team). A `session` window never raises an alert: it ends with its
session and only refuses. The spend is the enforcement's own read — a team's or
org's lifetime window reads its running counter — and a window whose spend
cannot be read is skipped for that evaluation, never compared as zero.

The same channels can also report [admin events](#admin-events), such as a new
API key.

These are *business* alerts. Operational alerting (error rate, latency, sink
health, auth/429 spikes) ships as a Prometheus rule set — see
[observability.md](observability.md#operational-alert-rules).

## Configuration

Everything lives under `observability.alerts` in `einfachllm.yaml`. Alerts are
active as soon as at least one channel (`webhook` and/or `email`) is configured:

```yaml
observability:
  alerts:
    # Fractions of a budget window that trigger a notification: each in (0, 10]
    # and distinct at whole-percent precision, delivered lowest first. Values
    # above 1 notify on overshoot (budgets are soft; see docs/architecture.md).
    thresholds: [0.8, 1.0]

    # Generic JSON POST. Slack / Mattermost / Teams / ntfy incoming-webhook URLs
    # work as-is: the payload's top-level `text` renders directly. The URL is a
    # bearer credential, so it must be a ${...} secret reference (a literal URL
    # is refused when the metadata is seeded or saved).
    webhook:
      url: ${ALERT_WEBHOOK_URL}   # e.g. https://hooks.slack.com/services/T000/B000/XXXX
      # Optional extra headers; use secret refs so tokens stay out of YAML.
      headers:
        Authorization: Bearer ${ALERT_WEBHOOK_TOKEN}
      timeout_seconds: 10.0

    # Traffic-independent re-evaluation: every N seconds all budgeted scopes are
    # re-checked against persisted spend, so a threshold crossed by the last
    # request before traffic stops still fires. 0 disables (flush-driven only).
    sweep_interval_seconds: 900

    # Email through the shared SMTP relay below.
    email:
      to: [platform-ops@example.com]

# The relay alert emails (and user invites) are sent through — lettre with
# rustls, STARTTLS only (implicit TLS on port 465 is not supported).
runtime:
  smtp:
    host: mail.internal.example
    port: 587
    starttls: true              # disable only for a trusted internal relay
    username: einfachllm
    password: ${SMTP_PASSWORD}
    from_addr: llm-gateway@example.com
    timeout_seconds: 10.0
```

An `email` block without a `runtime.smtp` relay is a validation error. The
older form that spelled the relay inside the block (`host`, `port`,
`username`, `password`, `starttls`, `from_addr`, `timeout_seconds` next to
`to`) is still accepted: such a block keeps its own relay and ignores
`runtime.smtp`.

## Semantics

- **Evaluation** piggybacks the usage writer's flush: after each batch of spend
  updates commits, the touched teams, orgs and team members are compared
  against every window of the `budget` policy they name, on the evaluator's own
  background task. Nothing runs on the request path. A periodic
  **sweep** (`sweep_interval_seconds`, default 15 min) additionally re-checks
  every budgeted scope against persisted spend, so evaluation is not purely
  traffic-driven — a crossing right before traffic stops (or whose flush
  notification was dropped) still fires on the next sweep. The dedup ledger
  makes sweeps idempotent.
- **Fires once** per (scope, threshold, window): dedup is persisted in the
  `alert_states` table, so restarts and multiple pods never re-send the same
  alert. A flush that jumps spend straight past several thresholds fires each
  of them once.
- **A calendar month alerts again in its next month**: the dedup key carries
  the month's first instant (`window_start`), so a `calendar_month` window
  fires once per month rather than once forever. A `lifetime` window never
  resets and carries the empty start (as do rows from before this release).
- **A rolling window re-arms when its spend falls back**: `day`, `week` and
  `month` (30 days) are lookbacks with no reset instant, so they carry the
  empty start too, and a threshold fires again only after the window's spend
  has dropped at least 5 percentage points of the amount below it — so spend
  hovering at the threshold as old usage ages out does not alert every sweep.
- **Re-arms when the window amount changes**: editing the policy's amount
  (including reverting it) lets each threshold fire once more if spend still
  crosses it. The amount is re-read from the database at claim time, so a pod
  that evaluated before the edit cannot re-arm with its stale figure.
  Manually resetting a scope's `spend` in the DB should include deleting its
  `alert_states` rows.
- **Delivery is at-most-once**: the dedup claim commits before the send, and
  each channel gets three attempts with backoff (1 s, then 2 s). A pod crash
  mid-send loses at most that one notification — it never double-posts.
- **Channels fail independently**: a failing webhook never suppresses the
  email (each is attempted with its own retries), and the whole evaluation
  runs on its own background task, never on the request path.
- **Reload**: budget policies and attachments are read from the database on
  every evaluation, so a budget change takes effect without a reload. The evaluator
  itself is built once at boot from the `alerts` section, so editing
  `thresholds` — or adding, removing or editing a *channel*, including the
  `runtime.smtp` relay an email channel sends through — needs a
  **restart**. `POST /admin/reload` reports either edit under
  `restart_required` (`alerts.thresholds`, `alerts.channels`).

## Admin events

The channels can also tell you when somebody uses the admin API for something
worth knowing. Pick the events on the Settings page or in the configuration.
None is on by default:

```yaml
observability:
  alerts:
    webhook:
      url: ${ALERT_WEBHOOK_URL}
    admin_events: [address_changed, admin_address_list, key_created, master_key_attempts]
```

| Event | Sent when |
| --- | --- |
| `address_changed` | a published configuration adds a provider, an MCP server or an agent, or moves one to another address |
| `admin_address_list` | the published [list of allowed admin addresses](admin-auth.md#allowed-addresses) changed, or the correct master key was used from an address outside it (at most once an hour) |
| `key_created` | an API key or an operator token was created, or a key was rotated |
| `master_key_attempts` | five failed attempts to use the master key within ten minutes (at most once an hour) |

Asking for an event without a `webhook` or `email` channel is a validation
error. A change of `admin_events` applies on reload; a change of a channel needs
a restart.

The first event is sent at once. Events within the next 30 seconds are collected
into one message. Failed attempts are counted per pod. Each event is also in the
audit log, which stays the complete record: a message that no channel accepts
after three attempts is dropped and counted in
`einfachllm_sink_dropped_total{sink="alerts"}`.

```json
{
  "event": "admin.activity",
  "text": "einfachllm admin alert: API key created: 'ci' (k_3f2a), team platform, never expires, by user ada from 203.0.113.9.",
  "total": 1,
  "items": [
    {
      "kind": "key_created",
      "text": "API key created: 'ci' (k_3f2a), team platform, never expires, by user ada from 203.0.113.9.",
      "ts": "2026-12-29T09:30:00Z",
      "actor": "user:ada",
      "action": "key.mint",
      "target": "k_3f2a",
      "team_id": "platform",
      "client_ip": "203.0.113.9",
      "request_id": "b0c1…",
      "detail": {"name": "ci", "expires_at": null}
    }
  ]
}
```

`total` counts all events of the message; `items` holds at most 100 of them. The
messages contain names, ids and IP addresses, never a key or a token.

## Alert history

`GET /admin/api/alerts` (requires `analytics:read` at `all` scope — master
key, admin, finops, auditor) lists the fired/re-armed ledger newest first:
scope, threshold, the limit and spend at fire time, and when it fired. This is
a read-only view of the `alert_states` dedup table, so operators can see what
notified without SQL.

## Webhook payload of a budget alert

One POST per fired threshold:

```json
{
  "event": "budget.threshold",
  "text": "einfachllm budget alert: team 'Platform Team' (platform) reached 80% of its calendar_month budget — spend 425.00 of 500.00 (85.0%).",
  "scope": "team",
  "id": "platform",
  "name": "Platform Team",
  "limit": 500.0,
  "spend": 425.0,
  "percentage": 85.0,
  "threshold": 0.8,
  "period": "calendar_month",
  "window_start": "2026-11-01T00:00:00Z"
}
```

`text` is the human-readable summary Slack-compatible receivers render;
the remaining fields are for custom receivers. Emails carry the same
information as plain text. The payload contains ids, names, and amounts —
**never prompt or response content** (the AGENTS.md rule).

## Sovereignty

The only egress is to the operator-configured webhook URL and/or SMTP relay.
Nothing is mandatory, nothing phones home; with no channel configured, the
evaluator is not even constructed.
