---
layout: page
title: einfachllm – the self-hosted LLM and agent gateway
titleTemplate: false
description: einfachllm is the open-source LLM and agent gateway for OpenAI and Anthropic clients, MCP and A2A — with rate limits, budgets, organizational hierarchy, audit, SSO and secret management in the free version. Self-hosted, no telemetry.
---

<script setup>
import { useData, withBase } from "vitepress";
const { theme } = useData();
</script>

<div class="landing">

  <section class="landing-hero">
    <p class="landing-kicker">Open-source LLM &amp; agent gateway</p>
    <h1>Your agents.<br>One door.</h1>
    <p class="landing-tagline">
      One endpoint for OpenAI and Anthropic clients, MCP tools and A2A
      agents — with rate limits, budgets, organizational hierarchy, audit,
      SSO and secret management. <strong>All in the free version.</strong>
      Self-hosted, no telemetry.
    </p>
    <div class="landing-actions">
      <a class="landing-btn landing-btn-brand" href="reference/quickstart">Start with the quickstart</a>
      <a v-if="theme.livePreview" class="landing-btn" href="#live">Click through the live console</a>
      <a class="landing-btn" href="#demo">Watch the 90-second demo</a>
      <a class="landing-btn" href="reference/introduction">New to gateways? Start here</a>
      <a class="landing-btn" href="#architecture">See the architecture</a>
      <a class="landing-btn" href="https://github.com/einfachllm/einfachllm">GitHub</a>
    </div>
    <ul class="landing-badges">
      <li>OpenAI API</li>
      <li>Anthropic API</li>
      <li>MCP</li>
      <li>A2A</li>
      <li>Self-hosted</li>
      <li>AGPL-3.0</li>
    </ul>
  </section>

  <UmbrellaViz lang="en" />

  <section v-if="theme.livePreview" class="landing-section" id="live">
    <p class="landing-kicker">Try it here</p>
    <h2>The real console. Click around.</h2>
    <p class="landing-lede">
      Send a prompt in the playground and find it under Requests, create a
      key, add a team, filter the dashboard. Nothing to install, no sign-up.
    </p>
    <LivePreview />
    <p class="landing-followup">
      Run it on your own machine: <a href="reference/quickstart">Quickstart</a>
    </p>
  </section>

  <section class="landing-section" id="demo">
    <p class="landing-kicker">See it live</p>
    <h2>The problem, the gateway, the console — in 90 seconds.</h2>
    <p class="landing-lede">
      Why every company that ships AI needs one door for it, then a tour of
      the real console: dashboard, playground, teams and keys, models,
      policies, audit and the EU AI Act overview.
    </p>
    <figure class="landing-frame landing-shot-wide landing-video">
      <video controls playsinline preload="none" width="1440" height="900"
             :poster="withBase('/video/walkthrough-poster.jpg')"
             aria-label="Product walkthrough: the problem an AI and agent gateway solves, then a tour of the einfachllm console">
        <source :src="withBase('/video/walkthrough.mp4')" type="video/mp4">
      </video>
      <figcaption>
        Recorded from a running gateway on example data (the demo company
        Muster AG). No sound; captions are in the picture.
      </figcaption>
    </figure>
    <p class="landing-followup">
      To share it: <a href="demo">the demo on its own page</a>.
    </p>
  </section>

  <nav class="landing-pills" aria-label="Sections">
    <a v-if="theme.livePreview" href="#live">Live console</a>
    <a href="#demo">Demo</a>
    <a href="#formats">OpenAI &amp; Anthropic</a>
    <a href="#included">Community Edition</a>
    <a href="#architecture">Architecture</a>
    <a href="#console">The console</a>
    <a href="#deployment">Deployment</a>
  </nav>

  <section class="landing-section" id="formats">
    <p class="landing-kicker">Two formats, one gateway</p>
    <h2>Swap the base URL. Done.</h2>
    <p class="landing-lede">
      Applications keep speaking the OpenAI API, Claude Code and the
      Anthropic SDK keep speaking the Messages API. einfachllm translates
      between the two — which model answers is a configuration decision, not
      a code change.
    </p>
    <div class="landing-code-grid">
      <div class="landing-code">
        <div class="landing-code-head"><span>OpenAI format</span><code>/v1/chat/completions · /v1/responses</code></div>
<pre v-pre><code><span class="tok-k">from</span> openai <span class="tok-k">import</span> OpenAI
client = OpenAI(
    base_url=<span class="tok-s">"https://llm.your-org.eu/v1"</span>,
    api_key=<span class="tok-s">"ein_…"</span>,
)
client.chat.completions.create(
    model=<span class="tok-s">"mistral-large"</span>, messages=[…])</code></pre>
      </div>
      <div class="landing-code">
        <div class="landing-code-head"><span>Anthropic format</span><code>/v1/messages</code></div>
<pre v-pre><code><span class="tok-c"># Claude Code, Anthropic SDK, agent frameworks</span>
<span class="tok-k">export</span> ANTHROPIC_BASE_URL=<span class="tok-s">https://llm.your-org.eu</span>
<span class="tok-k">export</span> ANTHROPIC_AUTH_TOKEN=<span class="tok-s">ein_…</span>
claude
<span class="tok-c"># answered by Claude, Bedrock — or, translated,</span>
<span class="tok-c"># by any OpenAI-compatible model</span></code></pre>
      </div>
    </div>
    <div class="landing-chips">
      <span class="landing-chips-label">Behind it:</span>
      <span>OpenAI-compatible</span><span>Anthropic</span><span>Azure OpenAI</span>
      <span>AWS Bedrock</span><span>Google Vertex</span><span>Mistral</span>
      <span>Ollama</span><span>vLLM</span><span>MCP servers</span><span>A2A agents</span>
    </div>
  </section>

  <section class="landing-section" id="included">
    <p class="landing-kicker">Community Edition</p>
    <h2>Governance is free.</h2>
    <p class="landing-lede">
      Rate limits, budgets, organizational hierarchy, audit, SSO/SCIM and
      secret management are part of the free AGPL core. For
      companies with further requirements there are
      <a href="editions">enterprise modules, support and SLAs</a>.
    </p>
    <div class="landing-features">
      <div class="landing-feature">
        <h3>Rate limits</h3>
        <p>Hard RPM, TPM with up-front reservation. Named policies per member, team, organization, model and provider — exact across pods with optional Redis.</p>
      </div>
      <div class="landing-feature">
        <h3>Budgets</h3>
        <p>Per member, team and organization, with time windows and a reservation before the upstream call. Alerts via webhook (Slack, Teams, Mattermost) or email.</p>
      </div>
      <div class="landing-feature">
        <h3>Organizational hierarchy</h3>
        <p class="landing-hier"><span>Organization</span><span>Team</span><span>Member</span><span>API key</span></p>
        <p>Per-team roles, delegated administration, limits that only narrow on the way down. An emergency stop refuses every key of a team or organization at once.</p>
      </div>
      <div class="landing-feature">
        <h3>Audit</h3>
        <p>Content-free audit log with a tamper-evident hash chain, retention, export, S3 archive and a SIEM feed.</p>
      </div>
      <div class="landing-feature">
        <h3>SSO &amp; SCIM</h3>
        <p>OIDC (e.g. Entra ID, ADFS, Okta, Keycloak), IdP groups → teams, SCIM provisioning, passkeys and TOTP for local accounts.</p>
      </div>
      <div class="landing-feature">
        <h3>Secret management</h3>
        <p>Only references in the configuration. Resolved from the environment, encrypted storage, HashiCorp Vault, AWS or GCP Secret Manager, or Infisical.</p>
      </div>
      <div class="landing-feature">
        <h3>Guardrails</h3>
        <p>PII redaction, DLP and content filters on-prem — across prompts, tool calls and tool results, as a per-team policy.</p>
      </div>
      <div class="landing-feature">
        <h3>Routing &amp; fallback</h3>
        <p>Aliases with round-robin, priority, weighted, least-busy, cost or latency strategies. Retries, circuit breakers and fallback across protocols.</p>
      </div>
      <div class="landing-feature">
        <h3>Region control</h3>
        <p>All regions are open by default. Close the ones you do not want, for everyone or per organization — the gateway enforces it and no key can widen it.</p>
      </div>
      <div class="landing-feature">
        <h3>MCP &amp; A2A gateway</h3>
        <p>Tool servers and agents behind the same keys, per-tool allowlists, budgets and audit — arguments and content are never logged.</p>
      </div>
      <div class="landing-feature">
        <h3>Observability</h3>
        <p>Prometheus <code>/metrics</code>, OTLP traces, Langfuse export, latency split into gateway and upstream, hourly usage rollups.</p>
      </div>
      <div class="landing-feature">
        <h3>Web UI</h3>
        <p>Keys, models, teams, usage and audit in the browser — with a playground to compare models side by side.</p>
      </div>
    </div>
  </section>

  <section class="landing-section" id="architecture">
    <p class="landing-kicker">Architecture</p>
    <h2>One binary. Every request through the same checks.</h2>
    <p class="landing-lede">
      einfachllm is a single Rust binary. Every ingress — OpenAI, Anthropic,
      MCP and A2A — runs through the same pipeline before any upstream is
      contacted. Every security decision comes from the authenticated key in
      the database, never from client input.
    </p>
    <div class="arch" role="figure" aria-label="Architecture: clients, ingress, policy pipeline, targets and data layer">
      <div class="arch-col">
        <p class="arch-title">Clients</p>
        <div class="arch-box">Apps &amp; OpenAI SDKs</div>
        <div class="arch-box">Claude Code &amp; Anthropic SDK</div>
        <div class="arch-box">Agents &amp; MCP clients</div>
        <div class="arch-box">People in the browser</div>
      </div>
      <div class="arch-col">
        <p class="arch-title">Ingress</p>
        <div class="arch-box arch-mono">/v1 <small>OpenAI</small></div>
        <div class="arch-box arch-mono">/v1/messages <small>Anthropic</small></div>
        <div class="arch-box arch-mono">/mcp · /a2a <small>tools &amp; agents</small></div>
        <div class="arch-box arch-mono">/admin <small>SPA, SSO, SCIM</small></div>
      </div>
      <div class="arch-col arch-core">
        <p class="arch-title">einfachllm pipeline</p>
        <ol class="arch-pipe">
          <li>Authentication <small>key · session · SSO</small></li>
          <li>Model &amp; tool grants</li>
          <li>Region ceiling <small>open regions</small></li>
          <li>Rate limits</li>
          <li>Budgets &amp; reservation</li>
          <li>Guardrails</li>
          <li>Routing, retry, fallback</li>
          <li>Streaming &amp; metering</li>
        </ol>
      </div>
      <div class="arch-col">
        <p class="arch-title">Targets</p>
        <div class="arch-box">Local <small>Ollama · vLLM</small></div>
        <div class="arch-box">EU cloud <small>Mistral · Azure EU · Bedrock EU</small></div>
        <div class="arch-box">Other providers <small>only when allowed</small></div>
        <div class="arch-box">MCP servers · A2A agents</div>
      </div>
      <div class="arch-base">
        <div><strong>Postgres</strong> or SQLite <small>keys (hashed), tenancy, metadata, usage, audit</small></div>
        <div><strong>Redis</strong> optional <small>exact limits across pods</small></div>
        <div><strong>Secrets</strong> <small>env · Vault · AWS · GCP · Infisical</small></div>
        <div><strong>Exports</strong> optional <small>OTLP · Langfuse · SIEM · S3</small></div>
      </div>
    </div>
    <div class="landing-steps">
      <div class="landing-step">
        <h3>Refused, not rerouted</h3>
        <p>
          If no eligible target remains, the request ends with a clear error
          before any upstream call. No silent fallback to a provider it was
          not allowed to reach.
        </p>
      </div>
      <div class="landing-step">
        <h3>Responses stream unbuffered</h3>
        <p>
          Usage, cost and time to first token are read off the stream and
          written asynchronously. The client never waits on the database.
        </p>
      </div>
      <div class="landing-step">
        <h3>Changes without a restart</h3>
        <p>
          Providers, models and aliases are versioned database records.
          Publishing reloads the routing snapshot on every pod — via Postgres
          LISTEN/NOTIFY.
        </p>
      </div>
    </div>
    <p class="landing-followup">
      Details: <a href="reference/architecture">Architecture</a>
      · <a href="reference/budgets-and-rate-limits">Budgets and rate limits</a>
      · <a href="reference/secrets">Secrets</a>
      · <a href="reference/compliance">Compliance</a>
    </p>
  </section>

  <section class="landing-section" id="console">
    <p class="landing-kicker">The console</p>
    <h2>One pane of glass. No detours.</h2>
    <p class="landing-lede">
      Keys, models, spend and audit in one interface — from your personal
      usage view down to the team budget.
    </p>
    <figure class="landing-frame landing-shot-wide">
      <img :src="withBase('/img/ui-dashboard-en.png')"
           alt="einfachllm dashboard: provider health, requests, cost, latency and tokens with the change against the previous day, token trend by model, budgets and the local vs. cloud share"
           width="2880" height="2090" loading="lazy">
      <figcaption>
        The dashboard: traffic, cost and health of every team at a glance,
        compared with the previous day. Example data, figures are illustrative.
      </figcaption>
    </figure>
    <div class="landing-grid landing-grid-shots">
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-usage-en.png')"
               alt="Usage view with figures for spend, requests, tokens and latency plus budget consumption"
               width="2360" height="1040" loading="lazy">
        </div>
        <figcaption>Usage view with example data.</figcaption>
        <h3>Usage and budgets</h3>
        <p>
          Spend, requests, tokens and latency for the window you choose.
          Budgets apply per member, team and organization — enforced
          server-side.
        </p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-login-en.png')"
               alt="Sign-in screen of the web UI with username and password"
               width="2360" height="1600" loading="lazy">
        </div>
        <figcaption>Sign-in with your own account.</figcaption>
        <h3>Sign in with your own account</h3>
        <p>
          Members sign in with company SSO, a password or a passkey and see
          their own spend — no access to the configuration required.
        </p>
      </figure>
    </div>
    <figure class="landing-card landing-strip">
      <div class="landing-frame">
        <img :src="withBase('/img/ui-usage-models-en.png')"
             alt="By-model table with requests, tokens and cost"
             width="1772" height="380" loading="lazy">
      </div>
      <h3>Broken down by model</h3>
      <p>
        Which model was used how often and at what cost — local or EU cloud.
      </p>
    </figure>
    <h3 class="landing-subhead">For the operator</h3>
    <p class="landing-lede">
      Signed in as administrator, the same console runs the gateway:
      organizations, teams, keys, models, policies and the audit trail.
      Example data.
    </p>
    <div class="landing-grid landing-grid-shots">
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-teams-en.png')"
               alt="Teams page: each team with its use case, AI Act risk class, members, keys and spend against its budget"
               width="2880" height="1248" loading="lazy">
        </div>
        <h3>Teams</h3>
        <p>Every team with its use case, AI Act risk class and spend against its budget.</p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-keys-en.png')"
               alt="Keys page: API keys with prefix, team, user, spend, expiry and status"
               width="2880" height="1120" loading="lazy">
        </div>
        <h3>Keys</h3>
        <p>Mint, rotate and revoke keys per team or user. Only the prefix is ever shown again.</p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-models-en.png')"
               alt="Models page: the model catalog with region, provider, prices per million tokens, requests and cost"
               width="2880" height="1310" loading="lazy">
        </div>
        <h3>Models</h3>
        <p>The catalog clients can call, with region, provider, prices and traffic.</p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-policies-en.png')"
               alt="Policies page: versioned budget policies and the teams and organization they are attached to"
               width="2880" height="1956" loading="lazy">
        </div>
        <h3>Policies</h3>
        <p>Named, versioned rate limits, budgets, tool access and response caching, attached to an org, team or user.</p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-audit-en.png')"
               alt="Audit page: admin action log with time, actor, action, team and target, plus the hash-chain integrity check"
               width="2880" height="2076" loading="lazy">
        </div>
        <h3>Audit</h3>
        <p>Who did what, when — exportable as CSV or JSONL, protected by a hash chain.</p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-admin-compliance-en.png')"
               alt="Compliance page: teams grouped by AI Act risk class with use case, Annex III flag and accountable owner"
               width="2880" height="1364" loading="lazy">
        </div>
        <h3>Compliance</h3>
        <p>An EU AI Act overview per team, with the gaps — such as a missing owner — flagged.</p>
      </figure>
    </div>
  </section>

  <section class="landing-section" id="history">
    <p class="landing-kicker">Release history</p>
    <h2>How it grew</h2>
    <p class="landing-lede">
      Every release widens the umbrella. Press play to watch the gateway grow
      from its first release, or pick a version to see what it brought.
    </p>
    <ReleaseUmbrella />
    <p class="landing-followup">
      Every change in detail: <a href="reference/changelog">Release notes</a>
    </p>
  </section>

  <section class="landing-section" id="deployment">
    <p class="landing-kicker">Deployment</p>
    <h2>Your environment. Your rules.</h2>
    <p class="landing-lede">
      From a laptop on SQLite to Kubernetes with Postgres and N replicas —
      the same binary. No SaaS dependency, no telemetry, air-gapped networks
      included.
    </p>
    <div class="landing-grid">
      <div class="landing-card">
        <h3>Docker Compose</h3>
        <p>
          Gateway and Postgres on one host, ready in minutes.
        </p>
        <a class="landing-btn" href="reference/quickstart">Getting started</a>
      </div>
      <div class="landing-card">
        <h3>Kubernetes via Helm</h3>
        <p>
          Helm chart with ingress, autoscaling, external Postgres and a
          migration job.
        </p>
        <a class="landing-btn" href="reference/deploy-kubernetes">Helm guide</a>
      </div>
      <div class="landing-card">
        <h3>Operations &amp; configuration</h3>
        <p>
          Reload without restart, audit, alerts, secrets and backup in the
          operations handbook.
        </p>
        <a class="landing-btn" href="reference/operations">Operations handbook</a>
      </div>
    </div>
  </section>

  <section class="landing-cta">
    <h2>Ready for the first request.</h2>
    <p>
      The Community Edition is free under AGPL-3.0. If you run the gateway,
      begin with getting started; if you were handed a key, the handbook is
      waiting. Commercial license, enterprise modules and support:
      <a href="editions">Editions &amp; support</a>.
    </p>
    <div class="landing-actions">
      <a class="landing-btn landing-btn-brand" href="reference/quickstart">Getting started for operators</a>
      <a class="landing-btn" href="handbook/">User handbook</a>
    </div>
  </section>

</div>
