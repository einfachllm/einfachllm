---
layout: page
# `dark` applies the default theme's dark palette: this page is dark in both modes.
pageClass: home-page dark
title: einfachllm – the self-hosted LLM and agent gateway
titleTemplate: false
description: Connect every agentic workflow in one place. einfachllm is the self-hosted, open-source gateway for OpenAI and Anthropic compatible providers, your own models, MCP and A2A — with team limits, budgets, SSO and audit in the free version. No telemetry.
---

<script setup>
import { useData } from "vitepress";
import GitHubStar from "./.vitepress/theme/GitHubStar.vue";
import HomeDoor from "./.vitepress/theme/HomeDoor.vue";
import HomeIcon from "./.vitepress/theme/HomeIcon.vue";
import InstallTabs from "./.vitepress/theme/InstallTabs.vue";
import LivePreview from "./.vitepress/theme/LivePreview.vue";
const { theme } = useData();
</script>

<div class="home">

  <section class="home-hero">
    <HomeDoor />
    <div class="home-wrap">
      <h1>Connect every agentic workflow in one place</h1>
      <p class="home-lede">
        One self-hosted gateway for your apps, coding agents, MCP tools and
        A2A agents. Set team limits and budgets, sign in with SSO, and use any
        OpenAI or Anthropic compatible provider or your own models.
      </p>
      <div class="home-actions">
        <a class="home-btn home-btn-light" href="#install">Install einfachllm</a>
        <a class="home-btn home-btn-quiet" href="#live">{{ theme.livePreview ? "Try the live preview" : "See the console" }}</a>
        <GitHubStar />
      </div>
      <ul class="home-facts">
        <li><HomeIcon name="openai" :size="18" />OpenAI</li>
        <li><HomeIcon name="claude" :size="18" />Anthropic</li>
        <li><HomeIcon name="googlegemini" :size="18" />Vertex AI</li>
        <li><HomeIcon name="amazonwebservices" :size="18" />Bedrock</li>
        <li><HomeIcon name="ollama" :size="18" />Ollama</li>
        <li><HomeIcon name="lock" :size="18" />No telemetry</li>
      </ul>
    </div>
  </section>

  <section class="home-wrap home-install" id="install">
    <div>
      <h2>Running in two commands</h2>
      <p class="home-sub">
        One binary for Linux, macOS and Windows, or a container. Then change
        the base URL and the key in the tools you already use.
        <a href="reference/quickstart">Quickstart</a>
      </p>
    </div>
    <InstallTabs />
  </section>

  <section class="home-wrap home-live" id="live">
    <h2>{{ theme.livePreview ? "Try the real console" : "One console for all of it" }}</h2>
    <p v-if="theme.livePreview" class="home-sub">
      Send a prompt, create a key, add a team. It runs in your browser on
      example data, with nothing to install.
      <a href="demo">Or watch the 90-second demo</a>
    </p>
    <p v-else class="home-sub">
      Keys, models, spend and audit in one interface, from your own usage to
      the team budget. <a href="demo">Watch the 90-second demo</a>
    </p>
    <LivePreview />
  </section>

  <section class="home-wrap home-features" id="features">
    <h2>einfachllm is <span class="home-nowrap">enterprise-grade</span> AI software</h2>
    <p class="home-sub">
      Limits, budgets, SSO, audit and guardrails are all part of the free
      edition. Example data shown. <a href="editions">Editions and support</a>
    </p>
    <div class="home-tiles">
      <article class="home-tile home-tile-half">
        <div class="home-view home-view-roomy">
          <div class="home-budget"><b>Muster AG</b><span>€1,412 of €2,500</span><i style="--used: 56%"></i></div>
          <div class="home-budget home-budget-high"><b>Engineering</b><span>€836 of €1,000</span><i style="--used: 84%"></i></div>
          <div class="home-budget"><b>Support</b><span>€430 of €700</span><i style="--used: 61%"></i></div>
          <div class="home-budget"><b>Legal</b><span>€146 of €500</span><i style="--used: 29%"></i></div>
        </div>
        <h3>Limits and budgets per team</h3>
        <p>Cap spend, requests and tokens for an organization, a team or a member. The gateway reserves budget before the call goes out. <a href="reference/budgets-and-rate-limits">Budgets and rate limits</a></p>
      </article>
      <article class="home-tile home-tile-half home-tile-light">
        <div class="home-view home-route" aria-hidden="true">
          <span class="home-node"><HomeIcon name="user" :size="22" /></span>
          <svg viewBox="0 0 60 200" preserveAspectRatio="none"><path d="M0 100H60" /></svg>
          <span class="home-node home-node-big"><img src="/logo-light.svg" alt="" width="46" height="46"></span>
          <svg class="home-fan" viewBox="0 0 100 200" preserveAspectRatio="none"><path d="M0 100C60 100 50 25 100 25" /><path class="home-hot" d="M0 100C50 100 50 75 100 75" /><path d="M0 100C50 100 50 125 100 125" /><path d="M0 100C60 100 50 175 100 175" /></svg>
          <span class="home-targets">
            <span class="home-node"><HomeIcon name="openai" /></span>
            <span class="home-node home-node-on"><HomeIcon name="claude" /></span>
            <span class="home-node"><HomeIcon name="googlegemini" /></span>
            <span class="home-node"><HomeIcon name="ollama" /></span>
          </span>
        </div>
        <h3>Routing with fallback</h3>
        <p>Priority, balanced, weighted, or a decision model that reads the prompt. If a provider fails, the next one you allowed takes over. <a href="reference/routing">Routing</a></p>
      </article>
      <article class="home-tile">
        <div class="home-view">
          <div class="home-row"><code>/v1/chat/completions</code><em>OpenAI</em></div>
          <div class="home-row"><code>/v1/messages</code><em>Anthropic</em></div>
          <div class="home-row"><code>/mcp</code><em>Tools</em></div>
          <div class="home-row"><code>/a2a/{agent}</code><em>Agents</em></div>
        </div>
        <h3>One API for everything</h3>
        <p>OpenAI and Anthropic formats, MCP tools and A2A agents behind the same key.</p>
      </article>
      <article class="home-tile">
        <div class="home-view">
          <div class="home-row"><HomeIcon name="openai" :size="17" />gpt-5.5<em>OpenAI</em></div>
          <div class="home-row"><HomeIcon name="claude" :size="17" />claude-opus<em>Anthropic</em></div>
          <div class="home-row"><HomeIcon name="googlegemini" :size="17" />gemini-pro<em>Vertex AI</em></div>
          <div class="home-row"><HomeIcon name="amazonwebservices" :size="17" />claude-bedrock-eu<em>Bedrock</em></div>
          <div class="home-row"><HomeIcon name="ollama" :size="17" />lokal-llama-70b<em>self-hosted</em></div>
        </div>
        <h3>Any model, cloud or local</h3>
        <p>Hosted providers and self-hosted models in one catalog, under names you choose.</p>
      </article>
      <article class="home-tile">
        <div class="home-view">
          <div class="home-row">ml-engineers<HomeIcon name="arrow" :size="16" /><strong>Engineering</strong></div>
          <div class="home-row">service-desk<HomeIcon name="arrow" :size="16" /><strong>Support</strong></div>
          <div class="home-row">counsel<HomeIcon name="arrow" :size="16" /><strong>Legal</strong></div>
          <div class="home-row home-row-note">Entra ID, Okta, Keycloak, ADFS</div>
        </div>
        <h3>SSO and SCIM</h3>
        <p>Your identity provider’s groups become teams. <a href="reference/sso">SSO</a></p>
      </article>
      <article class="home-tile home-tile-half">
        <div class="home-view">
          <div class="home-row home-row-dot">key.mint<span>mara</span><code>9c1e…42</code></div>
          <div class="home-row home-row-dot">policy.activate<span>mara</span><code>e07b…a9</code></div>
          <div class="home-row home-row-dot">team.suspend<span>jonas</span><code>51fd…0c</code></div>
          <div class="home-row home-row-dot">key.rotate<span>mara</span><code>b83a…7e</code></div>
        </div>
        <h3>Tamper-evident audit log</h3>
        <p>Security-relevant changes are recorded in a hash chain you can export to your SIEM or S3. <a href="reference/compliance">Compliance</a></p>
      </article>
      <article class="home-tile home-tile-half">
        <div class="home-view home-view-roomy">
          <p class="home-redacted">Refund <mark>[REDACTED:PERSON]</mark>, IBAN <mark>[REDACTED:iban]</mark>, and send the receipt to <mark>[REDACTED:email]</mark>.</p>
        </div>
        <h3>Guardrails, no telemetry</h3>
        <p>Redact personal data inside your own network. einfachllm never phones home. <a href="reference/guardrails">Guardrails</a></p>
      </article>
    </div>
  </section>

  <section class="home-wrap home-history" id="history">
    <h2>How it grew</h2>
    <p class="home-sub">
      Every release widens the umbrella. Press play to watch the gateway grow
      from its first release, or pick a version to see what it brought.
      <a href="reference/changelog">Release notes</a>
    </p>
    <ReleaseUmbrella />
  </section>

  <section class="home-end">
    <div class="home-wrap">
      <h2>Open the door</h2>
      <div class="home-actions">
        <a class="home-btn home-btn-dark" href="reference/quickstart">Read the quickstart</a>
        <a class="home-btn home-btn-white" href="handbook/">User handbook</a>
        <GitHubStar />
      </div>
    </div>
  </section>

</div>
