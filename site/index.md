---
layout: page
title: einfachllm – LLM- und Agent-Gateway zum Selbstbetrieb
titleTemplate: false
description: einfachllm ist das Open-Source-LLM- und Agent-Gateway für OpenAI- und Anthropic-Clients, MCP und A2A — mit Rate-Limits, Budgets, Organisationshierarchie, Audit, SSO und Secret-Management in der freien Version. Selbst gehostet, EU-souverän, ohne Telemetrie.
---

<script setup>
import { withBase } from "vitepress";
</script>

<div class="landing">

  <section class="landing-hero">
    <p class="landing-kicker">Open-Source LLM- &amp; Agent-Gateway</p>
    <h1>Ihre Agenten.<br>Ein Zugang.</h1>
    <p class="landing-tagline">
      Ein Endpunkt für OpenAI- und Anthropic-Clients, MCP-Tools und
      A2A-Agenten — mit Rate-Limits, Budgets, Organisationshierarchie, Audit,
      SSO und Secret-Management. <strong>Alles in der freien Version.</strong>
      Selbst gehostet, EU-souverän, ohne Telemetrie.
    </p>
    <div class="landing-actions">
      <a class="landing-btn landing-btn-brand" href="en/reference/quickstart">In 5 Minuten starten</a>
      <a class="landing-btn" href="en/reference/introduction">Was ist ein LLM-Gateway? (englisch)</a>
      <a class="landing-btn" href="#architektur">Architektur ansehen</a>
      <a class="landing-btn" href="https://github.com/einfachllm/einfachllm">GitHub</a>
    </div>
    <ul class="landing-badges">
      <li>OpenAI-API</li>
      <li>Anthropic-API</li>
      <li>MCP</li>
      <li>A2A</li>
      <li>Selbst gehostet</li>
      <li>AGPL-3.0</li>
    </ul>
  </section>

  <UmbrellaViz lang="de" />

  <nav class="landing-pills" aria-label="Abschnitte">
    <a href="#formate">OpenAI &amp; Anthropic</a>
    <a href="#kostenlos">Community Edition</a>
    <a href="#architektur">Architektur</a>
    <a href="#konsole">Die Konsole</a>
    <a href="#deployment">Deployment</a>
  </nav>

  <section class="landing-section" id="formate">
    <p class="landing-kicker">Zwei Formate, ein Gateway</p>
    <h2>Base-URL tauschen. Fertig.</h2>
    <p class="landing-lede">
      Anwendungen sprechen weiter die OpenAI-API, Claude Code und das
      Anthropic-SDK die Messages-API. einfachllm übersetzt zwischen beiden —
      welches Modell antwortet, entscheidet die Konfiguration, nicht der Code.
    </p>
    <div class="landing-code-grid">
      <div class="landing-code">
        <div class="landing-code-head"><span>OpenAI-Format</span><code>/v1/chat/completions · /v1/responses</code></div>
<pre v-pre><code><span class="tok-k">from</span> openai <span class="tok-k">import</span> OpenAI
client = OpenAI(
    base_url=<span class="tok-s">"https://llm.ihre-firma.eu/v1"</span>,
    api_key=<span class="tok-s">"ein_…"</span>,
)
client.chat.completions.create(
    model=<span class="tok-s">"mistral-large"</span>, messages=[…])</code></pre>
      </div>
      <div class="landing-code">
        <div class="landing-code-head"><span>Anthropic-Format</span><code>/v1/messages</code></div>
<pre v-pre><code><span class="tok-c"># Claude Code, Anthropic-SDK, Agent-Frameworks</span>
<span class="tok-k">export</span> ANTHROPIC_BASE_URL=<span class="tok-s">https://llm.ihre-firma.eu</span>
<span class="tok-k">export</span> ANTHROPIC_AUTH_TOKEN=<span class="tok-s">ein_…</span>
claude
<span class="tok-c"># Antwort von Claude, Bedrock — oder per</span>
<span class="tok-c"># Übersetzung von jedem OpenAI-kompatiblen Modell</span></code></pre>
      </div>
    </div>
    <div class="landing-chips">
      <span class="landing-chips-label">Dahinter:</span>
      <span>OpenAI-kompatibel</span><span>Anthropic</span><span>Azure OpenAI</span>
      <span>AWS Bedrock</span><span>Google Vertex</span><span>Mistral</span>
      <span>Ollama</span><span>vLLM</span><span>MCP-Server</span><span>A2A-Agenten</span>
    </div>
  </section>

  <section class="landing-section" id="kostenlos">
    <p class="landing-kicker">Community Edition</p>
    <h2>Governance ist frei.</h2>
    <p class="landing-lede">
      Rate-Limits, Budgets, Organisationshierarchie, Audit, SSO/SCIM und
      Secret-Management sind Teil des freien AGPL-Kerns. Für
      Unternehmen mit weitergehenden Anforderungen gibt es
      <a href="editionen">Enterprise-Module, Support und SLA</a>.
    </p>
    <div class="landing-features">
      <div class="landing-feature">
        <h3>Rate-Limits</h3>
        <p>RPM hart, TPM mit Vorab-Reservierung. Benannte Richtlinien pro Key, Mitglied, Team, Modell und Anbieter — exakt über alle Pods mit optionalem Redis.</p>
      </div>
      <div class="landing-feature">
        <h3>Budgets</h3>
        <p>Pro Key, Team und Organisation, mit Zeitfenstern und Reservierung vor dem Upstream-Aufruf. Warnungen per Webhook (Slack, Teams, Mattermost) oder E-Mail.</p>
      </div>
      <div class="landing-feature">
        <h3>Organisationshierarchie</h3>
        <p class="landing-hier"><span>Organisation</span><span>Team</span><span>Mitglied</span><span>API-Key</span></p>
        <p>Rollen pro Team, delegierte Administration, Grenzen, die nach unten nur enger werden.</p>
      </div>
      <div class="landing-feature">
        <h3>Audit</h3>
        <p>Inhaltsfreies Audit-Log mit Hash-Kette zur Manipulationserkennung, Aufbewahrungsfrist, Export, S3-Archiv und SIEM-Anbindung.</p>
      </div>
      <div class="landing-feature">
        <h3>SSO &amp; SCIM</h3>
        <p>OIDC (z. B. Entra ID, ADFS, Okta, Keycloak), IdP-Gruppen → Teams, SCIM-Provisionierung, Passkeys und TOTP für lokale Konten.</p>
      </div>
      <div class="landing-feature">
        <h3>Secret-Management</h3>
        <p>Nur Referenzen in der Konfiguration. Aufgelöst aus Umgebung, verschlüsseltem Speicher, HashiCorp Vault, AWS oder GCP Secret Manager oder Infisical.</p>
      </div>
      <div class="landing-feature">
        <h3>Guardrails</h3>
        <p>PII-Schwärzung, DLP und Inhaltsfilter on-prem — über Prompts, Tool-Aufrufe und Tool-Ergebnisse, pro Team als Richtlinie.</p>
      </div>
      <div class="landing-feature">
        <h3>Routing &amp; Fallback</h3>
        <p>Aliase mit Round-Robin, Priorität, Gewichtung, Least-Busy, Kosten oder Latenz. Retries, Circuit-Breaker und Fallback über Protokolle hinweg.</p>
      </div>
      <div class="landing-feature">
        <h3>EU-Souveränität</h3>
        <p><code>allow_non_eu = false</code> ist ein Mechanismus, keine Empfehlung: Die Organisation setzt die Obergrenze, kein Key kann sie aufweiten.</p>
      </div>
      <div class="landing-feature">
        <h3>MCP- &amp; A2A-Gateway</h3>
        <p>Tool-Server und Agenten hinter denselben Keys, Allowlists pro Tool, Budgets und Audit — Argumente und Inhalte werden nie protokolliert.</p>
      </div>
      <div class="landing-feature">
        <h3>Observability</h3>
        <p>Prometheus <code>/metrics</code>, OTLP-Traces, Langfuse-Export, Latenz aufgeteilt in Gateway und Upstream, Verbrauch pro Stunde.</p>
      </div>
      <div class="landing-feature">
        <h3>Weboberfläche</h3>
        <p>Keys, Modelle, Teams, Verbrauch und Audit im Browser — mit Playground zum Vergleichen von Modellen.</p>
      </div>
    </div>
  </section>

  <section class="landing-section" id="architektur">
    <p class="landing-kicker">Architektur</p>
    <h2>Ein Binary. Jede Anfrage durch dieselbe Prüfkette.</h2>
    <p class="landing-lede">
      einfachllm ist ein einzelnes Rust-Binary. Alle Eingänge — OpenAI,
      Anthropic, MCP und A2A — laufen durch dieselbe Pipeline, bevor ein
      Upstream angesprochen wird. Jede Sicherheitsentscheidung stammt aus
      dem authentifizierten Key in der Datenbank, nie aus Client-Angaben.
    </p>
    <div class="arch" role="figure" aria-label="Architektur: Clients, Eingänge, Prüfkette, Ziele und Datenbasis">
      <div class="arch-col">
        <p class="arch-title">Clients</p>
        <div class="arch-box">Apps &amp; OpenAI-SDKs</div>
        <div class="arch-box">Claude Code &amp; Anthropic-SDK</div>
        <div class="arch-box">Agenten &amp; MCP-Clients</div>
        <div class="arch-box">Menschen im Browser</div>
      </div>
      <div class="arch-col">
        <p class="arch-title">Eingänge</p>
        <div class="arch-box arch-mono">/v1 <small>OpenAI</small></div>
        <div class="arch-box arch-mono">/v1/messages <small>Anthropic</small></div>
        <div class="arch-box arch-mono">/mcp · /a2a <small>Tools &amp; Agenten</small></div>
        <div class="arch-box arch-mono">/admin <small>SPA, SSO, SCIM</small></div>
      </div>
      <div class="arch-col arch-core">
        <p class="arch-title">einfachllm-Prüfkette</p>
        <ol class="arch-pipe">
          <li>Authentifizierung <small>Key · Session · SSO</small></li>
          <li>Modell- &amp; Tool-Freigabe</li>
          <li>Region-Obergrenze <small>allow_non_eu</small></li>
          <li>Rate-Limits</li>
          <li>Budgets &amp; Reservierung</li>
          <li>Guardrails</li>
          <li>Routing, Retry, Fallback</li>
          <li>Streaming &amp; Metering</li>
        </ol>
      </div>
      <div class="arch-col">
        <p class="arch-title">Ziele</p>
        <div class="arch-box">Lokal <small>Ollama · vLLM</small></div>
        <div class="arch-box">EU-Cloud <small>Mistral · Azure EU · Bedrock EU</small></div>
        <div class="arch-box">Weitere Anbieter <small>nur mit Freigabe</small></div>
        <div class="arch-box">MCP-Server · A2A-Agenten</div>
      </div>
      <div class="arch-base">
        <div><strong>Postgres</strong> oder SQLite <small>Keys (gehasht), Tenancy, Metadaten, Verbrauch, Audit</small></div>
        <div><strong>Redis</strong> optional <small>exakte Limits über alle Pods</small></div>
        <div><strong>Secrets</strong> <small>Env · Vault · AWS · GCP · Infisical</small></div>
        <div><strong>Exporte</strong> optional <small>OTLP · Langfuse · SIEM · S3</small></div>
      </div>
    </div>
    <div class="landing-steps">
      <div class="landing-step">
        <h3>Abgelehnt, nicht umgeleitet</h3>
        <p>
          Passt kein zulässiges Ziel, endet die Anfrage mit einer klaren
          Fehlermeldung — vor jedem Upstream-Aufruf. Keine
          stille Weiterleitung an einen anderen Anbieter.
        </p>
      </div>
      <div class="landing-step">
        <h3>Antworten streamen ungepuffert</h3>
        <p>
          Verbrauch, Kosten und Zeit bis zum ersten Token werden im Stream
          mitgelesen und asynchron geschrieben. Der Client wartet nie auf die
          Datenbank.
        </p>
      </div>
      <div class="landing-step">
        <h3>Änderungen ohne Neustart</h3>
        <p>
          Anbieter, Modelle und Aliase sind Datenbank-Einträge mit Versionen.
          Veröffentlichen lädt den Routing-Snapshot auf allen Pods neu —
          per Postgres LISTEN/NOTIFY.
        </p>
      </div>
    </div>
    <p class="landing-followup">
      Details: <a href="en/reference/architecture">Architektur</a>
      · <a href="en/reference/budgets-and-rate-limits">Budgets und Rate-Limits</a>
      · <a href="en/reference/secrets">Secrets</a>
      · <a href="en/reference/compliance">Compliance</a>
    </p>
  </section>

  <section class="landing-section" id="konsole">
    <p class="landing-kicker">Die Konsole</p>
    <h2>Alles im Blick. Ohne Umwege.</h2>
    <p class="landing-lede">
      Schlüssel, Modelle, Verbrauch und Audit in einer Oberfläche — von der
      eigenen Ausgabenübersicht bis zum Team-Budget.
    </p>
    <figure class="landing-frame landing-shot-wide">
      <img :src="withBase('/img/ui-dashboard-de.png')"
           alt="einfachllm-Dashboard: Provider-Status, Anfragen, Kosten, Latenz und Tokens mit Veränderung zum Vortag, Token-Trend nach Modell, Budgets und Anteil lokal vs. Cloud"
           width="2880" height="1866" loading="lazy">
      <figcaption>
        Das Dashboard: Verkehr, Kosten und Zustand aller Teams auf einen Blick,
        im Vergleich zum Vortag. Beispieldaten, Zahlen sind illustrativ.
      </figcaption>
    </figure>
    <div class="landing-grid landing-grid-shots">
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-usage-de.png')"
               alt="Verbrauchsansicht mit Kennzahlen für Ausgaben, Anfragen, Tokens und Latenz sowie Budget-Verbrauch"
               width="2360" height="1040" loading="lazy">
        </div>
        <figcaption>Verbrauchsansicht mit Beispieldaten.</figcaption>
        <h3>Verbrauch und Budgets</h3>
        <p>
          Ausgaben, Anfragen, Tokens und Latenz für den Zeitraum Ihrer Wahl.
          Budgets greifen pro Schlüssel, Team und Organisation —
          serverseitig durchgesetzt.
        </p>
      </figure>
      <figure class="landing-card">
        <div class="landing-frame">
          <img :src="withBase('/img/ui-login-de.png')"
               alt="Anmeldemaske der Weboberfläche mit Benutzername und Passwort"
               width="2360" height="1600" loading="lazy">
        </div>
        <figcaption>Anmeldung mit dem eigenen Konto.</figcaption>
        <h3>Mit dem eigenen Konto</h3>
        <p>
          Anmeldung per Firmen-SSO, Passwort oder Passkey: jede Person sieht
          ihre eigenen Ausgaben, ohne Zugriff auf die Konfiguration zu brauchen.
        </p>
      </figure>
    </div>
    <figure class="landing-card landing-strip">
      <div class="landing-frame">
        <img :src="withBase('/img/ui-usage-models-de.png')"
             alt="Tabelle Nach Modell mit Anfragen, Tokens und Kosten"
             width="1772" height="380" loading="lazy">
      </div>
      <h3>Nach Modell aufgeschlüsselt</h3>
      <p>
        Welches Modell wurde wie oft und zu welchem Kostenpunkt genutzt —
        lokal oder EU-Cloud.
      </p>
    </figure>
  </section>

  <section class="landing-section" id="deployment">
    <p class="landing-kicker">Deployment</p>
    <h2>Ihre Umgebung. Ihre Regeln.</h2>
    <p class="landing-lede">
      Vom Laptop mit SQLite bis Kubernetes mit Postgres und N Replikas —
      dasselbe Binary. Keine SaaS-Abhängigkeit, keine Telemetrie, auch im
      abgeschotteten Netz.
    </p>
    <div class="landing-grid">
      <div class="landing-card">
        <h3>Docker Compose</h3>
        <p>
          Gateway und Postgres auf einem Host, in Minuten einsatzbereit.
        </p>
        <a class="landing-btn" href="en/reference/quickstart">Getting started</a>
      </div>
      <div class="landing-card">
        <h3>Kubernetes per Helm</h3>
        <p>
          Helm-Chart mit Ingress, Autoscaling, externem Postgres und
          Migrations-Job.
        </p>
        <a class="landing-btn" href="en/reference/deploy-kubernetes">Helm-Guide</a>
      </div>
      <div class="landing-card">
        <h3>Betrieb &amp; Konfiguration</h3>
        <p>
          Reload ohne Neustart, Audit, Alerts, Secrets und Backup im
          Betriebshandbuch.
        </p>
        <a class="landing-btn" href="en/reference/operations">Betriebshandbuch</a>
      </div>
    </div>
  </section>

  <section class="landing-cta">
    <h2>Bereit für die erste Anfrage.</h2>
    <p>
      Die Community Edition ist kostenlos unter AGPL-3.0. Wer das Gateway
      betreibt, beginnt bei den ersten Schritten; wer einen Schlüssel
      bekommen hat, im Handbuch. Kommerzielle Lizenz, Enterprise-Module und
      Support: <a href="editionen">Editionen &amp; Support</a>.
    </p>
    <div class="landing-actions">
      <a class="landing-btn landing-btn-brand" href="en/reference/quickstart">Erste Schritte für Betreiber</a>
      <a class="landing-btn" href="handbuch/">Handbuch für Nutzer</a>
    </div>
  </section>

</div>
