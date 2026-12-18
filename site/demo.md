---
layout: page
title: einfachllm in 90 seconds – the AI & agent gateway, live
titleTemplate: false
description: Every team ships AI, nobody controls it. Watch einfachllm, the self-hosted AI & agent gateway, put keys, budgets, EU data rules and audit in one place — recorded live from the real console.
image: /video/walkthrough-poster.jpg
---

<script setup>
import { withBase } from "vitepress";
</script>

<div class="landing">

  <section class="landing-hero">
    <p class="landing-kicker">Product demo · 90 seconds</p>
    <h1>Every team ships AI.<br>Nobody controls it.</h1>
    <p class="landing-tagline">
      einfachllm is the self-hosted AI &amp; agent gateway: one door for every
      app, agent and Claude Code session, where you decide who may use which
      model, how much they may spend and whether data may leave the EU.
    </p>
  </section>

  <figure class="landing-frame landing-shot-wide landing-video">
    <video controls playsinline preload="metadata" width="1440" height="900"
           :poster="withBase('/video/walkthrough-poster.jpg')"
           aria-label="Product walkthrough: the problem an AI and agent gateway solves, then a tour of the einfachllm console">
      <source :src="withBase('/video/walkthrough.mp4')" type="video/mp4">
    </video>
    <figcaption>
      Recorded from a running gateway on example data (the demo company
      Muster AG). No sound; captions are in the picture.
    </figcaption>
  </figure>

  <section class="landing-section">
    <div class="landing-steps">
      <div class="landing-step">
        <h3>The problem</h3>
        <p>
          Provider keys in <code>.env</code> files and on laptops, a monthly
          bill nobody can attribute, no proof that data stays in the EU, keys
          that outlive the people who had them, agents calling tools with no
          audit trail.
        </p>
      </div>
      <div class="landing-step">
        <h3>The gateway</h3>
        <p>
          Every request goes through one door you run. Apps change two
          settings — base URL and key — and keep their OpenAI or Anthropic SDK.
          Provider keys never leave the gateway.
        </p>
      </div>
      <div class="landing-step">
        <h3>What you get</h3>
        <p>
          Keys, SSO and SCIM, model access, an EU region ceiling, rate limits,
          budgets, guardrails, routing and fallback, a tamper-evident audit log
          — in the free, open-source core. One Rust binary, no telemetry.
        </p>
      </div>
    </div>
    <div class="landing-actions">
      <a class="landing-btn landing-btn-brand" href="reference/quickstart">Start in 5 minutes</a>
      <a class="landing-btn" href="https://github.com/einfachllm/einfachllm">GitHub</a>
      <a class="landing-btn" href="./">Overview</a>
    </div>
  </section>

</div>
