import assert from "node:assert/strict";
import { test } from "node:test";
import { integrations, secretSchemes } from "../src/lib/integrations.ts";

const on = (doc) => Object.fromEntries(integrations(doc).map((n) => [n.id, n.on]));
const node = (doc, id) => integrations(doc).find((n) => n.id === id);

test("an empty document lights nothing", () => {
  for (const doc of [{}, null, undefined, "x"]) {
    assert.deepEqual(Object.values(on(doc)).filter(Boolean), []);
  }
});

test("each node reads its own section and nothing else", () => {
  const doc = {
    access: {
      sso: { issuer: "https://idp.example", client_id: "c" },
      scim: { enabled: true },
      webauthn: { rp_id: "gw.example" },
      workload_identity: { issuers: [{ issuer: "k8s" }, { issuer: "gh" }] },
    },
    routing: { providers: [{ id: "a" }, { id: "b" }, { id: "c" }], resilience: { redis: { url: "redis://r" } } },
    upstreams: { mcp: { servers: [{ name: "fs" }] }, a2a: { agents: [] } },
    observability: {
      exporters: { otel: { enabled: false }, langfuse: { enabled: true }, prometheus: { enabled: true } },
      s3_export: { enabled: false },
      audit: { syslog: { host: "log" }, http: null, archive: { enabled: true } },
      alerts: { webhook: null, email: { to: ["ops@example"] } },
    },
  };
  const lit = on(doc);
  assert.equal(lit.sso, true);
  assert.equal(lit.scim, true);
  assert.equal(lit.passkeys, true);
  assert.equal(lit.workload, true);
  assert.equal(lit.delegation, false);
  assert.equal(lit.providers, true);
  assert.equal(lit.mcp, true);
  assert.equal(lit.a2a, false, "an empty agent list is not an integration");
  assert.equal(lit.otel, false);
  assert.equal(lit.langfuse, true);
  assert.equal(lit.prometheus, true);
  assert.equal(lit.s3, false);
  assert.equal(lit.redis, true);
  assert.equal(lit.syslog, true);
  assert.equal(lit.siem, false, "a null sink is not configured");
  assert.equal(lit.archive, true);
  assert.equal(lit.webhook, false);
  assert.equal(lit.email, true);
  assert.equal(node(doc, "providers").detail, "3");
  assert.equal(node(doc, "workload").detail, "2");
});

test("SSO without an issuer and SCIM switched off stay dark", () => {
  const lit = on({ access: { sso: { issuer: "  " }, scim: { enabled: false, token: "t" } } });
  assert.equal(lit.sso, false);
  assert.equal(lit.scim, false);
});

test("Grafana is a second stage that follows Prometheus and links nowhere of its own", () => {
  const off = node({}, "grafana");
  assert.equal(off.via, "prometheus");
  assert.equal(off.on, false);
  assert.equal(node({ observability: { exporters: { prometheus: { enabled: true } } } }, "grafana").on, true);
});

test("secret managers are found by reference scheme anywhere in the document; env is not one", () => {
  const doc = {
    routing: { providers: [{ api_key: "${vault:secret/data/llm#key}" }, { api_key: "${OPENAI_KEY}" }] },
    observability: { exporters: { langfuse: { secret_key: "${awssm:arn:aws:x#k}", public_key: "${env:PK}" } } },
  };
  assert.deepEqual(secretSchemes(doc), ["awssm", "vault"]);
  assert.equal(node(doc, "secrets").on, true);
  assert.equal(node(doc, "secrets").detail, "awssm, vault");
  assert.equal(node({ x: "${PLAIN}" }, "secrets").on, false);
  // The admin forms store pasted keys in the built-in store; that is no Vault.
  assert.equal(node({ routing: { providers: [{ api_key: "${local:providers/a}" }] } }, "secrets").on, false);
});

test("guardrail backends are read from the steps of every policy", () => {
  const doc = {
    governance: {
      guardrails: {
        policies: {
          strict: { steps: [{ type: "regex" }, { type: "presidio" }] },
          injection: { steps: [{ type: "lakera" }] },
          topics: { steps: [{ type: "nemo" }] },
        },
      },
    },
  };
  const lit = on(doc);
  assert.equal(lit.guardrails, true);
  assert.equal(node(doc, "guardrails").detail, "3");
  assert.equal(lit.presidio, true);
  assert.equal(lit.lakera, true);
  assert.equal(lit.nemo, true);
  const regexOnly = on({ governance: { guardrails: { policies: { p: { steps: [{ type: "regex" }] } } } } });
  assert.equal(regexOnly.presidio, false);
  assert.equal(regexOnly.lakera, false);
  assert.equal(regexOnly.nemo, false);
});
