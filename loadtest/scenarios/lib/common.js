// Shared helpers for the load-test scenarios.
//
// Every scenario reads its knobs from environment variables (k6 -e KEY=VAL,
// passed by run.sh), so a result directory's meta.json fully describes the
// run. Metrics of interest are tagged `phase:main` (warm-up traffic is tagged
// `phase:warmup` and excluded) and, for the stepped scenarios, `step:N` with
// `stage:hold|ramp`; thresholds on those tagged sub-metrics make k6 put them
// in the summary, which tools/report.py reads.

import http from 'k6/http';
import exec from 'k6/execution';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';

export const GATEWAY = __ENV.GATEWAY_URL || 'http://gateway:8000';
export const FAKE = __ENV.FAKE_URL || 'http://fake-llm:9000';
const API_KEY = __ENV.API_KEY || '';

export function envInt(name, dflt) {
  const v = __ENV[name];
  if (v === undefined || v === '') return dflt;
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) throw new Error(`${name} must be an integer, got ${v}`);
  return n;
}

export function envFloat(name, dflt) {
  const v = __ENV[name];
  if (v === undefined || v === '') return dflt;
  const n = parseFloat(v);
  if (Number.isNaN(n)) throw new Error(`${name} must be a number, got ${v}`);
  return n;
}

export function envStr(name, dflt) {
  const v = __ENV[name];
  return v === undefined || v === '' ? dflt : v;
}

// Optional per-target headers. Empty by default, so every other target's
// requests stay byte-for-byte the same. Portkey OSS needs the provider and
// upstream base URL from the client; pass them with k6 -e EXTRA_HEADERS='…'.
let extraHeaders = {};
try {
  extraHeaders = JSON.parse(envStr('EXTRA_HEADERS', '{}'));
} catch (err) {
  throw new Error(`EXTRA_HEADERS must be a JSON object: ${err}`);
}

export function envBool(name, dflt) {
  const v = __ENV[name];
  if (v === undefined || v === '') return dflt;
  return v === '1' || v.toLowerCase() === 'true';
}

// The gateway's own share of each successful request: einfachllm's
// `Server-Timing: gateway;dur=1.2, upstream;dur=0.4` (observability.server_timing:
// arrival until the upstream request is sent).
export const gatewayOverhead = new Trend('gateway_overhead_ms', true);
export const upstreamTtfb = new Trend('upstream_ttfb_ms', true);
export const status2xx = new Counter('status_2xx');
export const status429 = new Counter('status_429');
export const status4xx = new Counter('status_4xx_other');
export const status5xx = new Counter('status_5xx');
export const statusNet = new Counter('status_network_error');

// Built once per VU in the init context: the prompt is the same bytes for
// every request, so the request size is a controlled variable. `PROMPT_EXTRA`
// appends fixed text without changing PROMPT_BYTES, e.g. a guardrail hit.
const PROMPT_BYTES = envInt('PROMPT_BYTES', 512);
const MAX_TOKENS = envInt('MAX_TOKENS', 256);
const PROMPT_EXTRA = envStr('PROMPT_EXTRA', '');
const PROMPT =
  'lorem ipsum dolor sit amet '.repeat(Math.ceil(PROMPT_BYTES / 27)).slice(0, PROMPT_BYTES) +
  PROMPT_EXTRA;

export function chatBody(model, stream) {
  const body = {
    model,
    stream,
    max_tokens: MAX_TOKENS,
    messages: [
      { role: 'system', content: 'You are a load-test target.' },
      { role: 'user', content: PROMPT },
    ],
  };
  if (stream) body.stream_options = { include_usage: true };
  return JSON.stringify(body);
}

const TIMEOUT = envStr('REQUEST_TIMEOUT', '120s');

function parseServerTiming(value) {
  const out = {};
  if (!value) return out;
  for (const part of value.split(',')) {
    const m = part.trim().match(/^([a-z]+);dur=([0-9.]+)$/);
    if (m) out[m[1]] = parseFloat(m[2]);
  }
  return out;
}

// One chat completion. `base` is the gateway or, for the baseline, the fake
// itself (which needs no key). Records status counters and the
// Server-Timing split, and checks the body is a complete answer.
export function chat(base, model, stream) {
  const headers = { 'Content-Type': 'application/json', ...extraHeaders };
  if (base === GATEWAY) headers.Authorization = `Bearer ${API_KEY}`;
  const res = http.post(`${base}/v1/chat/completions`, chatBody(model, stream), {
    headers,
    timeout: TIMEOUT,
    responseCallback: http.expectedStatuses({ min: 200, max: 299 }),
  });
  if (res.status === 0) statusNet.add(1);
  else if (res.status < 300) status2xx.add(1);
  else if (res.status === 429) status429.add(1);
  else if (res.status < 500) status4xx.add(1);
  else status5xx.add(1);

  if (res.status >= 200 && res.status < 300) {
    const st = parseServerTiming(res.headers['Server-Timing']);
    if (st.gateway !== undefined) gatewayOverhead.add(st.gateway);
    if (st.upstream !== undefined) upstreamTtfb.add(st.upstream);
  }
  check(res, {
    'status is 2xx': (r) => r.status >= 200 && r.status < 300,
    'complete answer': (r) => {
      if (r.status < 200 || r.status >= 300 || !r.body) return false;
      return stream ? r.body.includes('data: [DONE]') : r.body.includes('"choices"');
    },
  });
  return res;
}

export const TREND_STATS = ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)', 'p(99)', 'p(99.9)', 'count'];

// Sub-metrics a report needs, filtered by `filter` (e.g. 'phase:main'). An
// always-true threshold is what makes k6 compute and export a sub-metric.
export function reportThresholds(filter) {
  const f = `{${filter}}`;
  return {
    [`http_req_duration${f}`]: ['max>=0'],
    [`http_req_waiting${f}`]: ['max>=0'],
    [`http_req_failed${f}`]: ['rate>=0'],
    [`http_reqs${f}`]: ['count>=0'],
    [`gateway_overhead_ms${f}`]: ['max>=0'],
    [`upstream_ttfb_ms${f}`]: ['max>=0'],
    [`status_2xx${f}`]: ['count>=0'],
    [`status_429${f}`]: ['count>=0'],
    [`status_4xx_other${f}`]: ['count>=0'],
    [`status_5xx${f}`]: ['count>=0'],
    [`status_network_error${f}`]: ['count>=0'],
  };
}

// The pass/fail criteria of a run (SLO_* env). A failed threshold makes k6
// exit 99; run.sh records it and carries on with the next run.
export function sloThresholds(filter, defaultP99Ms) {
  const f = `{${filter}}`;
  const t = {};
  t[`http_req_failed${f}`] = [`rate<=${envFloat('SLO_ERROR_RATE', 0.01)}`];
  t[`http_req_duration${f}`] = [`p(99)<=${envInt('SLO_P99_MS', defaultP99Ms)}`];
  return t;
}

export function mergeThresholds(...maps) {
  const out = {};
  for (const m of maps) {
    for (const [k, v] of Object.entries(m)) out[k] = (out[k] || []).concat(v);
  }
  return out;
}

// A warm-up scenario (tagged phase:warmup) followed by the measured one
// (phase:main), both at constant arrival rate: the request rate is the
// independent variable, so a slow gateway shows up as latency and dropped
// iterations instead of silently lowering the load (coordinated omission).
// `expectSeconds` is the expected request duration: the VUs k6 creates up
// front are twice rate x duration (Little's law with headroom), since VUs
// initialised mid-run arrive late and count as dropped iterations.
export function constantRateScenarios(fn, rate, duration, warmup, expectSeconds = 0.05) {
  const maxVUs = envInt('MAX_VUS', 2000);
  const littles = Math.ceil(rate * Math.max(expectSeconds, 0.1) * 2) + 10;
  const preAllocatedVUs = Math.min(maxVUs, envInt('PRE_VUS', littles));
  const scenarios = {};
  if (warmup > 0) {
    scenarios.warmup = {
      executor: 'constant-arrival-rate',
      exec: fn,
      rate,
      timeUnit: '1s',
      duration: `${warmup}s`,
      preAllocatedVUs,
      maxVUs,
      tags: { phase: 'warmup' },
    };
  }
  scenarios.main = {
    executor: 'constant-arrival-rate',
    exec: fn,
    rate,
    timeUnit: '1s',
    duration: `${duration}s`,
    startTime: `${warmup}s`,
    preAllocatedVUs,
    maxVUs,
    tags: { phase: 'main' },
  };
  return scenarios;
}

// Stepped load: STEPS plateaus, each reached by a RAMP-second ramp and held
// for HOLD seconds, the level going start, start+step, … Used with
// ramping-arrival-rate (level = req/s) and ramping-vus (level = VUs).
export function steppedStages(start, step, steps, ramp, hold) {
  const stages = [];
  for (let i = 0; i < steps; i++) {
    const level = start + i * step;
    stages.push({ target: level, duration: `${ramp}s` });
    stages.push({ target: level, duration: `${hold}s` });
  }
  return stages;
}

// Tag the current VU's metrics with the step and stage it is in, from the
// scenario's own start time (so setup time does not shift the windows).
export function tagStep(ramp, hold, steps) {
  const elapsed = (Date.now() - exec.scenario.startTime) / 1000;
  const period = ramp + hold;
  const idx = Math.min(steps - 1, Math.floor(elapsed / period));
  const within = elapsed - idx * period;
  exec.vu.metrics.tags.step = String(idx);
  exec.vu.metrics.tags.stage = within < ramp ? 'ramp' : 'hold';
}

export function stepThresholds(steps) {
  let t = {};
  for (let i = 0; i < steps; i++) {
    t = mergeThresholds(t, reportThresholds(`step:${i},stage:hold`));
  }
  return t;
}

// The resolved plan of a stepped scenario, for the report: one entry per
// step with its target level and hold time.
export function stepPlan(start, step, steps, hold) {
  const out = [];
  for (let i = 0; i < steps; i++) out.push({ step: i, target: start + i * step, hold_seconds: hold });
  return out;
}

// handleSummary factory. `plan` is the scenario's resolved parameters (after
// env defaults), written next to k6's own data so tools/report.py never
// re-derives a default:
//   { kind: 'constant'|'stepped', unit: 'req/s'|'VUs', model, stream,
//     target, main_seconds, steps: [...stepPlan], slo: {p99_ms, error_rate} }
// Output: the full k6 data + plan as JSON at SUMMARY_PATH (set by run.sh),
// and a compact stdout block.
export function summary(plan) {
  const full = Object.assign(
    { slo: { p99_ms: envInt('SLO_P99_MS', plan.default_p99_ms || 1000), error_rate: envFloat('SLO_ERROR_RATE', 0.01) } },
    plan,
  );
  return (data) => writeSummary(data, full);
}

function writeSummary(data, plan) {
  const out = {};
  const path = __ENV.SUMMARY_PATH;
  data.loadtest_plan = plan;
  if (path) out[path] = JSON.stringify(data, null, 2);
  const m = data.metrics;
  const line = (name) => {
    const v = m[name] && m[name].values;
    if (!v) return '';
    return `${name}: ${Object.entries(v)
      .map(([k, x]) => `${k}=${typeof x === 'number' ? Math.round(x * 100) / 100 : x}`)
      .join(' ')}\n`;
  };
  out.stdout =
    '\n==== k6 summary (all phases; see report.md for the measured phase) ====\n' +
    ['http_reqs', 'http_req_duration', 'http_req_failed', 'dropped_iterations', 'gateway_overhead_ms', 'vus_max']
      .map(line)
      .join('') +
    Object.entries(data.root_group.checks || {})
      .map(([, c]) => `check "${c.name}": ${c.passes} passed, ${c.fails} failed\n`)
      .join('');
  return out;
}
