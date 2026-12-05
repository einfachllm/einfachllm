// Scenario 09: non-streamed chat completions on a budgeted path at a constant
// rate — exercises the budget admission hot path (SpendCache + singleflight +
// Meter holds) without tripping the ceiling.
//
// `fake-budgeted` carries a high-ceiling `budget_policy` with rolling (`day`)
// and calendar (`calendar_month`) windows (`targets/einfachllm/config/einfachllm.yaml`).
// To exercise team + member + model budgets together (as in issue #46), run with:
//   LOADTEST_TEAM=loadtest-budgeted LOADTEST_USER=loadtest-budgeted-svc ./run.sh run 09 -p small
// Compare `runtime.caches.budget_spend_ttl_seconds: 0` (live SUM(cost) per
// request) against the default `5.0` to measure Postgres CPU and p99 latency.
//
// Knobs: RATE (req/s, default 200), DURATION (s, default 120), WARMUP (s,
// default 30), MODEL (default fake-budgeted), STREAM (default false),
// PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 500), SLO_ERROR_RATE.

import {
  chat, GATEWAY, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 200);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 30);
const MODEL = envStr('MODEL', 'fake-budgeted');
const STREAM = envBool('STREAM', false);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP),
  thresholds: mergeThresholds(reportThresholds('phase:main'), sloThresholds('phase:main', 500)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({
  kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION,
  model: MODEL, stream: STREAM, default_p99_ms: 500,
});
