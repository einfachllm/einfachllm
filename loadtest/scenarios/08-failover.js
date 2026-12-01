// Scenario 08: fallback under load.
//
// The alias `fake-failover` targets fake-flaky (every fifth request answers
// 500) and then fake-fast. With fallback on, the client must see no errors at
// all; the price is the latency of the failed attempt, and once the flaky
// provider's circuit breaker opens, traffic skips it entirely. fake-stats
// before/after in the result directory shows how many requests reached each
// fake profile and how many errors were injected.
//
// Knobs: RATE (default 100), DURATION (s, default 120), WARMUP (s, default
// 15), MODEL (default fake-failover), STREAM (default false), PROMPT_BYTES,
// MAX_VUS, SLO_P99_MS (default 500), SLO_ERROR_RATE (default 0).

import {
  chat, GATEWAY, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 100);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 15);
const MODEL = envStr('MODEL', 'fake-failover');
const STREAM = envBool('STREAM', false);
if (!__ENV.SLO_ERROR_RATE) __ENV.SLO_ERROR_RATE = '0';

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP),
  thresholds: mergeThresholds(reportThresholds('phase:main'), sloThresholds('phase:main', 500)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({ kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: STREAM, default_p99_ms: 500 });
