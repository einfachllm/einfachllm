// Scenario 01: non-streamed chat completions at a constant rate.
//
// Raw gateway throughput and overhead on short answers from the fast profile:
// auth, admission, routing, relay and usage accounting per request.
//
// Knobs: RATE (req/s, default 200), DURATION (s, default 120), WARMUP (s,
// default 30), MODEL (default fake-fast), STREAM (default false),
// PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 500), SLO_ERROR_RATE.

import {
  chat, GATEWAY, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 200);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 30);
const MODEL = envStr('MODEL', 'fake-fast');
const STREAM = envBool('STREAM', false);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP),
  thresholds: mergeThresholds(reportThresholds('phase:main'), sloThresholds('phase:main', 500)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({ kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: STREAM, default_p99_ms: 500 });
