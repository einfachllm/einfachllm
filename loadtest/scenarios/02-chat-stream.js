// Scenario 02: streamed chat completions at a constant rate.
//
// Realistic streams (fake-realistic: 300 ms to first token, then 100 tokens at
// 20 ms each, ~2.3 s per request). http_req_waiting is the client-seen time to
// first token and http_req_duration the whole stream; whatever either exceeds
// the profile's own timing is the gateway's share. At RATE=50 about 115
// streams are open at any moment.
//
// Knobs: RATE (req/s, default 50), DURATION (s, default 120), WARMUP (s,
// default 30), MODEL (default fake-realistic), STREAM (default true),
// PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 3500), SLO_ERROR_RATE.

import {
  chat, GATEWAY, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 50);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 30);
const MODEL = envStr('MODEL', 'fake-realistic');
const STREAM = envBool('STREAM', true);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP, 2.5),
  thresholds: mergeThresholds(reportThresholds('phase:main'), sloThresholds('phase:main', 3500)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({ kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: STREAM, default_p99_ms: 3500 });
