// Scenario 07: does the per-model rate limit hold under load?
//
// `fake-limited` carries `model_rate_limits: {total: 600}` (600 requests per
// 60 s, targets/einfachllm/config/einfachllm.yaml). This sends RATE req/s, well above
// it, for DURATION seconds. Expected: about LIMIT_PER_MIN x minutes answered
// 2xx (plus the initial burst a full bucket allows), the rest 429, and no 5xx
// or network errors. A 429 should also be fast; report.md shows both counts.
//
// Knobs: RATE (default 20), DURATION (s, default 180), MODEL (default
// fake-limited), LIMIT_PER_MIN (default 600, only for the expectation line),
// PROMPT_BYTES, MAX_VUS.

import {
  chat, GATEWAY, envInt, envStr, constantRateScenarios, mergeThresholds,
  reportThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 20);
const DURATION = envInt('DURATION', 180);
const MODEL = envStr('MODEL', 'fake-limited');

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, 0),
  thresholds: mergeThresholds(reportThresholds('phase:main'), {
    // Correctness, not speed: a limit must refuse with 429, never fail.
    'status_5xx{phase:main}': ['count==0'],
    'status_network_error{phase:main}': ['count==0'],
    'status_429{phase:main}': ['count>0'],
  }),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, false);
}

export const handleSummary = summary({
  kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: false,
  default_p99_ms: 500, limit_per_min: envInt('LIMIT_PER_MIN', 600),
});
