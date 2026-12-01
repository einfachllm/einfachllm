// Scenario 00: the fake LLM alone, without the gateway.
//
// The ceiling of the test rig itself: k6 straight against the fake. Run it at
// the same RATE/MODEL/STREAM as a gateway scenario; the difference is what the
// gateway costs. If this one already misses its SLO, the rig (k6 or fake
// cores) is the bottleneck and the gateway numbers are not valid.
//
// Knobs: RATE (req/s, default 200), DURATION (s, default 120), WARMUP (s,
// default 15), MODEL (default fake-fast), STREAM (default false),
// PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 200), SLO_ERROR_RATE.

import {
  chat, FAKE, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 200);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 15);
const MODEL = envStr('MODEL', 'fake-fast');
const STREAM = envBool('STREAM', false);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP),
  thresholds: mergeThresholds(reportThresholds('phase:main'), sloThresholds('phase:main', 200)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(FAKE, MODEL, STREAM);
}

export const handleSummary = summary({ kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: STREAM, default_p99_ms: 200 });
