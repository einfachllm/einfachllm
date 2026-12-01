// Scenario 04: how many concurrent open streams the gateway holds.
//
// Closed model on purpose: here the number of in-flight requests is the
// independent variable. Each VU loops long streams from fake-slow (500 ms to
// first token, 200 tokens at 50 ms, ~10.5 s per request), so VUs ≈ open
// streams. STEPS plateaus of START_VUS, START_VUS+STEP_VUS, … VUs; per step the
// report shows time to first token, stream duration and errors, and stats.csv
// the gateway's memory and CPU as the stream count grows.
//
// Knobs: START_VUS (default 100), STEP_VUS (default 200), STEPS (default 6),
// RAMP (s, default 15), HOLD (s, default 60), MODEL (default fake-slow),
// PROMPT_BYTES, SLO_P99_MS (default 12000), SLO_ERROR_RATE.

import {
  chat, GATEWAY, envInt, envStr, steppedStages, tagStep,
  stepThresholds, mergeThresholds, reportThresholds, summary, stepPlan, TREND_STATS,
} from './lib/common.js';

const START = envInt('START_VUS', 100);
const STEP = envInt('STEP_VUS', 200);
const STEPS = envInt('STEPS', 6);
const RAMP = envInt('RAMP', 15);
const HOLD = envInt('HOLD', 60);
const MODEL = envStr('MODEL', 'fake-slow');

export const options = {
  scenarios: {
    main: {
      executor: 'ramping-vus',
      exec: 'run',
      startVUs: 0,
      stages: steppedStages(START, STEP, STEPS, RAMP, HOLD),
      gracefulRampDown: '30s',
      gracefulStop: '30s',
      tags: { phase: 'main' },
    },
  },
  thresholds: mergeThresholds(reportThresholds('phase:main'), stepThresholds(STEPS)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  tagStep(RAMP, HOLD, STEPS);
  chat(GATEWAY, MODEL, true);
}

export const handleSummary = summary({
  kind: 'stepped', find_max: true, unit: 'VUs', model: MODEL, stream: true, default_p99_ms: 12000,
  main_seconds: STEPS * (RAMP + HOLD), steps: stepPlan(START, STEP, STEPS, HOLD),
});
