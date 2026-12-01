// Scenario 03: ramp the request rate step by step until the gateway breaks.
//
// STEPS plateaus at START_RATE, START_RATE+STEP_RATE, … req/s, each reached by
// a RAMP-second ramp and held for HOLD seconds. Every plateau is measured on
// its own (`step:N,stage:hold`); report.md lists achieved rate, p50/p95/p99
// and error rate per step and names the highest step that still met the SLO
// (p99 <= SLO_P99_MS, errors <= SLO_ERROR_RATE, achieved >= 95% of target).
// That step's rate is the sustainable maximum for this resource profile.
//
// Knobs: START_RATE (default 100), STEP_RATE (default 100), STEPS (default
// 10), RAMP (s, default 10), HOLD (s, default 60), MODEL (default fake-fast),
// STREAM (default false), PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 500),
// SLO_ERROR_RATE.
//
// No threshold aborts the run: the steps past the break are the point.

import {
  chat, GATEWAY, envInt, envStr, envBool, steppedStages, tagStep,
  stepThresholds, mergeThresholds, reportThresholds, summary, stepPlan, TREND_STATS,
} from './lib/common.js';

const START = envInt('START_RATE', 100);
const STEP = envInt('STEP_RATE', 100);
const STEPS = envInt('STEPS', 10);
const RAMP = envInt('RAMP', 10);
const HOLD = envInt('HOLD', 60);
const MODEL = envStr('MODEL', 'fake-fast');
const STREAM = envBool('STREAM', false);
const MAX_RATE = START + (STEPS - 1) * STEP;
const MAX_VUS = envInt('MAX_VUS', 5000);

export const options = {
  scenarios: {
    main: {
      executor: 'ramping-arrival-rate',
      exec: 'run',
      startRate: Math.max(1, Math.floor(START / 2)),
      timeUnit: '1s',
      stages: steppedStages(START, STEP, STEPS, RAMP, HOLD),
      preAllocatedVUs: Math.min(MAX_VUS, envInt('PRE_VUS', Math.max(20, Math.ceil(MAX_RATE / 4)))),
      maxVUs: MAX_VUS,
      tags: { phase: 'main' },
    },
  },
  thresholds: mergeThresholds(reportThresholds('phase:main'), stepThresholds(STEPS)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  tagStep(RAMP, HOLD, STEPS);
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({
  kind: 'stepped', find_max: true, unit: 'req/s', model: MODEL, stream: STREAM, default_p99_ms: 500,
  main_seconds: STEPS * (RAMP + HOLD), steps: stepPlan(START, STEP, STEPS, HOLD),
});
