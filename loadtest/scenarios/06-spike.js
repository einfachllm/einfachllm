// Scenario 06: a sudden spike and the recovery after it.
//
// BASE_RATE for BEFORE seconds, a jump to SPIKE_RATE within 5 s, held for
// SPIKE seconds, a drop back to BASE_RATE, held for AFTER seconds. Steps:
// 0 = before, 1 = spike, 2 = after. A healthy gateway shows step 2 latencies
// back at step 0's level; a backlog or a leak shows up as a step 2 that
// stays slow.
//
// Knobs: BASE_RATE (default 100), SPIKE_RATE (default 1000), BEFORE (s,
// default 60), SPIKE (s, default 30), AFTER (s, default 60), MODEL (default
// fake-fast), STREAM (default false), PROMPT_BYTES, MAX_VUS, SLO_P99_MS
// (default 500), SLO_ERROR_RATE.

import exec from 'k6/execution';
import {
  chat, GATEWAY, envInt, envStr, envBool, stepThresholds, mergeThresholds,
  reportThresholds, summary, TREND_STATS,
} from './lib/common.js';

const BASE = envInt('BASE_RATE', 100);
const PEAK = envInt('SPIKE_RATE', 1000);
const BEFORE = envInt('BEFORE', 60);
const SPIKE = envInt('SPIKE', 30);
const AFTER = envInt('AFTER', 60);
const EDGE = 5;
const MODEL = envStr('MODEL', 'fake-fast');
const STREAM = envBool('STREAM', false);
const MAX_VUS = envInt('MAX_VUS', 5000);

export const options = {
  scenarios: {
    main: {
      executor: 'ramping-arrival-rate',
      exec: 'run',
      startRate: BASE,
      timeUnit: '1s',
      stages: [
        { target: BASE, duration: `${BEFORE}s` },
        { target: PEAK, duration: `${EDGE}s` },
        { target: PEAK, duration: `${SPIKE}s` },
        { target: BASE, duration: `${EDGE}s` },
        { target: BASE, duration: `${AFTER}s` },
      ],
      preAllocatedVUs: Math.min(MAX_VUS, envInt('PRE_VUS', Math.max(20, Math.ceil(PEAK / 4)))),
      maxVUs: MAX_VUS,
      tags: { phase: 'main' },
    },
  },
  thresholds: mergeThresholds(reportThresholds('phase:main'), stepThresholds(3)),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  const t = (Date.now() - exec.scenario.startTime) / 1000;
  let step;
  let stage = 'hold';
  if (t < BEFORE) step = 0;
  else if (t < BEFORE + EDGE) { step = 1; stage = 'ramp'; }
  else if (t < BEFORE + EDGE + SPIKE) step = 1;
  else if (t < BEFORE + 2 * EDGE + SPIKE) { step = 2; stage = 'ramp'; }
  else step = 2;
  exec.vu.metrics.tags.step = String(step);
  exec.vu.metrics.tags.stage = stage;
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({
  kind: 'stepped', unit: 'req/s', model: MODEL, stream: STREAM, default_p99_ms: 500,
  main_seconds: BEFORE + 2 * EDGE + SPIKE + AFTER,
  steps: [
    { step: 0, label: 'before', target: BASE, hold_seconds: BEFORE },
    { step: 1, label: 'spike', target: PEAK, hold_seconds: SPIKE },
    { step: 2, label: 'after', target: BASE, hold_seconds: AFTER },
  ],
});
