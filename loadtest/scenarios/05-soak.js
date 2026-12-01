// Scenario 05: soak, a moderate constant rate for a long time.
//
// Finds what only time shows: memory growth, connection or file-handle leaks,
// a database that slows down as the usage tables grow. Read stats.csv (the
// gateway's memory over time) and compare the latency of the first and the
// last minutes in report.md.
//
// Knobs: RATE (req/s, default 100), DURATION (s, default 3600), WARMUP (s,
// default 30), MODEL (default fake-realistic), STREAM (default true),
// PROMPT_BYTES, MAX_VUS, SLO_P99_MS (default 3500), SLO_ERROR_RATE.
//
// The duration is split into SLICES (default 6) windows, each tagged
// `step:N,stage:hold`, so the report shows whether latency drifts.

import {
  chat, GATEWAY, envInt, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, stepThresholds, summary, stepPlan, TREND_STATS,
} from './lib/common.js';
import exec from 'k6/execution';

const RATE = envInt('RATE', 100);
const DURATION = envInt('DURATION', 3600);
const WARMUP = envInt('WARMUP', 30);
const MODEL = envStr('MODEL', 'fake-realistic');
const STREAM = envBool('STREAM', true);
const SLICES = envInt('SLICES', 6);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP, 2.5),
  thresholds: mergeThresholds(
    reportThresholds('phase:main'),
    sloThresholds('phase:main', 3500),
    stepThresholds(SLICES),
  ),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  if (exec.scenario.name === 'main') {
    const elapsed = (Date.now() - exec.scenario.startTime) / 1000;
    const idx = Math.min(SLICES - 1, Math.floor(elapsed / (DURATION / SLICES)));
    exec.vu.metrics.tags.step = String(idx);
    exec.vu.metrics.tags.stage = 'hold';
  }
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({
  kind: 'stepped', unit: 'req/s', model: MODEL, stream: STREAM, default_p99_ms: 3500,
  target: RATE, main_seconds: DURATION, steps: stepPlan(RATE, 0, SLICES, DURATION / SLICES),
});
