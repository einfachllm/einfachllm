// Scenario 09: does the money budget hold under load?
//
// `fake-budget` carries a model-scope `budget` policy: 10 EUR per day
// (targets/einfachllm/config/einfachllm.yaml), priced at INPUT_PRICE and
// OUTPUT_PRICE per 1M tokens. The fake prices the raw request body at
// `body.len()/4` prompt tokens (fake-llm/src/main.rs) plus one token per
// completion chunk, so the expected answer count is derived from the body
// this scenario actually sends - a longer prompt or another model name moves
// the crossing point, and the assertion moves with it.
//
// A budget is soft: the crossing request finishes and the next one is refused,
// and in-flight requests hold their worst-case cost, so a small overshoot is
// allowed and bounded. The check fails a run that answers less than 90% or
// more than 115% of the expected count, which catches both an early cut-off
// and a budget that never engages.
//
// There is no warm-up on purpose: spend during a warm-up phase would come out
// of the budget before the measured window starts.
//
// Knobs: RATE (default 50), DURATION (s, default 180), MODEL (default
// fake-budget), BUDGET_EUR (default 10), INPUT_PRICE_EUR_PER_MTOK /
// OUTPUT_PRICE_EUR_PER_MTOK (default 120 each), COMPLETION_TOKENS (default 16,
// the fake-fast profile), PROMPT_BYTES, MAX_VUS.

import {
  chat, chatBody, GATEWAY, envInt, envFloat, envStr, constantRateScenarios,
  mergeThresholds, reportThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 50);
const DURATION = envInt('DURATION', 180);
const MODEL = envStr('MODEL', 'fake-budget');
const BUDGET_EUR = envFloat('BUDGET_EUR', 10);
const INPUT_PRICE = envFloat('INPUT_PRICE_EUR_PER_MTOK', 120);
const OUTPUT_PRICE = envFloat('OUTPUT_PRICE_EUR_PER_MTOK', 120);
const COMPLETION_TOKENS = envInt('COMPLETION_TOKENS', 16);
// The same body `run()` sends, built once in the init context.
const PROMPT_TOKENS = Math.floor(chatBody(MODEL, false).length / 4);
const PRICE_PER_REQUEST_EUR = envFloat(
  'PRICE_PER_REQUEST_EUR',
  (PROMPT_TOKENS * INPUT_PRICE + COMPLETION_TOKENS * OUTPUT_PRICE) / 1e6,
);
const EXPECTED_2XX = Math.floor(BUDGET_EUR / PRICE_PER_REQUEST_EUR);

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, 0),
  thresholds: mergeThresholds(reportThresholds('phase:main'), {
    // Correctness, not speed: a spent budget must refuse with 429, never fail.
    'status_5xx{phase:main}': ['count==0'],
    'status_network_error{phase:main}': ['count==0'],
    'status_429{phase:main}': ['count>0'],
    'status_2xx{phase:main}': [
      `count>=${Math.floor(EXPECTED_2XX * 0.9)}`,
      `count<=${Math.ceil(EXPECTED_2XX * 1.15)}`,
    ],
  }),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, false);
}

export const handleSummary = summary({
  kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: false,
  default_p99_ms: 500,
  budget_eur: BUDGET_EUR, price_per_request_eur: PRICE_PER_REQUEST_EUR, expected_2xx: EXPECTED_2XX,
});
