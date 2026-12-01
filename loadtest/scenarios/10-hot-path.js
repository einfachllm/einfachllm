// Scenario 10: the full admission path, one request at a time.
//
// The other scenarios isolate throughput. This one keeps every control the
// deployment actually runs enabled, so each request walks the whole path:
//
//   key lookup in Postgres (hashed key) -> model allowlist -> region ceiling
//   -> Redis rpm bucket -> Postgres budget spend read -> guardrail scan and
//   redaction of the request text -> upstream -> usage write -> exporters
//
// It must be driven with a key of the hot-path team (`loadtest-hot`), whose
// seed attaches a guardrail policy, an rpm limit policy and a money budget
// (targets/einfachllm/config/einfachllm.yaml):
//
//   LOADTEST_TEAM=loadtest-hot LOADTEST_USER=loadtest-hot-svc \
//     ./run.sh run 10 -p medium --replicas 2
//
// The prompt carries an email and an IBAN, so the guardrail regex step
// matches and redacts on every request instead of only scanning. Answers come
// from `fake-realistic` and are streamed, so the run also holds open streams
// and reports time to first token. Compare against `01` on the plain team
// (`loadtest`) for the price of the extra controls — that comparison is the
// point of the scenario, not the absolute rate.
//
// Knobs: RATE (default 50), DURATION (s, default 120), WARMUP (s, default 15),
// MODEL (default fake-realistic), STREAM (default true), PROMPT_BYTES,
// PROMPT_EXTRA (default: one email + one IBAN), ANSWER_SECONDS (default 2.5,
// sizes the VU pool for a realistic answer), MAX_VUS, SLO_P99_MS (default
// 3000, a realistic answer is ~2.3 s), SLO_ERROR_RATE.

import {
  chat, GATEWAY, envInt, envFloat, envStr, envBool, constantRateScenarios,
  mergeThresholds, reportThresholds, sloThresholds, summary, TREND_STATS,
} from './lib/common.js';

const RATE = envInt('RATE', 50);
const DURATION = envInt('DURATION', 120);
const WARMUP = envInt('WARMUP', 15);
const MODEL = envStr('MODEL', 'fake-realistic');
const STREAM = envBool('STREAM', true);
if (!__ENV.PROMPT_EXTRA) {
  __ENV.PROMPT_EXTRA = ' Bitte an jane.doe@example.com senden, IBAN DE89370400440532013000.';
}

export const options = {
  scenarios: constantRateScenarios('run', RATE, DURATION, WARMUP, envFloat('ANSWER_SECONDS', 2.5)),
  thresholds: mergeThresholds(
    reportThresholds('phase:main'),
    sloThresholds('phase:main', envInt('SLO_P99_MS', 3000)),
  ),
  summaryTrendStats: TREND_STATS,
};

export function run() {
  chat(GATEWAY, MODEL, STREAM);
}

export const handleSummary = summary({
  kind: 'constant', unit: 'req/s', target: RATE, main_seconds: DURATION, model: MODEL, stream: STREAM,
  default_p99_ms: 3000,
});
