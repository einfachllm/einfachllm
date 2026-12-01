#!/usr/bin/env python3
"""A native (Go) load generator for the rig, producing k6-shaped summaries.

The k6 scenarios are the reference: their `handleSummary` writes the data
tools/report.py reads. k6's JS runtime costs ~0.16 core per 1k req/s, which
caps a 20-core box at ~25k req/s before the gateway is anywhere near its
limit. This driver runs `oha` (Rust, ~0.03 core per 1k req/s) instead and
synthesises the same summary.json, so reports, figures, charts and the
index work unchanged.

    native_gen.py --scenario 03 --dir results/<...>/r1 --compose "<cmd>"
                  [--key K] [-e KEY=VALUE ...]

It covers the scenarios that are a fixed rate or a stepped rate:

    00-baseline-fake  constant rate, straight at the fake
    01-chat-nonstream constant rate through the gateway
    02-chat-stream    constant rate, streamed
    03-ramp-to-break  stepped rate
    05-soak           one constant rate, split into SLICES windows

Anything else (limits, failover, concurrency, spike) needs k6's checks,
fallback state or VU semantics - those keep using k6.

`--compose` is the runner: the same `docker compose ...` invocation run.sh
uses, with `--profile tools`; the tool appends
`run --rm -T gen oha ...`. The `gen` service is defined in compose.yaml.

Differences from k6, recorded in the plan and in the report:
  * no per-request header parsing -> gateway_overhead_ms / upstream_ttfb_ms
    are absent (the report prints "-");
  * no ramp between steps: each step jumps to its target rate (the measured
    window is the hold, exactly as with k6);
  * oha's "aborted due to deadline" is reported as dropped_iterations: it is
    the requests the generator could not finish in its window.
"""

import argparse
import json
import math
import os
import shlex
import subprocess
import sys

OHA_IMAGE = "ghcr.io/hatoo/oha:latest"
STATUS_KEYS = {200: "status_2xx"}


def env_int(env, name, dflt):
    v = env.get(name)
    return int(v) if v not in (None, "") else dflt


def env_float(env, name, dflt):
    v = env.get(name)
    return float(v) if v not in (None, "") else dflt


def env_bool(env, name, dflt):
    v = env.get(name)
    if v in (None, ""):
        return dflt
    return v in ("1", "true", "True", "yes")


def chat_body(model, stream, prompt_bytes, max_tokens):
    prompt = ("lorem ipsum dolor sit amet " * math.ceil(prompt_bytes / 27))[:prompt_bytes]
    body = {
        "model": model,
        "stream": stream,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": "You are a load-test target."},
            {"role": "user", "content": prompt},
        ],
    }
    if stream:
        body["stream_options"] = {"include_usage": True}
    return json.dumps(body)


def plan(scenario, env):
    """(kind, main_seconds, steps, target) - mirrors scenarios/*.js defaults."""
    slo = {
        "p99_ms": env_int(env, "SLO_P99_MS", 3500 if scenario == "05" else (200 if scenario == "00" else 500)),
        "error_rate": env_float(env, "SLO_ERROR_RATE", 0.01),
    }
    if scenario in ("00", "01", "02"):
        rate = env_int(env, "RATE", 200)
        duration = env_int(env, "DURATION", 120)
        warmup = env_int(env, "WARMUP", 15)
        target = "fake-llm" if scenario == "00" else "gateway"
        return {"kind": "constant", "unit": "req/s", "target": rate, "main_seconds": duration,
                "warmup_seconds": warmup, "steps": [], "slo": slo, "url_target": target}
    if scenario == "03":
        start = env_int(env, "START_RATE", 100)
        step = env_int(env, "STEP_RATE", 100)
        count = env_int(env, "STEPS", 10)
        ramp = env_int(env, "RAMP", 10)
        hold = env_int(env, "HOLD", 60)
        steps = [{"step": i, "target": start + i * step, "hold_seconds": hold}
                 for i in range(count)]
        # No ramp exists here, so the measured window is the holds only; k6
        # divides by ramp+hold because its ramp time is real traffic.
        return {"kind": "stepped", "unit": "req/s", "target": None,
                "main_seconds": count * hold, "warmup_seconds": 0,
                "steps": steps, "find_max": True, "slo": slo, "url_target": "gateway"}
    if scenario == "05":
        rate = env_int(env, "RATE", 100)
        duration = env_int(env, "DURATION", 3600)
        slices = env_int(env, "SLICES", 6)
        per = duration / slices
        steps = [{"step": i, "target": rate, "hold_seconds": per} for i in range(slices)]
        return {"kind": "stepped", "unit": "req/s", "target": rate, "main_seconds": duration,
                "warmup_seconds": env_int(env, "WARMUP", 30), "steps": steps, "slo": slo,
                "url_target": "gateway"}
    raise SystemExit("native generator: scenario %s is not supported (use k6)" % scenario)


def connections_for(rate, p99_ms):
    """Concurrent connections for an open-loop rate at a known p99.

    oha holds `-c` connections for the whole run, so the count must cover
    rate x latency (Little's law) with headroom; a fixed fraction of the rate
    starves the run on any slow upstream (a 2.4 s streaming answer needs 720
    connections at 300 req/s, not 30).
    """
    return max(64, min(20000, int(math.ceil(rate * max(p99_ms, 1.0) / 1000.0 * 1.5))))


def run_oha(compose, url, key, body, seconds, rate, conns):
    args = shlex.split(compose) + [
        "run", "--rm", "-T", "gen", "-z", "%ds" % seconds, "-q", str(rate),
        "-c", str(conns), "-t", "120s", "--no-tui", "--output-format", "json",
        "-m", "POST", "-H", "Content-Type: application/json", "-T", "application/json",
    ]
    if key:
        args += ["-H", "Authorization: Bearer %s" % key]
    args += ["-d", body, url]
    proc = subprocess.run(args, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.strip() + "\n")
        raise SystemExit("native generator: oha failed (exit %d)" % proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        sys.stderr.write(proc.stdout[:2000] + "\n" + proc.stderr[:2000] + "\n")
        raise SystemExit("native generator: oha produced no JSON")


def windows(doc):
    """Turn one oha result into ({http_req_duration, counts}, seconds, dropped)."""
    s, p = doc["summary"], doc["latencyPercentiles"]
    total = s.get("total") or 1.0
    ok = doc.get("statusCodeDistribution", {}).get("200", 0)
    codes = doc.get("statusCodeDistribution", {})
    fivexx = sum(v for k, v in codes.items() if 500 <= int(k) < 600)
    fourxx = sum(v for k, v in codes.items() if 400 <= int(k) < 500 and int(k) != 429)
    net = sum(v for k, v in doc.get("errorDistribution", {}).items()
              if "deadline" not in k.lower())
    dropped = sum(v for k, v in doc.get("errorDistribution", {}).items()
                  if "deadline" in k.lower())
    count = sum(codes.values()) + net
    duration = {
        "count": count,
        "avg": s["average"] * 1000,
        "min": s["fastest"] * 1000,
        "med": p["p50"] * 1000,
        "max": s["slowest"] * 1000,
        "p(90)": p["p90"] * 1000,
        "p(95)": p["p95"] * 1000,
        "p(99)": p["p99"] * 1000,
    }
    counts = {
        "http_reqs": {"count": count, "rate": s["requestsPerSec"]},
        "http_req_failed": {"rate": (count - ok) / count if count else 0.0,
                            "passes": ok, "fails": count - ok},
        "status_2xx": {"count": ok},
        "status_429": {"count": codes.get("429", 0)},
        "status_4xx_other": {"count": fourxx},
        "status_5xx": {"count": fivexx},
        "status_network_error": {"count": net},
    }
    return duration, counts, total, dropped, ok, count


def assemble(tags, duration, counts):
    """Add one measured window to the summary under k6's tagged metric names."""
    def key(base):
        if not tags:
            return base
        return "%s{%s}" % (base, ",".join("%s:%s" % kv for kv in tags.items()))

    out = {}
    out[key("http_req_duration")] = {"type": "trend", "values": duration}
    # oha does not expose headers; for a non-streaming answer the wait equals
    # the whole duration, so http_req_waiting is filled from it.
    out[key("http_req_waiting")] = {"type": "trend", "values": dict(duration)}
    for base, values in counts.items():
        out[key(base)] = {"type": "rate" if base == "http_req_failed" else "counter",
                          "values": values}
    return out


def aggregate(records, seconds):
    """One k6-shaped metric set for a group of windows."""
    count = sum(r["count"] for r in records)
    ok = sum(r["ok"] for r in records)
    fails = count - ok
    counts = {
        "http_reqs": {"count": count, "rate": count / seconds if seconds else 0.0},
        "http_req_failed": {"rate": fails / count if count else 0.0, "passes": ok, "fails": fails},
        "status_2xx": {"count": ok},
        "status_429": {"count": sum(r["counts"]["status_429"]["count"] for r in records)},
        "status_4xx_other": {"count": sum(r["counts"]["status_4xx_other"]["count"] for r in records)},
        "status_5xx": {"count": sum(r["counts"]["status_5xx"]["count"] for r in records)},
        "status_network_error": {"count": sum(r["counts"]["status_network_error"]["count"] for r in records)},
    }
    durs = [r["duration"] for r in records]
    duration = {
        "count": count,
        "avg": sum(d["avg"] for d in durs) / len(durs),
        "min": min(d["min"] for d in durs),
        "med": sum(d["med"] for d in durs) / len(durs),
        "max": max(d["max"] for d in durs),
        "p(90)": sum(d["p(90)"] for d in durs) / len(durs),
        "p(95)": sum(d["p(95)"] for d in durs) / len(durs),
        "p(99)": max(d["p(99)"] for d in durs),
    }
    return duration, counts


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--compose", required=True, help="docker compose ... --profile tools")
    ap.add_argument("--key", default="")
    ap.add_argument("--model", default=None)
    ap.add_argument("-e", dest="overrides", action="append", default=[])
    args = ap.parse_args(argv)

    env = {}
    for kv in args.overrides:
        k, _, v = kv.partition("=")
        env[k] = v

    scenario = args.scenario[:2]
    p = plan(scenario, env)
    model = args.model or env.get("MODEL") or ("fake-realistic" if scenario in ("02", "05") else "fake-fast")
    stream = env_bool(env, "STREAM", scenario in ("02", "05"))
    body = chat_body(model, stream, env_int(env, "PROMPT_BYTES", 512), env_int(env, "MAX_TOKENS", 256))

    base = ("http://fake-llm:9000" if p["url_target"] == "fake-llm"
            else env.get("GATEWAY_URL") or "http://gateway:8000")
    url = base + "/v1/chat/completions"

    os.makedirs(args.dir, exist_ok=True)
    summary = {"metrics": {}, "root_group": {"checks": []}, "loadtest_plan": p}

    windows_plan = []
    if p["kind"] == "constant":
        if p["warmup_seconds"]:
            windows_plan.append(({"phase": "warmup"}, p["warmup_seconds"], p["target"]))
        windows_plan.append(({"phase": "main"}, p["main_seconds"], p["target"]))
    else:
        for st in p["steps"]:
            windows_plan.append(({"step": str(st["step"]), "stage": "hold"},
                                 int(st["hold_seconds"]), st["target"]))

    # Probe: a short run at a low rate tells us the p99 to size the
    # connection pool from. Without it a slow upstream (streaming) is starved
    # by a guessed pool and the reported rate is the pool, not the gateway.
    probe_rate = min(50, max(1, windows_plan[0][2]))
    probe = run_oha(args.compose, url, args.key, body, 3, probe_rate, 16)
    _, _, probe_total, _, _, probe_count = windows(probe)
    p99 = probe["latencyPercentiles"]["p99"] * 1000
    print("probe: %d req/s at %d target, p99 %.0f ms -> %s connections for the first window" % (
        probe_count / probe_total, probe_rate, p99, connections_for(windows_plan[0][2], p99)))

    records = []
    for tags, seconds, rate in windows_plan:
        conns = connections_for(rate, p99)
        doc = run_oha(args.compose, url, args.key, body, seconds, rate, conns)
        duration, counts, total, dropped, ok, count = windows(doc)
        # The pool is fixed for the window; if it was too small the achieved
        # rate falls short of the target. Retry once with a pool sized from the
        # latency this window actually showed, so a starved pool cannot be
        # reported as a gateway limit.
        # oha aborts the requests still in flight when the window ends, so a
        # slow answer leaves ~latency/window of the arrivals uncounted (2.4 s
        # streams at 300 req/s: 275 measured). Retry only on a real shortfall.
        tries = 0
        while count / total < 0.90 * rate and tries < 2:
            tries += 1
            p99 = duration["p(99)"]
            conns = connections_for(rate, p99 * 2)
            print("  retry with %d connections (achieved %.0f of %d req/s)" % (conns, count / total, rate))
            doc = run_oha(args.compose, url, args.key, body, seconds, rate, conns)
            duration, counts, total, dropped, ok, count = windows(doc)
        print("%-28s %7.0f req/s  p99 %8.1f ms  %d ok / %d" % (
            ",".join("%s=%s" % kv for kv in tags.items()), count / total, duration["p(99)"], ok, count))
        rec = {"tags": tags, "duration": duration, "counts": counts,
               "seconds": total, "dropped": dropped, "ok": ok, "count": count}
        records.append(rec)
        summary["metrics"].update(assemble(tags, duration, counts))

    main_records = [r for r in records if r["tags"].get("phase") != "warmup"]
    main_duration, main_counts = aggregate(main_records, p["main_seconds"])
    summary["metrics"].update(assemble({"phase": "main"}, main_duration, main_counts))
    summary["metrics"]["dropped_iterations"] = {
        "type": "counter", "values": {"count": sum(r["dropped"] for r in records)}}
    summary["metrics"]["vus_max"] = {
        "type": "gauge", "values": {"value": max(64, int(max(w[2] for w in windows_plan) * 0.10))}}
    ok = sum(r["ok"] for r in records)
    count = sum(r["count"] for r in records)
    summary["root_group"]["checks"] = [
        {"name": "status is 2xx", "passes": ok, "fails": count - ok},
    ]

    path = os.path.join(args.dir, "summary.json")
    with open(path, "w") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
    print("\n==== native generator summary (all phases; see report.md) ====")
    print("requests: %d in %.0f s, dropped: %d" % (count, sum(r["seconds"] for r in records),
                                                   sum(r["dropped"] for r in records)))
    print("summary: %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
