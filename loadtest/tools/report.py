#!/usr/bin/env python3
"""Render and compare load-test results (stdlib only).

    report.py rep DIR        one repetition (results/<run>/rN): writes
                             DIR/report.md and DIR/stats.csv
    report.py run DIR        a run (results/<run>): renders every rN, writes
                             DIR/report.md with the median over repetitions
    report.py compare A B    two runs, A = baseline, B = candidate: medians
                             side by side with the change in percent

Inputs per repetition (written by run.sh): summary.json (k6 handleSummary
data plus the scenario's resolved `loadtest_plan`), meta.json, stats.jsonl
(docker stats samples), fake-stats-{before,after}.json.
"""

import json
import os
import re
import statistics
import sys

# --- k6 summary access ------------------------------------------------------

_SUB = re.compile(r"^([^{]+)\{(.*)\}$")


def _parse_name(name):
    m = _SUB.match(name)
    if not m:
        return name, {}
    tags = {}
    for part in m.group(2).split(","):
        k, _, v = part.partition(":")
        tags[k.strip()] = v.strip()
    return m.group(1), tags


def metric(summary, base, **tags):
    """The `values` of metric `base` restricted to exactly `tags`, or None."""
    for name, m in summary.get("metrics", {}).items():
        b, t = _parse_name(name)
        if b == base and t == tags:
            return m.get("values", {})
    return None


def val(summary, base, key, **tags):
    v = metric(summary, base, **tags)
    if v is None:
        return None
    # A trend without samples (e.g. Server-Timing on the baseline, which
    # bypasses the gateway) reports zeros; that is "no data", not 0 ms.
    if "count" in v and key != "count" and v.get("count") == 0 and "med" in v:
        return None
    return v.get(key)


def window_stats(summary, seconds, **tags):
    """Key figures of one measured window (phase:main, or one step)."""
    count = val(summary, "http_reqs", "count", **tags) or 0
    ok = val(summary, "status_2xx", "count", **tags) or 0
    s = {
        "requests": count,
        "achieved_rps": count / seconds if seconds else None,
        "ok_rps": ok / seconds if seconds else None,
        "error_rate": val(summary, "http_req_failed", "rate", **tags),
        "p50_ms": val(summary, "http_req_duration", "med", **tags),
        "p95_ms": val(summary, "http_req_duration", "p(95)", **tags),
        "p99_ms": val(summary, "http_req_duration", "p(99)", **tags),
        "max_ms": val(summary, "http_req_duration", "max", **tags),
        "ttfb_p50_ms": val(summary, "http_req_waiting", "med", **tags),
        "ttfb_p99_ms": val(summary, "http_req_waiting", "p(99)", **tags),
        "gw_overhead_p50_ms": val(summary, "gateway_overhead_ms", "med", **tags),
        "gw_overhead_p99_ms": val(summary, "gateway_overhead_ms", "p(99)", **tags),
        "upstream_ttfb_p50_ms": val(summary, "upstream_ttfb_ms", "med", **tags),
        "status_2xx": ok,
        "status_429": val(summary, "status_429", "count", **tags) or 0,
        "status_4xx_other": val(summary, "status_4xx_other", "count", **tags) or 0,
        "status_5xx": val(summary, "status_5xx", "count", **tags) or 0,
        "status_network_error": val(summary, "status_network_error", "count", **tags) or 0,
    }
    return s


# --- docker stats -------------------------------------------------------------

_UNITS = {"b": 1, "kb": 1e3, "kib": 1024, "mb": 1e6, "mib": 1024**2, "gb": 1e9, "gib": 1024**3, "tb": 1e12, "tib": 1024**4}


def _bytes(text):
    m = re.match(r"^\s*([0-9.]+)\s*([A-Za-z]+)\s*$", text)
    if not m:
        return None
    return float(m.group(1)) * _UNITS.get(m.group(2).lower(), 1)


def _service(name):
    # einfachllm-loadtest-gateway-1 -> gateway
    m = re.match(r"^einfachllm-loadtest-(.+)-\d+$", name)
    if m:
        return m.group(1)
    # `compose run --rm k6|gen` is named einfachllm-loadtest-<svc>-run-<hash>.
    m = re.match(r"^einfachllm-loadtest-(k6|gen)-run-[0-9a-f]+$", name)
    return m.group(1) if m else name


def load_stats(d):
    path = os.path.join(d, "stats.jsonl")
    rows = []
    if not os.path.exists(path):
        return rows
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except json.JSONDecodeError:
            continue
        used, _, limit = j.get("MemUsage", "").partition("/")
        rows.append({
            "ts": j.get("ts"),
            "name": j.get("Name", ""),
            "service": _service(j.get("Name", "")),
            "cpu_pct": float(j.get("CPUPerc", "0").rstrip("%") or 0),
            "mem_mib": (_bytes(used) or 0) / 1024**2,
            "mem_limit_mib": (_bytes(limit) or 0) / 1024**2,
            "pids": int(j.get("PIDs", "0") or 0),
        })
    return rows


def write_stats_csv(d, rows):
    with open(os.path.join(d, "stats.csv"), "w") as f:
        f.write("ts,name,service,cpu_pct,mem_mib,mem_limit_mib,pids\n")
        for r in rows:
            f.write(f"{r['ts']:.3f},{r['name']},{r['service']},{r['cpu_pct']:.2f},"
                    f"{r['mem_mib']:.1f},{r['mem_limit_mib']:.1f},{r['pids']}\n")


def stats_summary(rows):
    out = {}
    for svc in sorted({r["service"] for r in rows}):
        rs = [r for r in rows if r["service"] == svc]
        # A scaled service has one row per replica per sample. Aggregate by
        # timestamp: CPU and memory are sums over the replicas, so "gateway
        # CPU" is the total, not one instance's share.
        per_ts = {}
        for r in rs:
            per_ts.setdefault(r["ts"], []).append(r)
        cpu = [sum(x["cpu_pct"] for x in xs) for xs in per_ts.values()]
        mem = [sum(x["mem_mib"] for x in xs) for xs in per_ts.values()]
        out[svc] = {
            "cpu_avg_pct": statistics.mean(cpu),
            "cpu_max_pct": max(cpu),
            "mem_first_mib": mem[0],
            "mem_last_mib": mem[-1],
            "mem_max_mib": max(mem),
            "mem_limit_mib": rs[0]["mem_limit_mib"],
            "instances": max(len(xs) for xs in per_ts.values()),
            "samples": len(per_ts),
        }
    return out


# --- one repetition -------------------------------------------------------------


def _load_json(path, default=None):
    try:
        return json.load(open(path))
    except (OSError, json.JSONDecodeError):
        return default


def fake_delta(d):
    before = _load_json(os.path.join(d, "fake-stats-before.json"), {}) or {}
    after = _load_json(os.path.join(d, "fake-stats-after.json"), {}) or {}
    out = {}
    for name, a in (after.get("profiles") or {}).items():
        b = (before.get("profiles") or {}).get(name, {})
        req = a.get("requests", 0) - b.get("requests", 0)
        err = a.get("errors", 0) - b.get("errors", 0)
        if req or err:
            out[name] = {"requests": req, "errors": err}
    return out


def meets_slo(s, slo, target, unit):
    if s["requests"] == 0 or s["p99_ms"] is None:
        return False
    if (s["error_rate"] or 0) > slo["error_rate"]:
        return False
    if s["p99_ms"] > slo["p99_ms"]:
        return False
    if unit == "req/s" and target and s["achieved_rps"] < 0.95 * target:
        return False
    return True


def analyse(d):
    summary = _load_json(os.path.join(d, "summary.json"))
    if summary is None:
        raise SystemExit(f"{d}: no summary.json")
    meta = _load_json(os.path.join(d, "meta.json"), {}) or {}
    plan = summary.get("loadtest_plan", {})
    slo = plan.get("slo", {"p99_ms": 1000, "error_rate": 0.01})
    res = {
        "dir": d,
        "meta": meta,
        "plan": plan,
        "main": window_stats(summary, plan.get("main_seconds"), phase="main"),
        "dropped_iterations": val(summary, "dropped_iterations", "count") or 0,
        "vus_max": val(summary, "vus_max", "max") or val(summary, "vus_max", "value"),
        "checks": summary.get("root_group", {}).get("checks", []),
        "steps": [],
        "best_step": None,
    }
    for st in plan.get("steps") or []:
        s = window_stats(summary, st["hold_seconds"], step=str(st["step"]), stage="hold")
        s.update({"step": st["step"], "label": st.get("label", str(st["step"])), "target": st["target"]})
        s["meets_slo"] = meets_slo(s, slo, st["target"], plan.get("unit"))
        res["steps"].append(s)
    if plan.get("find_max") and res["steps"]:
        # The highest level whose step and every step before it met the SLO.
        best = None
        for s in res["steps"]:
            if not s["meets_slo"]:
                break
            best = s
        res["best_step"] = best
    rows = load_stats(d)
    if rows:
        write_stats_csv(d, rows)
    res["containers"] = stats_summary(rows)
    res["fake"] = fake_delta(d)
    return res


def fmt(v, digits=1):
    if v is None:
        return "–"
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, float):
        if v.is_integer() and abs(v) >= 10:
            return f"{v:,.0f}"
        return f"{v:,.{max(digits, 2) if abs(v) < 10 else digits}f}"
    return f"{v:,}" if isinstance(v, int) else str(v)


def pct(v):
    return "–" if v is None else f"{v * 100:.2f}%"


def overhead_source(meta):
    target = meta.get("target")
    if target == "litellm":
        return "x-litellm-overhead-duration-ms: all processing outside the provider call"
    if target == "kong":
        return "no overhead header exposed by Kong OSS (columns stay empty)"
    if target == "new-api":
        return "no overhead header exposed by New API (columns stay empty)"
    if target == "portkey":
        return "no overhead header exposed by Portkey OSS (columns stay empty)"
    if target == "bifrost":
        return "no overhead header exposed by Bifrost (columns stay empty)"
    return "Server-Timing: arrival until the upstream request is sent"


def ttfb_source(meta):
    if meta.get("target") == "einfachllm":
        return "Server-Timing"
    return "no Server-Timing header, stays empty"


def render_rep(res):
    m, plan, meta = res["main"], res["plan"], res["meta"]
    slo = plan.get("slo", {})
    git = meta.get("git", {})
    host = meta.get("host", {})
    L = []
    L.append(f"# {meta.get('scenario', '?')} – {meta.get('target', 'einfachllm')} – repetition {meta.get('repetition', '?')}")
    L.append("")
    L.append(f"- target **{meta.get('target', 'einfachllm')}**: {meta.get('target_version', '?')}")
    tenv = meta.get("target_env") or {}
    if tenv.get("hot"):
        L.append(f"- **hot path**: guardrail, rpm and budget enabled (team `{tenv.get('team', '?')}`)")
    replicas = meta.get("replicas", 1)
    if replicas and replicas > 1:
        L.append(f"- **{replicas} gateway replicas**; container CPU below is summed across them")
    L.append(f"- profile **{meta.get('profile')}**, git `{(git.get('commit') or '?')[:12]}`"
             f"{' (dirty)' if git.get('dirty') else ''} on `{git.get('branch')}`")
    L.append(f"- {meta.get('started_utc')} → {meta.get('finished_utc')}; host {host.get('cpu_model')}, "
             f"{host.get('logical_cpus')} CPUs, {host.get('mem_total_mib')} MiB, docker {host.get('docker')}")
    L.append(f"- model `{plan.get('model')}`, stream {fmt(plan.get('stream'))}, "
             f"SLO p99 ≤ {slo.get('p99_ms')} ms, errors ≤ {pct(slo.get('error_rate'))}; "
             f"k6 thresholds {'passed' if meta.get('thresholds_passed') else 'FAILED (exit %s)' % meta.get('k6_exit_code')}")
    if meta.get("params"):
        L.append(f"- overrides: {', '.join(f'{k}={v}' for k, v in sorted(meta['params'].items()))}")
    if meta.get("profile_overrides"):
        L.append(f"- profile values overridden: {', '.join(f'{k}={v}' for k, v in sorted(meta['profile_overrides'].items()))}")
    lim = ", ".join(
        f"{c['service']} {c['nano_cpus'] / 1e9:g} CPU on [{c['cpuset']}] / {c['memory'] // 1024**2} MiB"
        for c in meta.get("containers", []))
    if lim:
        L.append(f"- limits as applied by docker: {lim}")
    L.append("")
    if res["dropped_iterations"]:
        L.append(f"> **{res['dropped_iterations']:,} dropped iterations**: k6 could not start requests at the "
                 "target rate (no free VU). Either the gateway was saturated (latency rose), or k6 had too few "
                 "VUs ready (raise PRE_VUS / MAX_VUS) or too little CPU; check the baseline (scenario 00).")
        L.append("")

    L.append("## Measured phase")
    L.append("")
    L.append("| metric | value |")
    L.append("|---|---|")
    target = plan.get("target")
    L.append(f"| requests | {fmt(m['requests'])} in {fmt(plan.get('main_seconds'))} s |")
    L.append(f"| achieved / target rate | {fmt(m['achieved_rps'])} req/s"
             f"{f' / {fmt(target)} req/s' if target and plan.get('kind') == 'constant' else ''} |")
    L.append(f"| successful (2xx) rate | {fmt(m['ok_rps'])} req/s |")
    L.append(f"| error rate | {pct(m['error_rate'])} |")
    L.append(f"| latency p50 / p95 / p99 / max | {fmt(m['p50_ms'])} / {fmt(m['p95_ms'])} / {fmt(m['p99_ms'])} / {fmt(m['max_ms'])} ms |")
    L.append(f"| time to first byte p50 / p99 | {fmt(m['ttfb_p50_ms'])} / {fmt(m['ttfb_p99_ms'])} ms |")
    L.append(f"| gateway overhead p50 / p99 ({overhead_source(meta)}) | {fmt(m['gw_overhead_p50_ms'], 2)} / {fmt(m['gw_overhead_p99_ms'], 2)} ms |")
    L.append(f"| upstream TTFB p50 ({ttfb_source(meta)}) | {fmt(m['upstream_ttfb_p50_ms'], 2)} ms |")
    L.append(f"| status 2xx / 429 / other 4xx / 5xx / network | {fmt(m['status_2xx'])} / {fmt(m['status_429'])} / "
             f"{fmt(m['status_4xx_other'])} / {fmt(m['status_5xx'])} / {fmt(m['status_network_error'])} |")
    L.append(f"| max VUs | {fmt(res['vus_max'])} |")
    if plan.get("limit_per_min"):
        minutes = (plan.get("main_seconds") or 0) / 60
        L.append(f"| expected 2xx under the limit | ≈ {fmt(plan['limit_per_min'] * minutes, 0)} "
                 f"(+ up to one full bucket at start) for {plan['limit_per_min']}/min |")
    if plan.get("expected_2xx"):
        L.append(f"| expected 2xx under the budget | ≈ {fmt(plan['expected_2xx'], 0)} "
                 f"({fmt(plan.get('budget_eur'), 2)} at {fmt(plan.get('price_per_request_eur'), 5)} per request), "
                 "plus bounded overshoot |")
    L.append("")

    if res["steps"]:
        unit = plan.get("unit")
        L.append(f"## Steps (target in {unit}; hold windows only)")
        L.append("")
        L.append("| step | target | achieved req/s | p50 ms | p95 ms | p99 ms | TTFB p99 ms | gw overhead p99 ms | errors | SLO |")
        L.append("|---|---|---|---|---|---|---|---|---|---|")
        for s in res["steps"]:
            L.append(f"| {s['label']} | {fmt(s['target'])} | {fmt(s['achieved_rps'])} | {fmt(s['p50_ms'])} | "
                     f"{fmt(s['p95_ms'])} | {fmt(s['p99_ms'])} | {fmt(s['ttfb_p99_ms'])} | "
                     f"{fmt(s['gw_overhead_p99_ms'], 2)} | {pct(s['error_rate'])} | {'ok' if s['meets_slo'] else '**miss**'} |")
        L.append("")
        b = res["best_step"]
        if b:
            L.append(f"**Highest level meeting the SLO: {fmt(b['target'])} {unit}** "
                     f"({fmt(b['achieved_rps'])} req/s achieved, p99 {fmt(b['p99_ms'])} ms).")
        elif plan.get("find_max"):
            L.append("**No step met the SLO** – start lower (START_RATE / START_VUS) or loosen SLO_P99_MS.")
        L.append("")

    if res["containers"]:
        L.append("## Containers (docker stats over the whole run; CPU in % of one core, memory without page cache)")
        L.append("")
        L.append("| service | CPU avg | CPU max | mem first | mem last | mem max | mem limit |")
        L.append("|---|---|---|---|---|---|---|")
        for svc, c in res["containers"].items():
            limit_total = c["mem_limit_mib"] * c.get("instances", 1)
            L.append(f"| {svc} | {fmt(c['cpu_avg_pct'])}% | {fmt(c['cpu_max_pct'])}% | {fmt(c['mem_first_mib'])} MiB | "
                     f"{fmt(c['mem_last_mib'])} MiB | {fmt(c['mem_max_mib'])} MiB | {fmt(limit_total, 0)} MiB |")
        L.append("")
        gw = res["containers"].get("gateway")
        if gw and gw["mem_limit_mib"] and gw["mem_max_mib"] > 0.9 * gw["mem_limit_mib"] * gw.get("instances", 1):
            L.append("> The gateway came within 10% of its memory limit (summed over replicas).")
            L.append("")

    if res["fake"]:
        L.append("## Requests that reached the fake LLM (whole run, warm-up included)")
        L.append("")
        L.append("| profile | requests | injected errors |")
        L.append("|---|---|---|")
        for name, f in sorted(res["fake"].items()):
            L.append(f"| {name} | {fmt(f['requests'])} | {fmt(f['errors'])} |")
        L.append("")

    if res["checks"]:
        L.append("## Checks (whole run, warm-up included)")
        L.append("")
        for c in res["checks"]:
            L.append(f"- {c.get('name')}: {c.get('passes', 0):,} passed, {c.get('fails', 0):,} failed")
        L.append("")
    return "\n".join(L)


def cmd_rep(d):
    res = analyse(d)
    open(os.path.join(d, "report.md"), "w").write(render_rep(res) + "\n")
    return res


# --- a run (all repetitions) ---------------------------------------------------

KEYS = [
    ("achieved_rps", "req/s"), ("ok_rps", "2xx/s"), ("error_rate", "err"),
    ("p50_ms", "p50"), ("p95_ms", "p95"), ("p99_ms", "p99"), ("ttfb_p99_ms", "ttfb p99"),
    ("gw_overhead_p50_ms", "gw p50"), ("gw_overhead_p99_ms", "gw p99"),
]


def rep_dirs(run_dir):
    if os.path.exists(os.path.join(run_dir, "summary.json")):
        return [run_dir]
    reps = sorted(
        (os.path.join(run_dir, n) for n in os.listdir(run_dir) if re.match(r"^r\d+$", n)),
        key=lambda p: int(os.path.basename(p)[1:]),
    )
    reps = [r for r in reps if os.path.exists(os.path.join(r, "summary.json"))]
    if not reps:
        raise SystemExit(f"{run_dir}: no repetitions with a summary.json")
    return reps


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def figures(res):
    """The flat key figures of one repetition, for medians and comparison."""
    f = {k: res["main"][k] for k, _ in KEYS}
    gw = res["containers"].get("gateway", {})
    f["gw_cpu_avg_pct"] = gw.get("cpu_avg_pct")
    f["gw_mem_max_mib"] = gw.get("mem_max_mib")
    f["dropped_iterations"] = res["dropped_iterations"]
    if res["best_step"]:
        f["best_step_target"] = res["best_step"]["target"]
    for s in res["steps"]:
        f[f"step{s['step']}_p99_ms"] = s["p99_ms"]
        f[f"step{s['step']}_achieved_rps"] = s["achieved_rps"]
    return f


def cmd_run(run_dir):
    reps = rep_dirs(run_dir)
    results = [cmd_rep(d) for d in reps]
    if reps == [run_dir]:
        print(open(os.path.join(run_dir, "report.md")).read())
        return results
    first = results[0]
    L = [f"# {first['meta'].get('scenario')} – {first['meta'].get('target', 'einfachllm')} – profile {first['meta'].get('profile')} – {len(results)} repetition(s)", ""]
    L.append(f"Target: {first['meta'].get('target_version', '?')}. Gateway overhead from {overhead_source(first['meta'])}.")
    L.append("")
    L.append("Median over repetitions; each repetition ran on a fresh stack. Details per repetition: "
             + ", ".join(f"[{os.path.basename(r['dir'])}]({os.path.basename(r['dir'])}/report.md)" for r in results))
    L.append("")
    L.append("| rep | " + " | ".join(label for _, label in KEYS) + " | gw CPU avg | gw mem max | dropped | SLO |")
    L.append("|---" * (len(KEYS) + 5) + "|")
    figs = [figures(r) for r in results]
    for r, f in zip(results, figs):
        cells = [pct(f[k]) if k == "error_rate" else fmt(f[k], 2 if "gw_" in k else 1) for k, _ in KEYS]
        L.append(f"| {os.path.basename(r['dir'])} | " + " | ".join(cells)
                 + f" | {fmt(f['gw_cpu_avg_pct'])}% | {fmt(f['gw_mem_max_mib'])} MiB | {fmt(f['dropped_iterations'])}"
                 + f" | {'pass' if r['meta'].get('thresholds_passed') else 'miss'} |")
    medians = {k: med([f.get(k) for f in figs]) for f in figs for k in f}
    cells = [pct(medians[k]) if k == "error_rate" else fmt(medians[k], 2 if "gw_" in k else 1) for k, _ in KEYS]
    L.append("| **median** | " + " | ".join(f"**{c}**" for c in cells)
             + f" | **{fmt(medians['gw_cpu_avg_pct'])}%** | **{fmt(medians['gw_mem_max_mib'])} MiB** | {fmt(medians['dropped_iterations'])} | |")
    L.append("")
    if first["steps"]:
        unit = first["plan"].get("unit")
        L.append(f"## Steps (median over repetitions; target in {unit})")
        L.append("")
        L.append("| step | target | achieved req/s | p99 ms |")
        L.append("|---|---|---|---|")
        for s in first["steps"]:
            n = s["step"]
            rps = medians.get("step%d_achieved_rps" % n)
            p99 = medians.get("step%d_p99_ms" % n)
            L.append(f"| {s['label']} | {fmt(s['target'])} | {fmt(rps)} | {fmt(p99)} |")
        L.append("")
        bests = [f.get("best_step_target") for f in figs]
        if first["plan"].get("find_max"):
            L.append(f"Highest level meeting the SLO per repetition: {', '.join(fmt(b) for b in bests)}; "
                 f"median **{fmt(med(bests))} {unit}**.")
        L.append("")
    text = "\n".join(L)
    open(os.path.join(run_dir, "report.md"), "w").write(text + "\n")
    json.dump({"repetitions": figs, "median": medians}, open(os.path.join(run_dir, "figures.json"), "w"),
              indent=2, sort_keys=True)
    print(text)
    return results


# --- compare ------------------------------------------------------------------

# Higher is better for these; lower is better for everything else.
HIGHER_BETTER = {"achieved_rps", "ok_rps", "best_step_target"}


def cmd_compare(a, b):
    ra = [analyse(d) for d in rep_dirs(a)]
    rb = [analyse(d) for d in rep_dirs(b)]
    fa = [figures(r) for r in ra]
    fb = [figures(r) for r in rb]
    ma = {k: med([f.get(k) for f in fa]) for f in fa for k in f}
    mb = {k: med([f.get(k) for f in fb]) for f in fb for k in f}
    sa, sb = ra[0]["meta"].get("scenario"), rb[0]["meta"].get("scenario")
    ta, tb = ra[0]["meta"].get("target", "einfachllm"), rb[0]["meta"].get("target", "einfachllm")
    pa, pb = ra[0]["meta"].get("profile"), rb[0]["meta"].get("profile")
    print(f"A (baseline):  {a}\n   {ta}: {ra[0]['meta'].get('target_version', '?')}\n   {sa}, profile {pa}, git {(ra[0]['meta'].get('git', {}).get('commit') or '?')[:12]}, {len(ra)} rep(s)")
    print(f"B (candidate): {b}\n   {tb}: {rb[0]['meta'].get('target_version', '?')}\n   {sb}, profile {pb}, git {(rb[0]['meta'].get('git', {}).get('commit') or '?')[:12]}, {len(rb)} rep(s)")
    if sa != sb:
        print(f"WARNING: different scenarios ({sa} vs {sb})")
    if pa != pb:
        print(f"WARNING: different resource profiles ({pa} vs {pb})")
    oa, ob = ra[0]["meta"].get("profile_overrides") or {}, rb[0]["meta"].get("profile_overrides") or {}
    if oa != ob:
        print(f"WARNING: different profile overrides ({oa or 'none'} vs {ob or 'none'})")
    if ta != tb:
        print(f"NOTE: comparing two systems ({ta} vs {tb}); gw_overhead_* is measured differently by each (see README)")
    if ra[0]["meta"].get("params") != rb[0]["meta"].get("params"):
        print(f"WARNING: different overrides ({ra[0]['meta'].get('params')} vs {rb[0]['meta'].get('params')})")
    print()
    keys = [k for k in sorted(set(ma) | set(mb), key=lambda k: (k.startswith("step"), k))]
    width = max(len(k) for k in keys)
    print(f"{'metric':<{width}}  {'A':>12}  {'B':>12}  {'change':>9}")
    for k in keys:
        x, y = ma.get(k), mb.get(k)
        change = ""
        if x not in (None, 0) and y is not None:
            d = (y - x) / abs(x)
            worse = d < 0 if k in HIGHER_BETTER else d > 0
            change = f"{d * 100:+.1f}%" + (" !" if worse and abs(d) >= 0.10 else "")
        print(f"{k:<{width}}  {fmt(x, 2):>12}  {fmt(y, 2):>12}  {change:>9}")
    print("\n'!' marks a change of 10% or more in the worse direction. With fewer than 3 repetitions per side,"
          " treat differences under ~10% as noise.")


def main(argv):
    if len(argv) >= 2 and argv[0] == "rep":
        cmd_rep(argv[1])
    elif len(argv) >= 2 and argv[0] == "run":
        cmd_run(argv[1])
    elif len(argv) >= 3 and argv[0] == "compare":
        cmd_compare(argv[1], argv[2])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
