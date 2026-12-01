#!/usr/bin/env python3
"""Index and chart load-test results (stdlib only; charts are SVG).

    charts.py index ROOT
        Write ROOT/README.md: every run under ROOT as a table, grouped by
        directory (profile, then target).

    charts.py series OUTFILE --metric M [--title T] [--log|--linear] RUN_DIR [...]
        One line per run, x = the step's target rate, y = metric M of that
        step. For scenario 03 (ramp-to-break) this is the curve that matters.

    charts.py bars OUTFILE --metric M [--title T] RUN_DIR [RUN_DIR ...]
    charts.py timeline OUTFILE RUN_DIR SERVICE COLUMN [--title T] [--subtitle S]
        COLUMN is a stats.csv column: cpu_pct, mem_mib, pids.
        One bar per run, from the measured phase (phase:main) or the run's
        gateway container.

Metrics for `series`: achieved_rps, p50_ms, p95_ms, p99_ms, ttfb_p99_ms,
gw_overhead_p99_ms. Metrics for `bars`: those plus error_rate,
gw_cpu_avg_pct, gw_mem_max_mib, best_step_target, dropped_iterations.

A RUN_DIR is a run (results/<group>/<target>/<run>) or a single repetition
(.../r1). Figures come from figures.json/meta.json when present, otherwise
the run is parsed with report.py. Labels carry target, profile, scenario and
date, so two charts side by side can never be mistaken for one another.
"""

import csv
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import report  # noqa: E402  (same directory, shared parsing)

SERIES_METRICS = ["achieved_rps", "p50_ms", "p95_ms", "p99_ms", "ttfb_p99_ms", "gw_overhead_p99_ms"]
BAR_METRICS = SERIES_METRICS + [
    "error_rate", "gw_cpu_avg_pct", "gw_mem_max_mib", "best_step_target", "dropped_iterations",
]

PALETTE = ["#2f6feb", "#d9480f", "#2b8a3e", "#9c36b5", "#0b7285", "#c2255c", "#5f3dc4", "#e8590c"]

METRIC_LABELS = {
    "achieved_rps": "achieved rate",
    "p50_ms": "p50 latency",
    "p95_ms": "p95 latency",
    "p99_ms": "p99 latency",
    "ttfb_p99_ms": "time to first byte p99",
    "gw_overhead_p99_ms": "gateway overhead p99",
    "gw_cpu_avg_pct": "gateway CPU",
    "gw_mem_max_mib": "gateway memory",
    "best_step_target": "max sustainable rate",
    "dropped_iterations": "dropped iterations",
    "error_rate": "error rate",
}

UNITS = {
    "achieved_rps": "req/s",
    "p50_ms": "ms",
    "p95_ms": "ms",
    "p99_ms": "ms",
    "ttfb_p99_ms": "ms",
    "gw_overhead_p99_ms": "ms",
    "error_rate": "ratio",
    "gw_cpu_avg_pct": "% of one core",
    "gw_mem_max_mib": "MiB",
    "best_step_target": "req/s",
    "dropped_iterations": "iterations",
    "mem_mib": "memory",
    "pids": "processes",
    "cpu_pct": "% of one core",
}


# --- run access ---------------------------------------------------------------


def _json(path, default=None):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default


def run_info(run_dir):
    """(meta, figures) for a run directory or one repetition."""
    reps = report.rep_dirs(run_dir)
    rep = reps[0]
    meta = _json(os.path.join(rep, "meta.json"), {}) or {}
    figures = None
    figs_path = os.path.join(run_dir, "figures.json")
    if len(reps) > 1 or os.path.exists(figs_path):
        doc = _json(figs_path)
        if doc:
            figures = doc.get("median") or doc
    plan = {}
    if figures is None:
        try:
            res = report.analyse(rep)
            figures = report.figures(res)
            plan = res["plan"]
        except SystemExit:
            figures = {}
    else:
        plan = (_json(os.path.join(rep, "summary.json"), {}) or {}).get("loadtest_plan") or {}
    return {"dir": run_dir, "meta": meta, "figures": figures, "reps": len(reps), "plan": plan}


def steps(run_dir):
    """Per-step figures, median over the run's repetitions (r1-only would
    contradict the label, which names the repetition count)."""
    per_rep = []
    for rep in report.rep_dirs(run_dir):
        try:
            per_rep.append(report.analyse(rep)["steps"])
        except SystemExit:
            continue
    if not per_rep:
        return []
    out = []
    for i, base in enumerate(per_rep[0]):
        st = dict(base)
        for key in ("target", "achieved_rps", "p50_ms", "p95_ms", "p99_ms",
                    "ttfb_p99_ms", "gw_overhead_p99_ms", "error_rate"):
            st[key] = report.med([r[i].get(key) for r in per_rep if i < len(r)])
        out.append(st)
    return out


def short_scenario(name):
    return (name or "?").replace("-to-break", "").replace(".js", "")


def label(info):
    m = info["meta"]
    started = (m.get("started_utc") or "")[:10]
    parts = [
        m.get("target") or "einfachllm",
        m.get("profile") or "?",
        short_scenario(m.get("scenario")),
        started,
    ]
    if info.get("reps", 1) > 1:
        parts.append("%d reps" % info["reps"])
    return " | ".join(p for p in parts if p)


# --- SVG primitives -----------------------------------------------------------


def esc(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def nice_ticks(lo, hi, n=6):
    if lo == hi:
        return [lo]
    raw = (hi - lo) / n
    mag = 10 ** math.floor(math.log10(raw))
    for mult in (1, 2, 2.5, 5, 10):
        step = mult * mag
        if (hi - lo) / step <= n:
            break
    start = math.floor(lo / step) * step
    out = []
    v = start
    while v <= hi + step * 0.5:
        out.append(round(v, 10))
        v += step
    return out


def fmt_num(v, unit):
    if v is None:
        return "-"
    if unit == "ratio":
        return "%.2f%%" % (v * 100)
    if isinstance(v, (int, float)) and float(v).is_integer():
        return "{:,.0f}".format(v)
    if abs(v) >= 1000:
        return "{:,.0f}".format(v)
    if abs(v) >= 10:
        return "{:.1f}".format(v)
    return "{:.2f}".format(v)


class Svg:
    def __init__(self, width, height):
        self.w, self.h = width, height
        self.parts = []

    def add(self, s):
        self.parts.append(s)

    def line(self, x1, y1, x2, y2, stroke="#d0d4da", width=1, dash=None):
        d = ' stroke-dasharray="%s"' % dash if dash else ""
        self.add('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%s"%s/>'
                 % (x1, y1, x2, y2, stroke, width, d))

    def polyline(self, pts, color, width=2.2, dash=None):
        d = ' stroke-dasharray="%s"' % dash if dash else ""
        p = " ".join("%.1f,%.1f" % (x, y) for x, y in pts)
        self.add('<polyline points="%s" fill="none" stroke="%s" stroke-width="%s" '
                 'stroke-linejoin="round" stroke-linecap="round"%s/>' % (p, color, width, d))

    def circle(self, x, y, r, fill, stroke="#ffffff"):
        self.add('<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" stroke="%s" stroke-width="1.5"/>'
                 % (x, y, r, fill, stroke))

    def rect(self, x, y, w, h, fill, rx=2):
        self.add('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s"/>'
                 % (x, y, max(w, 0), max(h, 0), rx, fill))

    def text(self, x, y, s, size=12, fill="#24292f", anchor="start", weight="normal", rotate=None):
        r = ' transform="rotate(%s %.1f %.1f)"' % (rotate, x, y) if rotate is not None else ""
        self.add('<text x="%.1f" y="%.1f" font-family="ui-sans-serif, -apple-system, Segoe UI, Helvetica, Arial, sans-serif" '
                 'font-size="%s" fill="%s" text-anchor="%s" font-weight="%s"%s>%s</text>'
                 % (x, y, size, fill, anchor, weight, r, esc(s)))

    def render(self, title, subtitle):
        head = ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
                % (self.w, self.h, self.w, self.h))
        parts = [
            '<rect width="100%" height="100%" fill="#ffffff"/>',
            '<text x="%.1f" y="34" font-family="ui-sans-serif, -apple-system, Segoe UI, Helvetica, Arial, sans-serif" '
            'font-size="19" font-weight="600" fill="#111418">%s</text>' % (MARGIN_L, esc(title)),
            '<text x="%.1f" y="56" font-family="ui-sans-serif, -apple-system, Segoe UI, Helvetica, Arial, sans-serif" '
            'font-size="12.5" fill="#57606a">%s</text>' % (MARGIN_L, esc(subtitle)),
        ]
        return head + "\n" + "\n".join(parts + self.parts) + "\n</svg>\n"


MARGIN_L, MARGIN_R, MARGIN_T, MARGIN_B = 82, 30, 84, 66
WIDTH, HEIGHT = 1040, 580


def frame(title, subtitle, x_label, y_label=None, width=WIDTH, height=HEIGHT, margin_l=MARGIN_L):
    s = Svg(width, height)
    s.line(margin_l, height - MARGIN_B, width - MARGIN_R, height - MARGIN_B, "#8c959f", 1)
    s.line(margin_l, MARGIN_T, margin_l, height - MARGIN_B, "#8c959f", 1)
    s.text((margin_l + width - MARGIN_R) / 2, height - 22, x_label, 12.5, "#57606a", "middle")
    if y_label:
        s.text(22, (MARGIN_T + height - MARGIN_B) / 2, y_label, 12.5, "#57606a", "middle", rotate=-90)
    return s


def legend(s, entries, x, y):
    for i, (name, color, dash) in enumerate(entries):
        yy = y + i * 20
        s.line(x, yy - 4, x + 22, yy - 4, color, 2.6, dash)
        s.circle(x + 11, yy - 4, 2.6, color)
        s.text(x + 30, yy, name, 11.5, "#24292f")


# --- charts -------------------------------------------------------------------


def chart_series(outfile, metric, runs, title=None, subtitle=None, scale=None):
    infos = [run_info(r) for r in runs]
    data = []
    for i, (info, run_dir) in enumerate(zip(infos, runs)):
        pts = [(st["target"], st.get(metric)) for st in steps(run_dir)]
        pts = [(x, y) for x, y in pts if x is not None and y is not None]
        if pts:
            data.append((label(info), PALETTE[i % len(PALETTE)], pts))
    if not data:
        raise SystemExit("series: no run has step data for metric %r" % metric)

    slo = None
    if metric == "p99_ms":
        slo = ((infos[0]["plan"].get("slo") or {}).get("p99_ms")) if infos else None

    xs = [x for _, _, pts in data for x, _ in pts]
    ys = [y for _, _, pts in data for _, y in pts]
    unit = UNITS.get(metric) or ("ms" if metric.endswith("p99_ms") else "req/s")
    log = min(ys) > 0 and max(ys) / min(ys) >= 25
    if scale == "log":
        log = True
    elif scale == "linear":
        log = False
    ttl = title or "%s per step" % metric
    sub = subtitle or ("metric %s (%s), x = offered rate; log y-axis" % (metric, unit) if log
                       else "metric %s (%s), x = offered rate" % (metric, unit))
    s = frame(ttl, sub, "offered rate (req/s)",
              "%s (%s)" % (METRIC_LABELS.get(metric) or metric.replace("_", " "), unit))
    x0, x1 = MARGIN_L, s.w - MARGIN_R
    y0, y1 = MARGIN_T, s.h - MARGIN_B

    def sx(x):
        return x0 + (x - min(xs)) / (max(xs) - min(xs) or 1) * (x1 - x0)

    def sy(y):
        lo, hi = min(ys), max(ys)
        if log:
            a, b = math.log10(lo), math.log10(hi)
            frac = (math.log10(y) - a) / (b - a or 1)
        else:
            frac = (y - lo) / (hi - lo or 1)
        return y1 - frac * (y1 - y0)

    for x in nice_ticks(min(xs), max(xs), 7):
        if min(xs) <= x <= max(xs):
            s.line(sx(x), y0, sx(x), y1, "#eaeef2")
            s.text(sx(x), y1 + 20, fmt_num(x, "req/s"), 11.5, "#57606a", "middle")
    if log:
        yticks = [10 ** k for k in range(int(math.floor(math.log10(min(ys)))),
                                         int(math.ceil(math.log10(max(ys)))) + 1)]
    else:
        yticks = nice_ticks(min(ys), max(ys), 6)
    for y in yticks:
        if min(ys) <= y <= max(ys) * 1.02:
            s.line(x0, sy(y), x1, sy(y), "#eaeef2")
            s.text(x0 - 10, sy(y) + 4, fmt_num(y, unit), 11.5, "#57606a", "end")

    for name, color, pts in data:
        pts = sorted(pts)
        s.polyline([(sx(x), sy(y)) for x, y in pts], color)
        for x, y in pts:
            s.circle(sx(x), sy(y), 3.4, color)
    entries = [(name, color, None) for name, color, _ in data]
    if slo and min(ys) <= slo <= max(ys):
        s.line(x0, sy(slo), x1, sy(slo), "#c2255c", 1.6, "7 5")
        slo_txt = "SLO p99 %g ms" % slo
        s.text(x1 - 6, sy(slo) - 8, slo_txt, 11.5, "#c2255c", "end")
        entries.append((slo_txt, "#c2255c", "7 5"))
    legend(s, entries, x0 + 14, y0 + 18)

    with open(outfile, "w") as fh:
        fh.write(s.render(ttl, sub))


def chart_bars(outfile, metric, runs, title=None, subtitle=None, labels=None):
    rows = []
    for i, run_dir in enumerate(runs):
        info = run_info(run_dir)
        value = info["figures"].get(metric)
        name = labels[i] if labels and i < len(labels) else label(info)
        if len(name) > 46:
            name = name[:44] + "..."
        rows.append((name, PALETTE[i % len(PALETTE)], value))
    rows = [r for r in rows if r[2] is not None]
    if not rows:
        raise SystemExit("bars: no run has a figure for metric %r" % metric)

    unit = UNITS.get(metric) or ("ms" if metric.endswith("p99_ms") else "req/s")
    top = max(r[2] for r in rows) or 1
    ttl = title or "%s" % metric
    sub = subtitle or "measured phase; metric %s (%s)" % (metric, unit)
    height = max(300, 150 + 46 * len(rows))
    margin_l = 260
    s = frame(ttl, sub, "%s (%s)" % (METRIC_LABELS.get(metric) or metric.replace("_", " "), unit),
              height=height, margin_l=margin_l)
    plot_w = s.w - margin_l - MARGIN_R
    for i, (name, color, value) in enumerate(rows):
        y = MARGIN_T + 18 + i * 46
        s.text(margin_l - 12, y + 17, name, 11.5, "#24292f", "end")
        s.rect(margin_l, y, value / top * (plot_w - 90), 26, color)
        s.text(margin_l + value / top * (plot_w - 90) + 8, y + 18, fmt_num(value, unit), 11.5, "#24292f")
    with open(outfile, "w") as fh:
        fh.write(s.render(ttl, sub))


# --- index --------------------------------------------------------------------


def run_dirs(root):
    """Every run directory under root (the parent of an rN/ repetition)."""
    runs = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "charts")
        base = os.path.basename(dirpath)
        if "meta.json" in filenames and base[:1] == "r" and base[1:].isdigit():
            runs.append(os.path.dirname(dirpath))
            dirnames[:] = []
        elif "summary.json" in filenames:
            runs.append(dirpath)
            dirnames[:] = []
    return sorted(set(runs))


def chart_timeline(outfile, run_dir, service, column, title=None, subtitle=None):
    """One metric of one container over the run, from r1/stats.csv."""
    rep = report.rep_dirs(run_dir)[0]
    path = os.path.join(rep, "stats.csv")
    if not os.path.exists(path):
        raise SystemExit("timeline: no stats.csv in %s (was the run sampled?)" % rep)
    rows = []
    with open(path) as fh:
        for r in csv.DictReader(fh):
            if r["service"] != service:
                continue
            rows.append((float(r["ts"]), float(r[column])))
    if not rows:
        raise SystemExit("timeline: no %s samples for service %r" % (column, service))
    t0 = rows[0][0]
    pts = [((t - t0) / 60.0, v) for t, v in rows]
    unit = UNITS.get(column, column)
    ttl = title or "%s of %s over the run" % (column, service)
    sub = subtitle or "%d samples; x in minutes since the first sample" % len(pts)
    s = frame(ttl, sub, "minutes", "%s (%s)" % (METRIC_LABELS.get(column, column), unit))
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    x0, x1 = MARGIN_L, s.w - MARGIN_R
    y0, y1 = MARGIN_T, s.h - MARGIN_B

    def sx(x):
        return x0 + (x - min(xs)) / ((max(xs) - min(xs)) or 1) * (x1 - x0)

    def sy(y):
        return y1 - (y - 0) / ((max(ys) or 1)) * (y1 - y0)

    for x in nice_ticks(min(xs), max(xs), 8):
        s.line(sx(x), y0, sx(x), y1, "#eaeef2")
        s.text(sx(x), y1 + 20, fmt_num(x, "min"), 11.5, "#57606a", "middle")
    for y in nice_ticks(0, max(ys), 6):
        s.line(x0, sy(y), x1, sy(y), "#eaeef2")
        s.text(x0 - 10, sy(y) + 4, fmt_num(y, unit), 11.5, "#57606a", "end")
    s.polyline([(sx(x), sy(y)) for x, y in pts], PALETTE[0], 1.6)
    first, last = ys[0], ys[-1]
    s.text(x0 + 10, y0 + 16, "first %.1f -> last %.1f %s" % (first, last, unit),
           11.5, "#24292f")
    with open(outfile, "w") as fh:
        fh.write(s.render(ttl, sub))


def cmd_index(root):
    runs = run_dirs(root)
    groups = {}
    for d in runs:
        rel = os.path.relpath(d, root)
        parts = rel.split(os.sep)
        group = os.sep.join(parts[:-2]) if len(parts) >= 3 else "(root)"
        groups.setdefault(group, []).append(d)

    lines = [
        "# Load-test results",
        "",
        "Grouped by resource profile (`small`, `small-ramp`, `medium`, `x3-2c`, `x3-4c`) and then by",
        "target. `x3-*` profiles run three gateway replicas; `small`/`medium` run one.",
        "Regenerate this file with `./run.sh index` (or `python3 tools/charts.py index results`).",
        "",
        "SLO = k6 thresholds passed for the run; a ramp (`03-ramp`) has no pass/fail,",
        "its result is the `max step` column. `req/s` and `p99` are the run median over repetitions.",
        "",
    ]
    for group in sorted(groups):
        lines.append("## %s" % group)
        lines.append("")
        lines.append("| run | target | scenario | date | reps | req/s | p99 ms | err | max step | SLO | report |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for d in sorted(groups[group]):
            info = run_info(d)
            m, f = info["meta"], info["figures"]
            rel = os.path.relpath(d, root)
            stepped = "ramp" in (m.get("scenario") or "") or f.get("best_step_target") is not None
            slo = "n/a (ramp)" if stepped else ("pass" if m.get("thresholds_passed") else "miss")
            lines.append("| `%s` | %s | %s | %s | %d | %s | %s | %s | %s | %s | [report](%s/report.md) |" % (
                os.path.basename(d),
                m.get("target") or "einfachllm",
                short_scenario(m.get("scenario")),
                (m.get("started_utc") or "")[:10],
                info["reps"],
                fmt_num(f.get("achieved_rps"), "req/s"),
                fmt_num(f.get("p99_ms"), "ms"),
                fmt_num(f.get("error_rate"), "ratio"),
                fmt_num(f.get("best_step_target"), "req/s"),
                slo,
                rel,
            ))
        lines.append("")
    path = os.path.join(root, "README.md")
    with open(path, "w") as fh:
        fh.write("\n".join(lines))
    print(path)


# --- cli ----------------------------------------------------------------------


def usage():
    print(__doc__.strip())
    return 2


def main(argv):
    if not argv:
        return usage()
    cmd = argv[0]
    if cmd == "index" and len(argv) == 2:
        cmd_index(argv[1])
        return 0
    if cmd == "timeline" and len(argv) >= 5:
        # charts.py timeline OUT.svg RUN_DIR SERVICE COLUMN [--title T] [--subtitle S]
        outfile, run_dir, service, column = argv[1], argv[2], argv[3], argv[4]
        title = subtitle = None
        rest = argv[5:]
        for i in range(0, len(rest) - 1, 2):
            if rest[i] == "--title":
                title = rest[i + 1]
            elif rest[i] == "--subtitle":
                subtitle = rest[i + 1]
        chart_timeline(outfile, run_dir, service, column, title, subtitle)
        print(outfile)
        return 0
    if cmd in ("series", "bars") and len(argv) >= 4:
        outfile = argv[1]
        metric = None
        title = subtitle = scale = None
        rest = argv[2:]
        runs = []
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--metric":
                metric = rest[i + 1]
                i += 2
            elif a == "--title":
                title = rest[i + 1]
                i += 2
            elif a == "--subtitle":
                subtitle = rest[i + 1]
                i += 2
            elif a in ("--log", "--linear"):
                scale = a[2:]
                i += 1
            else:
                runs.append(a)
                i += 1
        allowed = SERIES_METRICS if cmd == "series" else BAR_METRICS
        step_metric = bool(re.match(r"^step\d+_(p99_ms|achieved_rps)$", metric or ""))
        if metric not in allowed and not (cmd == "bars" and step_metric):
            raise SystemExit("%s: --metric must be one of %s%s" % (
                cmd, ", ".join(allowed), " (or stepN_p99_ms / stepN_achieved_rps)" if cmd == "bars" else ""))
        for d in runs:
            if not os.path.isdir(d):
                raise SystemExit("%s: no such run directory: %s" % (cmd, d))
        if cmd == "series":
            chart_series(outfile, metric, runs, title, subtitle, scale)
        else:
            chart_bars(outfile, metric, runs, title, subtitle)
        print(outfile)
        return 0
    return usage()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
