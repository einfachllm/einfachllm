// Latency spread: one row per group on a shared logarithmic time axis. The
// median is a dot, the tail (p50 → p99) a gradient band with a p95 tick, so a
// fast-but-spiky provider and a slow-but-steady one read differently at a
// glance — which three separate linear bars could not show (a 4 s median next
// to a 77 s p99 shrank to a sliver).
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { PerformanceRow } from "../api";
import { Seg } from "./ui";
import { ms, num } from "../lib/format";
import { useT } from "../lib/i18n";

/** 1-2-5 steps: the tick and domain grid of the log axis. */
function steps(lo: number, hi: number): number[] {
  const out: number[] = [];
  for (let d = 10 ** Math.floor(Math.log10(lo)); d <= hi * 10; d *= 10) {
    for (const m of [1, 2, 5]) out.push(d * m);
  }
  return out;
}

/** Compact tick label: "200 ms", "5 s", "2 min". */
function tick(v: number): string {
  if (v < 1000) return `${v} ms`;
  if (v < 60_000) return `${v / 1000} s`;
  return `${Math.round(v / 60_000)} min`;
}

type SortKey = "requests" | "p50" | "p99";

const SORTS: Record<SortKey, (a: PerformanceRow, b: PerformanceRow) => number> = {
  requests: (a, b) => b.requests - a.requests,
  // Unmeasured groups (0 ms) sink to the bottom instead of reading as fastest.
  p50: (a, b) => (a.p50_latency_ms || Infinity) - (b.p50_latency_ms || Infinity),
  p99: (a, b) => (b.p99_latency_ms || -1) - (a.p99_latency_ms || -1),
};

/** FLIP: when the row order changes, each row starts where it was and glides
 * to its new slot, so a re-sort is something you watch rather than a jump. */
function useFlip(order: string[]) {
  const els = useRef(new Map<string, HTMLElement>());
  const tops = useRef(new Map<string, number>());
  const key = order.join("\u0000");
  useLayoutEffect(() => {
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    els.current.forEach((el, k) => {
      const top = el.offsetTop;
      const prev = tops.current.get(k);
      tops.current.set(k, top);
      if (reduce || prev === undefined || prev === top) return;
      el.style.transition = "none";
      el.style.transform = `translateY(${prev - top}px)`;
      void el.offsetHeight; // commit the inverted position before animating
      el.style.transition = "transform 550ms cubic-bezier(0.22, 1, 0.36, 1)";
      el.style.transform = "";
    });
  }, [key]);
  return (k: string) => (el: HTMLElement | null) => {
    if (el) els.current.set(k, el);
    else els.current.delete(k);
  };
}

export function LatencySpread({
  rows,
  dimKey,
  onPick,
}: {
  rows: PerformanceRow[];
  dimKey: string;
  /** Row click: narrow the page to this group. */
  onPick?: (value: string) => void;
}) {
  const t = useT();
  const [hover, setHover] = useState<string | null>(null);
  const [sort, setSort] = useState<SortKey>("requests");
  const sorted = [...rows].sort(SORTS[sort]);
  const flip = useFlip(sorted.map((r) => String(r[dimKey] ?? "—")));
  // Mount collapsed, then let the bands grow out of the median: the entry
  // animation. Later refetches glide between positions via the transition.
  const [grown, setGrown] = useState(false);
  useEffect(() => {
    const id = requestAnimationFrame(() => setGrown(true));
    return () => cancelAnimationFrame(id);
  }, []);

  if (rows.length === 0) {
    return <p className="text-sm text-slate-500">{t("performance.noData")}</p>;
  }
  const measured = rows.filter((r) => r.requests > 0 && r.p99_latency_ms > 0);
  const lows = measured.flatMap((r) => [r.p50_latency_ms, r.avg_ttft_ms]).filter((v) => v > 0);
  const minV = Math.min(...(lows.length ? lows : [100]));
  const maxV = Math.max(...measured.map((r) => r.p99_latency_ms), minV * 10);
  const grid = steps(minV, maxV);
  const lo = [...grid].reverse().find((s) => s <= minV * 0.8) ?? grid[0];
  const hi = grid.find((s) => s >= maxV * 1.1) ?? grid[grid.length - 1];
  const ticks = grid.filter((s) => s >= lo && s <= hi);
  const x = (v: number) =>
    Math.min(
      100,
      Math.max(0, ((Math.log10(Math.max(v, lo)) - Math.log10(lo)) / (Math.log10(hi) - Math.log10(lo))) * 100),
    );

  const fastest = [...measured].sort((a, b) => a.p50_latency_ms - b.p50_latency_ms)[0];
  const spikiest = [...measured].sort(
    (a, b) => b.p99_latency_ms / Math.max(b.p50_latency_ms, 1) - a.p99_latency_ms / Math.max(a.p50_latency_ms, 1),
  )[0];
  const name = (r: PerformanceRow) => String(r[dimKey] ?? "—");

  return (
    <div>
      {measured.length > 0 && (
        <div className="mb-4 flex flex-wrap gap-x-8 gap-y-2 text-sm">
          <div>
            <div className="text-[11px] uppercase tracking-[0.08em] text-ink-60">{t("performance.spread.fastest")}</div>
            <div>
              <span className="font-semibold">{name(fastest)}</span>{" "}
              <span className="tabular-nums text-slate-600">p50 {ms(fastest.p50_latency_ms)}</span>
            </div>
          </div>
          {measured.length > 1 && (
            <div>
              <div className="text-[11px] uppercase tracking-[0.08em] text-ink-60">
                {t("performance.spread.spikiest")}
              </div>
              <div>
                <span className="font-semibold">{name(spikiest)}</span>{" "}
                <span className="tabular-nums text-slate-600">
                  {t("performance.spread.ratio", {
                    x: (spikiest.p99_latency_ms / Math.max(spikiest.p50_latency_ms, 1)).toFixed(1),
                  })}
                </span>
              </div>
            </div>
          )}
          <div className="ml-auto">
          <Seg
            label={t("performance.spread.sort")}
            options={[
              { id: "requests", label: t("performance.th.requests") },
              { id: "p50", label: "p50" },
              { id: "p99", label: "p99" },
            ]}
            value={sort}
            onChange={setSort}
          />
          </div>
        </div>
      )}
      {measured.length > 0 && <Legend />}

      <div className="relative" onMouseLeave={() => setHover(null)}>
        {sorted.map((r, i) => {
          const value = name(r);
          const has = r.requests > 0 && r.p99_latency_ms > 0;
          const dim = hover !== null && hover !== value;
          const p50 = x(r.p50_latency_ms);
          const p95 = x(r.p95_latency_ms);
          const p99 = x(r.p99_latency_ms);
          const ttft = r.avg_ttft_ms > 0 ? x(r.avg_ttft_ms) : null;
          const delay = `${i * 70}ms`;
          const motion = "transition-all duration-700 ease-out motion-reduce:transition-none";
          const Row = onPick ? "button" : "div";
          return (
            <Row
              key={value}
              ref={flip(value)}
              type={onPick ? "button" : undefined}
              onClick={onPick ? () => onPick(value) : undefined}
              onMouseEnter={() => setHover(value)}
              onFocus={() => setHover(value)}
              title={onPick ? t("performance.spread.pick", { name: value }) : undefined}
              className={
                "group grid w-full grid-cols-[minmax(6rem,11rem)_1fr] items-center gap-3 rounded px-1 py-2 text-left transition-opacity duration-200 sm:grid-cols-[minmax(6rem,11rem)_1fr_9rem] " +
                (dim ? "opacity-35 " : "") +
                (onPick ? "cursor-pointer hover:bg-hover-soft" : "")
              }
            >
              <div className="min-w-0">
                <div className="truncate text-sm">{value}</div>
                <div className="text-[11px] tabular-nums text-slate-500">
                  {t("performance.requestsCount", { n: num.format(r.requests) })}
                  {r.errors > 0 && (
                    <span className="ml-1 text-danger">
                      · {t("performance.spread.errors", { p: (r.error_rate * 100).toFixed(1) })}
                    </span>
                  )}
                </div>
              </div>

              <div className="relative h-7">
                {/* recessive gridlines at the 1-2-5 ticks */}
                {ticks.map((s) => (
                  <span
                    key={s}
                    aria-hidden="true"
                    className="absolute inset-y-0 w-px bg-line-soft"
                    style={{ left: `${x(s)}%` }}
                  />
                ))}
                <span aria-hidden="true" className="absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-line" />
                {has ? (
                  <>
                    <span
                      aria-hidden="true"
                      className={"absolute top-1/2 h-2.5 -translate-y-1/2 rounded-full " + motion}
                      style={{
                        left: `${p50}%`,
                        width: grown ? `${Math.max(p99 - p50, 0.5)}%` : "0%",
                        transitionDelay: delay,
                        background:
                          "linear-gradient(90deg, var(--color-accent-300), var(--color-accent-800))",
                      }}
                    />
                    <span
                      aria-hidden="true"
                      className={"absolute top-1/2 h-4 w-0.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-slate-800 ring-2 ring-white " + motion}
                      style={{ left: `${grown ? p95 : p50}%`, transitionDelay: delay }}
                    />
                    <span
                      aria-hidden="true"
                      className={"absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-accent-800 ring-2 ring-white " + motion}
                      style={{ left: `${grown ? p99 : p50}%`, transitionDelay: delay }}
                    />
                    {ttft !== null && (
                      <span
                        aria-hidden="true"
                        className={"absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rotate-45 border-2 border-accent-700 bg-white " + motion}
                        style={{ left: `${grown ? ttft : p50}%`, transitionDelay: delay }}
                      />
                    )}
                    <span
                      aria-hidden="true"
                      className="absolute top-1/2 size-3.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-accent ring-2 ring-white transition-[left,transform] duration-700 ease-out group-hover:scale-125 motion-reduce:transition-none"
                      style={{ left: `${p50}%` }}
                    />
                    {hover === value && (
                      <div
                        className="pointer-events-none absolute bottom-full z-10 mb-2 -translate-x-1/2 whitespace-nowrap rounded-md border border-line bg-white px-3 py-2 text-xs shadow-lg"
                        style={{ left: `${Math.min(Math.max(p50 + (p99 - p50) / 2, 15), 85)}%` }}
                      >
                        <div className="mb-1 font-semibold">{value}</div>
                        <div className="grid grid-cols-[auto_auto] gap-x-4 tabular-nums">
                          {r.avg_ttft_ms > 0 && (
                            <>
                              <span className="text-slate-500">{t("performance.spread.ttft")}</span>
                              <span className="text-right">{ms(r.avg_ttft_ms)}</span>
                            </>
                          )}
                          <span className="text-slate-500">p50</span>
                          <span className="text-right">{ms(r.p50_latency_ms)}</span>
                          <span className="text-slate-500">p95</span>
                          <span className="text-right">{ms(r.p95_latency_ms)}</span>
                          <span className="text-slate-500">p99</span>
                          <span className="text-right">{ms(r.p99_latency_ms)}</span>
                          <span className="text-slate-500">{t("performance.th.avg")}</span>
                          <span className="text-right">{ms(r.avg_latency_ms)}</span>
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <span className="absolute inset-0 flex items-center justify-center">
                    <span className="bg-white px-2 text-[11px] text-slate-500">
                      {t("performance.spread.unmeasured")}
                    </span>
                  </span>
                )}
              </div>

              <div className="hidden text-right text-xs tabular-nums sm:block">
                {has ? (
                  <>
                    <span className="font-semibold">{ms(r.p50_latency_ms)}</span>
                    <span className="text-slate-500"> → {ms(r.p99_latency_ms)}</span>
                  </>
                ) : (
                  <span className="text-slate-500">—</span>
                )}
              </div>
            </Row>
          );
        })}

        {/* log axis */}
        <div className="grid grid-cols-[minmax(6rem,11rem)_1fr] gap-3 px-1 sm:grid-cols-[minmax(6rem,11rem)_1fr_9rem]">
          <span className="text-[10px] text-slate-500">{t("performance.spread.axis")}</span>
          <div className="relative h-4">
            {ticks.map((s, i) => (
              <span
                key={s}
                className={
                  "absolute -translate-x-1/2 whitespace-nowrap text-[10px] tabular-nums text-slate-500 " +
                  // 1-2-5 per decade crowds a narrow track: keep decades, thin the rest.
                  (String(s)[0] === "1" || (i === ticks.length - 1 && String(s)[0] !== "2") ? "" : "hidden md:inline")
                }
                style={{ left: `${x(s)}%` }}
              >
                {tick(s)}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function Legend() {
  const t = useT();
  return (
    <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600">
      <span className="inline-flex items-center gap-1.5">
        <span className="size-2 rotate-45 border-2 border-accent-700 bg-white" /> {t("performance.spread.ttft")}
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span className="size-2.5 rounded-full bg-accent" /> p50 · {t("performance.spread.median")}
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span className="h-3 w-0.5 rounded-full bg-slate-800" /> p95
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span className="size-2 rounded-full bg-accent-800" /> p99
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span
          className="h-2 w-8 rounded-full"
          style={{ background: "linear-gradient(90deg, var(--color-accent-300), var(--color-accent-800))" }}
        />
        {t("performance.spread.tail")}
      </span>
    </div>
  );
}
