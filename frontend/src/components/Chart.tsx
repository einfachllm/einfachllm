// Minimal inline charts — no external chart library (offline/sovereign).
// Everything here is hand-rolled SVG: `StackedBars`/`MultiLine` draw a shared
// axis with titled x and y axes, a legend and a hover breakdown.
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";

import { useQuery } from "@tanstack/react-query";

import { api } from "../api";
import { useT, type MessageKey } from "../lib/i18n";
import { num } from "../lib/format";
import { countScale, labelStride, niceAxis, smoothPath, stackOffsets } from "../lib/scale";

// --------------------------------------------------------------------------- //
// Multi-series charts
// --------------------------------------------------------------------------- //

const UNIT_KEYS: Record<number, MessageKey> = {
  1e3: "chart.unit.thousand",
  1e6: "chart.unit.million",
  1e9: "chart.unit.billion",
};

const BUCKET_KEYS: Record<string, MessageKey> = {
  minute: "chart.bucket.minute",
  hour: "chart.bucket.hour",
  day: "chart.bucket.day",
};

/** Shared axis titles, so every chart names its axes the same way: the x axis
 * says what one bucket is, the y axis what is measured and in which unit. */
export function useAxisLabels() {
  const t = useT();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const currency = meta.data?.currency ?? "EUR";
  const bucketName = (bucket: string | undefined) =>
    bucket && BUCKET_KEYS[bucket] ? t(BUCKET_KEYS[bucket]) : "—";
  return {
    /** One bucket in words ("Stunde"), for text that names the bucket size. */
    bucket: bucketName,
    time: (bucket: string | undefined) => t("chart.axisTime", { bucket: bucketName(bucket) }),
    cost: t("chart.axisCost", { currency }),
    requests: t("chart.axisRequests"),
    tokens: t("chart.axisTokens"),
  };
}

export interface Series {
  key: string;
  values: number[];
}

/**
 * Series inks: the `--color-series-*` tokens (index.css). By default they are
 * steps of the two existing spot-ink ramps rather than a categorical palette;
 * only the `colorful` scheme gives them six distinct hues.
 *
 * The design language has exactly two inks (cyan + magenta), and each theme
 * remaps them — `terminal` prints them as phosphor green and amber. Six
 * hand-picked hues per scheme would be undesignable in `terminal` and would
 * break silently since no CI check renders a theme. These tokens are already redefined per theme, so the ramp
 * costs no new tokens and separates series by lightness as well as hue.
 *
 * `var()` in an inline style (not a Tailwind `fill-*` utility) so the value
 * resolves live against `html[data-theme]` and does not depend on Tailwind's
 * content scan seeing a dynamically built class name.
 */
const SERIES_INKS = [
  "var(--color-series-1)",
  "var(--color-series-2)",
  "var(--color-series-3)",
  "var(--color-series-4)",
  "var(--color-series-5)",
  "var(--color-series-6)",
];
/** The "everything else" band is neutral in every theme — it is not an ink. */
const OTHER_INK = "var(--color-slate-400)";
/** Series key the API uses for the folded remainder (see /admin/api/stats/series). */
const OTHER_KEY = "other";

export function seriesInk(key: string, index: number): string {
  return key === OTHER_KEY ? OTHER_INK : SERIES_INKS[index % SERIES_INKS.length];
}

// Left/bottom padding leave room for the tick labels plus the axis titles.
const PAD = { l: 62, r: 8, t: 8, b: 38 };

/** Measured pixel width of the chart box. These charts render <text>, so they
 * cannot use `preserveAspectRatio="none"` — that stretches glyphs. `display:block` on the svg keeps it from feeding width back in. */
function useWidth(): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => {
      const w = entry.contentRect.width;
      if (w > 0) setWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

interface ChartProps {
  labels: string[];
  series: Series[];
  height?: number;
  format?: (v: number) => string;
  ariaLabel: string;
  legend?: boolean;
  /** Y-axis title: what is measured, with its unit (e.g. "Cost (EUR)").
   * Required so no chart ships with an unnamed value axis. */
  yLabel: string;
  /** X-axis title: what one bucket is (e.g. "Time · per hour"). */
  xLabel: string;
  /** Counts (requests, tokens): whole-number ticks only. */
  integer?: boolean;
}

/** Shared chrome: measurement, hidden series, hover index, keyboard nav. */
function useChart(labels: string[], series: Series[]) {
  const [ref, width] = useWidth();
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [hover, setHover] = useState<number | null>(null);

  const toggle = useCallback((key: string) => {
    setHidden((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (labels.length === 0) return;
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const step = e.key === "ArrowRight" ? 1 : -1;
        setHover((h) => {
          const next = (h ?? (step > 0 ? -1 : labels.length)) + step;
          return Math.max(0, Math.min(labels.length - 1, next));
        });
      } else if (e.key === "Escape") {
        setHover(null);
      }
    },
    [labels.length],
  );

  const shown = series.filter((s) => !hidden.has(s.key));
  // A window or metric switch while the tooltip is open leaves the hover index
  // past the end of the new, shorter bucket list. Clamp on read rather than in
  // an effect, so the very first render after the swap is already correct.
  const safeHover = hover !== null && hover < labels.length ? hover : null;
  return { ref, width, hidden, toggle, hover: safeHover, setHover, onKeyDown, shown };
}

/** Accessible fallback for a hover-only tooltip: the same numbers as a table. */
function DataTable({
  id,
  labels,
  series,
  format,
  xLabel,
}: {
  id: string;
  labels: string[];
  series: Series[];
  format: (v: number) => string;
  xLabel: string;
}) {
  const t = useT();
  return (
    <table id={id} className="sr-only">
      <caption>{t("chart.dataTable")}</caption>
      <thead>
        <tr>
          <th scope="col">{xLabel || t("chart.bucketLabel")}</th>
          {series.map((s) => (
            <th scope="col" key={s.key}>
              {s.key}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {labels.map((label, i) => (
          <tr key={label}>
            <th scope="row">{label}</th>
            {series.map((s) => (
              <td key={s.key}>{format(s.values[i] ?? 0)}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Legend({
  series,
  hidden,
  onToggle,
}: {
  series: Series[];
  hidden: Set<string>;
  onToggle: (key: string) => void;
}) {
  const t = useT();
  return (
    <div className="mb-2 flex flex-wrap gap-x-4 gap-y-1.5">
      {series.map((s, i) => (
        <button
          type="button"
          key={s.key}
          onClick={() => onToggle(s.key)}
          aria-pressed={!hidden.has(s.key)}
          title={t("chart.toggleSeries")}
          className={
            "flex items-center gap-1.5 text-xs " +
            (hidden.has(s.key) ? "text-slate-400 line-through" : "text-slate-600")
          }
        >
          <span
            aria-hidden
            className="inline-block h-2.5 w-2.5 rounded-xs"
            style={{ background: hidden.has(s.key) ? OTHER_INK : seriesInk(s.key, i) }}
          />
          {s.key === OTHER_KEY ? t("chart.other") : s.key}
        </button>
      ))}
    </div>
  );
}

function HoverCard({
  labels,
  series,
  index,
  width,
  format,
  showTotal,
}: {
  labels: string[];
  series: Series[];
  index: number;
  width: number;
  format: (v: number) => string;
  showTotal: boolean;
}) {
  const t = useT();
  const CARD = 200;
  const plotW = Math.max(1, width - PAD.l - PAD.r);
  const centre = PAD.l + ((index + 0.5) / Math.max(1, labels.length)) * plotW;
  // Flip past the midpoint, then clamp — a card at the last bucket must not
  // spill outside the card it sits in.
  const raw = centre > width / 2 ? centre - CARD - 8 : centre + 8;
  const left = Math.max(0, Math.min(width - CARD, raw));
  const total = series.reduce((sum, s) => sum + (s.values[index] ?? 0), 0);
  return (
    <div
      className="pointer-events-none absolute z-10 rounded-md border border-line-strong bg-white px-2.5 py-2 text-xs shadow-none"
      style={{ left, top: PAD.t, width: CARD }}
    >
      <div className="mb-1 font-semibold">{labels[index]}</div>
      {series.map((s, i) => (
        <div key={s.key} className="flex items-center gap-1.5 py-px">
          <span
            aria-hidden
            className="inline-block h-2 w-2 shrink-0 rounded-xs"
            style={{ background: seriesInk(s.key, i) }}
          />
          <span className="truncate text-slate-600">
            {s.key === OTHER_KEY ? t("chart.other") : s.key}
          </span>
          <span className="ml-auto shrink-0 tabular-nums">{format(s.values[index] ?? 0)}</span>
        </div>
      ))}
      {showTotal && (
        <div className="mt-1 flex border-t border-line-soft pt-1 font-semibold">
          <span>{t("chart.total")}</span>
          <span className="ml-auto tabular-nums">{format(total)}</span>
        </div>
      )}
    </div>
  );
}

/** Y gridlines + value ticks, the thinned x-labels and both axis titles.
 * A count axis (`integer`) in the tens of thousands and up is scaled to
 * thousands/millions/billions with the unit in its title: raw ticks like
 * "1.000.000.000" overrun the left padding and cover the axis title. */
function Axes({
  max,
  ticks,
  width,
  height,
  labels,
  format,
  xLabel,
  yLabel,
  integer,
}: {
  max: number;
  ticks: number[];
  width: number;
  height: number;
  labels: string[];
  format: (v: number) => string;
  xLabel: string;
  yLabel: string;
  integer: boolean;
}) {
  const t = useT();
  const plotW = Math.max(1, width - PAD.l - PAD.r);
  const plotH = height - PAD.t - PAD.b;
  const stride = labelStride(plotW, labels);
  const scale = integer ? countScale(ticks) : 1;
  const tick = scale === 1 ? format : (v: number) => num.format(v / scale);
  const yTitle =
    scale === 1 ? yLabel : t("chart.axisScaled", { label: yLabel, unit: t(UNIT_KEYS[scale]) });
  return (
    <>
      {ticks.map((v) => {
        const y = PAD.t + (1 - v / max) * plotH;
        return (
          <g key={v}>
            <line
              x1={PAD.l}
              x2={width - PAD.r}
              y1={y}
              y2={y}
              className="stroke-line-soft"
              strokeWidth={1}
            />
            <text
              x={PAD.l - 6}
              y={y + 3}
              textAnchor="end"
              className="fill-slate-500 text-[10px] tabular-nums"
            >
              {tick(v)}
            </text>
          </g>
        );
      })}
      {labels.map((label, i) =>
        i % stride === 0 ? (
          <text
            key={label}
            x={PAD.l + ((i + 0.5) / labels.length) * plotW}
            y={PAD.t + plotH + 14}
            textAnchor="middle"
            className="fill-slate-500 text-[10px]"
          >
            {label}
          </text>
        ) : null,
      )}
      <text
        x={PAD.l + plotW / 2}
        y={height - 4}
        textAnchor="middle"
        className="fill-slate-600 text-[11px]"
      >
        {xLabel}
      </text>
      <text
        transform={`translate(12 ${PAD.t + plotH / 2}) rotate(-90)`}
        textAnchor="middle"
        className="fill-slate-600 text-[11px]"
      >
        {yTitle}
      </text>
    </>
  );
}

/** Transparent full-height bands, one per bucket: nearest-bucket hover snap
 * for free, and identical behaviour for bars and lines. */
function HoverBands({
  labels,
  width,
  height,
  onHover,
}: {
  labels: string[];
  width: number;
  height: number;
  onHover: (i: number | null) => void;
}) {
  const plotW = Math.max(1, width - PAD.l - PAD.r);
  const bandW = plotW / Math.max(1, labels.length);
  return (
    <>
      {labels.map((label, i) => (
        <rect
          key={label}
          x={PAD.l + i * bandW}
          y={PAD.t}
          width={bandW}
          height={height - PAD.t - PAD.b}
          fill="transparent"
          onPointerEnter={() => onHover(i)}
        />
      ))}
    </>
  );
}

function Empty() {
  const t = useT();
  return <div className="py-8 text-center text-sm text-slate-400">{t("chart.noData")}</div>;
}

/** Stacked bars over a shared axis, with a per-bucket hover breakdown. */
export function StackedBars({
  labels,
  series,
  height = 200,
  format = (v) => num.format(Math.round(v)),
  ariaLabel,
  legend = true,
  xLabel,
  yLabel,
  integer = false,
}: ChartProps) {
  const tableId = useId();
  const { ref, width, hidden, toggle, hover, setHover, onKeyDown, shown } = useChart(
    labels,
    series,
  );
  if (labels.length === 0) return <Empty />;

  const stacks = stackOffsets(shown.map((s) => s.values));
  const totals = labels.map((_, i) => shown.reduce((sum, s) => sum + Math.max(0, s.values[i] ?? 0), 0));
  const { max, ticks } = niceAxis(Math.max(...totals, 0), { integer });
  const plotW = Math.max(1, width - PAD.l - PAD.r);
  const plotH = height - PAD.t - PAD.b;
  const bandW = plotW / labels.length;
  const barW = Math.max(1, bandW * 0.72);
  const y = (v: number) => PAD.t + (1 - v / max) * plotH;

  return (
    <div>
      {legend && <Legend series={series} hidden={hidden} onToggle={toggle} />}
      <div
        ref={ref}
        className="relative"
        role="img"
        aria-label={ariaLabel}
        aria-describedby={tableId}
        tabIndex={0}
        onKeyDown={onKeyDown}
        onPointerLeave={() => setHover(null)}
      >
        <svg width="100%" height={height} className="block">
          <Axes
            max={max}
            ticks={ticks}
            width={width}
            height={height}
            labels={labels}
            format={format}
            xLabel={xLabel}
            yLabel={yLabel}
            integer={integer}
          />
          {shown.map((s, si) =>
            s.values.map((v, i) => {
              // Skip empty segments outright rather than emitting 0-height
              // rects — a stack of nothing should draw nothing.
              if (!(v > 0)) return null;
              const base = stacks[si][i];
              return (
                <rect
                  key={`${s.key}-${i}`}
                  x={PAD.l + i * bandW + (bandW - barW) / 2}
                  y={y(base + v)}
                  width={barW}
                  height={Math.max(1, y(base) - y(base + v))}
                  style={{ fill: seriesInk(s.key, series.indexOf(s)) }}
                  opacity={hover === null || hover === i ? 1 : 0.55}
                />
              );
            }),
          )}
          <line
            x1={PAD.l}
            x2={width - PAD.r}
            y1={PAD.t + plotH}
            y2={PAD.t + plotH}
            className="stroke-line"
            strokeWidth={1}
          />
          <HoverBands labels={labels} width={width} height={height} onHover={setHover} />
        </svg>
        {hover !== null && shown.length > 0 && (
          <HoverCard
            labels={labels}
            series={shown}
            index={hover}
            width={width}
            format={format}
            showTotal={shown.length > 1}
          />
        )}
      </div>
      <DataTable id={tableId} labels={labels} series={series} format={format} xLabel={xLabel} />
    </div>
  );
}

/** N lines over a shared axis. `area` fills under a single series. */
export function MultiLine({
  labels,
  series,
  height = 200,
  format = (v) => num.format(Math.round(v)),
  ariaLabel,
  legend = true,
  smooth = true,
  area = false,
  xLabel,
  yLabel,
  integer = false,
}: ChartProps & { smooth?: boolean; area?: boolean }) {
  const tableId = useId();
  const { ref, width, hidden, toggle, hover, setHover, onKeyDown, shown } = useChart(
    labels,
    series,
  );
  if (labels.length === 0) return <Empty />;

  const peak = Math.max(0, ...shown.flatMap((s) => s.values.filter(Number.isFinite)));
  const { max, ticks } = niceAxis(peak, { integer });
  const plotW = Math.max(1, width - PAD.l - PAD.r);
  const plotH = height - PAD.t - PAD.b;
  const x = (i: number) =>
    labels.length === 1 ? PAD.l + plotW / 2 : PAD.l + (i * plotW) / (labels.length - 1);
  const y = (v: number) => PAD.t + (1 - v / max) * plotH;

  return (
    <div>
      {legend && <Legend series={series} hidden={hidden} onToggle={toggle} />}
      <div
        ref={ref}
        className="relative"
        role="img"
        aria-label={ariaLabel}
        aria-describedby={tableId}
        tabIndex={0}
        onKeyDown={onKeyDown}
        onPointerLeave={() => setHover(null)}
      >
        <svg width="100%" height={height} className="block">
          <Axes
            max={max}
            ticks={ticks}
            width={width}
            height={height}
            labels={labels}
            format={format}
            xLabel={xLabel}
            yLabel={yLabel}
            integer={integer}
          />
          {shown.map((s) => {
            const pts = s.values.map((v, i) => [x(i), y(Number.isFinite(v) ? v : 0)] as [number, number]);
            const d = smooth ? smoothPath(pts) : pts.map((p, i) => `${i ? "L" : "M"}${p[0]},${p[1]}`).join(" ");
            const ink = seriesInk(s.key, series.indexOf(s));
            return (
              <g key={s.key}>
                {area && shown.length === 1 && (
                  <path
                    d={`${d} L${x(labels.length - 1)},${PAD.t + plotH} L${x(0)},${PAD.t + plotH} Z`}
                    className="fill-ink-faint"
                  />
                )}
                <path d={d} fill="none" style={{ stroke: ink }} strokeWidth={1.5} />
                {hover !== null && Number.isFinite(s.values[hover]) && (
                  <circle cx={x(hover)} cy={y(s.values[hover])} r={2.5} style={{ fill: ink }} />
                )}
              </g>
            );
          })}
          {hover !== null && (
            <line
              x1={x(hover)}
              x2={x(hover)}
              y1={PAD.t}
              y2={PAD.t + plotH}
              className="stroke-line"
              strokeWidth={1}
            />
          )}
          <HoverBands labels={labels} width={width} height={height} onHover={setHover} />
        </svg>
        {hover !== null && shown.length > 0 && (
          <HoverCard
            labels={labels}
            series={shown}
            index={hover}
            width={width}
            format={format}
            showTotal={shown.length > 1}
          />
        )}
      </div>
      <DataTable id={tableId} labels={labels} series={series} format={format} xLabel={xLabel} />
    </div>
  );
}
