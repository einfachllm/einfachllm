import { Fragment, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api, type PerformanceRow } from "../api";
import { Card, Field, Kpi, Seg, Select } from "../components/ui";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { LatencySpread } from "../components/LatencySpread";
import { ms, msMeasured, num } from "../lib/format";
import { useT } from "../lib/i18n";

const WINDOWS: { id: string; label: string }[] = [
  { id: "1h", label: "1h" },
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
];

// Refetch cadence scaled to the window: a 7d aggregate cannot visibly
// change every 15s, so wider windows poll the (heavier) query less often.
const REFETCH_MS: Record<string, number> = {
  "1h": 15_000,
  "24h": 60_000,
  "7d": 300_000,
};

function rps(r: PerformanceRow): string {
  if (r.rps == null) return "—";
  if (r.rps >= 1) return r.rps.toFixed(1);
  // A few requests over a long window round to 0.000, which reads as "no
  // traffic"; say it is below the display resolution instead.
  if (r.rps > 0 && r.rps < 0.001) return "<0.001";
  return r.rps.toFixed(3);
}

function labelOf(row: PerformanceRow, key: string): string {
  return String(row[key] ?? "—");
}

function errorCell(r: PerformanceRow): string {
  return r.errors > 0
    ? `${num.format(r.errors)} · ${(r.error_rate * 100).toFixed(1)}%`
    : "—";
}

/** The metric cells of one table row, shared by group rows and their
 * expanded breakdown rows. */
function MetricCells({ r }: { r: PerformanceRow }) {
  return (
    <>
      <td className="py-1.5 text-right tabular-nums">
        {num.format(r.requests)}
      </td>
      <td className="py-1.5 text-right tabular-nums">{rps(r)}</td>
      <td className="py-1.5 text-right tabular-nums">
        {r.requests > 0 ? ms(r.avg_latency_ms) : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {r.requests > 0 ? ms(r.p50_latency_ms) : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {r.requests > 0 ? ms(r.p95_latency_ms) : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {r.requests > 0 ? ms(r.p99_latency_ms) : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {r.avg_ttft_ms > 0 ? ms(r.avg_ttft_ms) : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {msMeasured(r.avg_gateway_overhead_ms)}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {msMeasured(r.avg_upstream_ttfb_ms)}
      </td>
      <td className="py-1.5 text-right tabular-nums">
        {tps(r.tokens_per_second)}
      </td>
      <td className="py-1.5 text-right tabular-nums">{errorCell(r)}</td>
      <td className="py-1.5 text-right tabular-nums">
        {r.errors > 0
          ? `${num.format(r.errors_4xx)} / ${num.format(r.errors_5xx)}`
          : "—"}
      </td>
    </>
  );
}

const COLS = 13;

/** How a group row expands: filter by this dimension, list the other one. */
type Expand = { window: string; refetchInterval: number };

/** The breakdown rows under one expanded group: a provider lists the models
 * it served, a model the providers that served it. */
function BreakdownRows({
  dimKey,
  value,
  expand,
}: {
  dimKey: string;
  value: string;
  expand: Expand;
}) {
  const t = useT();
  const byProvider = dimKey === "provider_id";
  const query = useQuery({
    queryKey: [
      "performance",
      expand.window,
      byProvider ? "" : value,
      byProvider ? value : "",
    ],
    queryFn: () =>
      api.performance(
        expand.window,
        byProvider ? { provider: value } : { model: value },
      ),
    refetchInterval: expand.refetchInterval,
  });
  const subKey = byProvider ? "model" : "provider_id";
  const rows = (byProvider ? query.data?.models : query.data?.providers) ?? [];
  const note = (text: string, cls = "text-slate-500") => (
    <tr className="border-b border-line-soft">
      <td colSpan={COLS} className={"py-1.5 pl-6 text-xs " + cls}>
        {text}
      </td>
    </tr>
  );
  if (query.isPending) return note(t("performance.loadingBreakdown"));
  if (query.isError && rows.length === 0)
    return note(
      t("performance.breakdownFailed", {
        error: String(query.error.message ?? query.error),
      }),
      "text-danger",
    );
  if (rows.length === 0) return note(t("performance.noData"));
  return (
    <>
      {rows.map((r) => (
        <tr
          key={labelOf(r, subKey)}
          className="border-b border-line-soft bg-hover-soft/40 text-ink-60"
        >
          <td className="py-1.5 pl-6">
            <span aria-hidden="true">↳ </span>
            <span>{labelOf(r, subKey)}</span>
          </td>
          <MetricCells r={r} />
        </tr>
      ))}
    </>
  );
}

function PerfTable({
  title,
  dimKey,
  dimLabel,
  rows,
  expand,
}: {
  title: string;
  dimKey: string;
  dimLabel: string;
  rows: PerformanceRow[];
  /** When set, a row click expands the group into its breakdown by the other
   * dimension in place, so the overview stays on screen. */
  expand?: Expand;
}) {
  const t = useT();
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const toggle = (value: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (!next.delete(value)) next.add(value);
      return next;
    });
  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold">{title}</h2>
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500">{t("performance.noData")}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full whitespace-nowrap text-sm">
            <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
              <tr className="border-b border-line">
                <th className="py-1.5 font-normal">{dimLabel}</th>
                <th className="py-1.5 text-right font-normal">
                  {t("performance.th.requests")}
                </th>
                <th className="py-1.5 text-right font-normal">req/s</th>
                <th
                  className="py-1.5 text-right font-normal"
                  title={t("performance.m.avgLatency")}
                >
                  {t("performance.th.avg")}
                </th>
                <th className="py-1.5 text-right font-normal">p50</th>
                <th className="py-1.5 text-right font-normal">p95</th>
                <th className="py-1.5 text-right font-normal">p99</th>
                <th className="py-1.5 text-right font-normal">TTFT</th>
                <th
                  className="py-1.5 text-right font-normal"
                  title={t("performance.overheadHint")}
                >
                  {t("performance.th.overhead")}
                </th>
                <th
                  className="py-1.5 text-right font-normal"
                  title={t("performance.upstreamHint")}
                >
                  {t("performance.th.upstream")}
                </th>
                <th
                  className="py-1.5 text-right font-normal"
                  title={t("performance.tpsHint")}
                >
                  {t("performance.th.tps")}
                </th>
                <th className="py-1.5 text-right font-normal">
                  {t("performance.th.errors")}
                </th>
                <th className="py-1.5 text-right font-normal">4xx / 5xx</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const value = labelOf(r, dimKey);
                const isOpen = open.has(value);
                return (
                  <Fragment key={value}>
                    <tr
                      className={
                        "border-b border-line-soft hover:bg-hover-soft" +
                        (expand ? " cursor-pointer" : "")
                      }
                      onClick={expand ? () => toggle(value) : undefined}
                    >
                      <td className="py-1.5">
                        {expand ? (
                          <button
                            type="button"
                            className="inline-flex items-center gap-1 text-left"
                            aria-expanded={isOpen}
                            aria-label={t(
                              isOpen
                                ? "performance.collapse"
                                : "performance.expand",
                              { name: value },
                            )}
                            onClick={(e) => {
                              e.stopPropagation();
                              toggle(value);
                            }}
                          >
                            <span
                              aria-hidden="true"
                              className="w-3 text-ink-60"
                            >
                              {isOpen ? "▾" : "▸"}
                            </span>
                            <span>{value}</span>
                          </button>
                        ) : (
                          value
                        )}
                      </td>
                      <MetricCells r={r} />
                    </tr>
                    {expand && isOpen && (
                      <BreakdownRows
                        dimKey={dimKey}
                        value={value}
                        expand={expand}
                      />
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

/** Observed decode rate. Em-dash when the group had no streaming traffic:
 * nothing was measured, which must not read as zero throughput. */
function tps(v: number | null): string {
  if (v == null || !Number.isFinite(v) || v <= 0) return "—";
  return v >= 100 ? num.format(Math.round(v)) : v.toFixed(1);
}

/** Every number the drill-down has for one selection: the headline figures as
 * KPI blocks, the operational detail behind a collapsible, the same shape as
 * the dashboard's "More operational metrics". */
function SelectionDetail({
  title,
  row,
}: {
  title: string;
  row: PerformanceRow | undefined;
}) {
  const t = useT();
  if (row === undefined) {
    return (
      <Card>
        <h2 className="mb-3 text-sm font-semibold">{title}</h2>
        <p className="text-sm text-slate-500">{t("performance.noData")}</p>
      </Card>
    );
  }
  return (
    <>
      <h2 className="text-sm font-semibold">{title}</h2>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <Kpi
          label={t("performance.th.requests")}
          value={num.format(row.requests)}
        />
        <Kpi label="req/s" value={rps(row)} />
        <Kpi
          label={t("performance.m.avgLatency")}
          value={row.requests > 0 ? ms(row.avg_latency_ms) : "—"}
        />
        <Kpi
          label={t("performance.th.errors")}
          value={num.format(row.errors)}
          delta={
            row.errors > 0 ? (
              <span className="text-danger">
                {(row.error_rate * 100).toFixed(1)}%
              </span>
            ) : undefined
          }
        />
      </div>
      <details className="surface rounded-md border border-line-soft bg-white px-4 py-3">
        <summary className="cursor-pointer select-none text-sm font-semibold text-slate-700">
          {t("performance.moreMetrics")}
        </summary>
        <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-5">
          <Kpi
            label="p50"
            value={row.requests > 0 ? ms(row.p50_latency_ms) : "—"}
          />
          <Kpi
            label="p95"
            value={row.requests > 0 ? ms(row.p95_latency_ms) : "—"}
          />
          <Kpi
            label="p99"
            value={row.requests > 0 ? ms(row.p99_latency_ms) : "—"}
          />
          <Kpi
            label="TTFT"
            value={row.avg_ttft_ms > 0 ? ms(row.avg_ttft_ms) : "—"}
          />
          <Kpi
            label={t("performance.th.overhead")}
            value={msMeasured(row.avg_gateway_overhead_ms)}
          />
          <Kpi
            label={t("performance.th.upstream")}
            value={msMeasured(row.avg_upstream_ttfb_ms)}
          />
          <Kpi
            label={t("performance.th.tps")}
            value={tps(row.tokens_per_second)}
          />
          <Kpi label="4xx" value={num.format(row.errors_4xx)} />
          <Kpi label="5xx" value={num.format(row.errors_5xx)} />
        </div>
      </details>
    </>
  );
}

/** Options for one drill-down select: the overview's groups, plus the active
 * value when it has dropped out of the (top-N) overview. */
function options(
  rows: PerformanceRow[],
  dimKey: string,
  selected: string,
): string[] {
  const names = rows.map((r) => labelOf(r, dimKey));
  return selected && !names.includes(selected) ? [selected, ...names] : names;
}

export function Performance() {
  const t = useT();
  // Window and selection live in the URL (?window=…&model=…&provider=…) so the
  // back button, a reload and a shared link all land on the same view.
  const [params, setParams] = useSearchParams();
  const rawWindow = params.get("window") ?? "";
  const window = WINDOWS.some((w) => w.id === rawWindow) ? rawWindow : "24h";
  const model = params.get("model") ?? "";
  const provider = params.get("provider") ?? "";
  const update = (key: string, value: string) =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      if (value === "" || (key === "window" && value === "24h"))
        next.delete(key);
      else next.set(key, value);
      return next;
    });
  const setWindow = (v: string) => update("window", v);
  const setModel = (v: string) => update("model", v);
  const setProvider = (v: string) => update("provider", v);
  const refetchInterval = REFETCH_MS[window] ?? 60_000;

  // The unfiltered query always runs: it feeds the pickers, so the option lists
  // stay put while a selection narrows everything below them.
  const overview = useQuery({
    queryKey: ["performance", window],
    queryFn: () => api.performance(window),
    refetchInterval,
  });
  const selected = model !== "" || provider !== "";
  const scoped = useQuery({
    queryKey: ["performance", window, model, provider],
    queryFn: () => api.performance(window, { model, provider }),
    enabled: selected,
    refetchInterval,
  });

  const query = selected ? scoped : overview;
  const data = query.data;
  const providers = data?.providers ?? [];
  const models = data?.models ?? [];
  // With a model picked the scoped `models` list holds exactly its totals row;
  // with only a provider picked, `providers` does.
  const detail = model
    ? models.find((r) => labelOf(r, "model") === model)
    : providers.find((r) => labelOf(r, "provider_id") === provider);
  // One selection breaks down by the other dimension; with both there is
  // nothing left to split, so the detail block stands alone.
  const breakdown = model
    ? provider
      ? null
      : "provider"
    : provider
      ? "model"
      : null;
  const name = [model, provider].filter(Boolean).join(" · ");
  const expand: Expand = { window, refetchInterval };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        {/* Percentiles are over successful requests; the errors column adds each
            group's failed-request count and rate. */}
        <span className="text-xs text-slate-500">{t("performance.intro")}</span>
        <span className="flex flex-wrap items-end gap-3">
          <Seg
            label={t("range.label")}
            options={WINDOWS}
            value={window}
            onChange={setWindow}
          />
          <RefreshAll />
        </span>
      </div>

      <Card>
        <div className="flex flex-wrap items-end gap-4">
          <div className="w-56">
            <Field label={t("performance.dim.model")}>
              <Select value={model} onChange={(e) => setModel(e.target.value)}>
                <option value="">{t("performance.allModels")}</option>
                {options(overview.data?.models ?? [], "model", model).map(
                  (name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ),
                )}
              </Select>
            </Field>
          </div>
          <div className="w-56">
            <Field label={t("performance.dim.provider")}>
              <Select
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
              >
                <option value="">{t("performance.allProviders")}</option>
                {options(
                  overview.data?.providers ?? [],
                  "provider_id",
                  provider,
                ).map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          {selected ? (
            <button
              type="button"
              className="py-2 text-sm text-accent hover:underline"
              onClick={() =>
                setParams((prev) => {
                  const next = new URLSearchParams(prev);
                  next.delete("model");
                  next.delete("provider");
                  return next;
                })
              }
            >
              {t("performance.reset")}
            </button>
          ) : (
            <span className="py-2 text-xs text-slate-500">
              {t("performance.drilldownHint")}
            </span>
          )}
        </div>
      </Card>

      <QueryStatus query={query} quiet />
      {data && (
        <>
          {selected && (
            <SelectionDetail
              title={t("performance.detailFor", { name })}
              row={detail}
            />
          )}

          {breakdown === "provider" && (
            <>
              <Card>
                <h2 className="mb-3 text-sm font-semibold">
                  {t("performance.latencyByProvider")}
                </h2>
                <LatencySpread
                  rows={providers}
                  dimKey="provider_id"
                  onPick={setProvider}
                />
              </Card>
              <PerfTable
                title={t("performance.byProvider")}
                dimKey="provider_id"
                dimLabel={t("performance.dim.provider")}
                rows={providers}
              />
            </>
          )}

          {breakdown === "model" && (
            <>
              <Card>
                <h2 className="mb-3 text-sm font-semibold">
                  {t("performance.latencyByModel")}
                </h2>
                <LatencySpread rows={models} dimKey="model" onPick={setModel} />
              </Card>
              <PerfTable
                title={t("performance.byModel")}
                dimKey="model"
                dimLabel={t("performance.dim.model")}
                rows={models}
              />
            </>
          )}

          {!selected && (
            <>
              <Card>
                <h2 className="mb-3 text-sm font-semibold">
                  {t("performance.latencyByProvider")}
                </h2>
                <LatencySpread
                  rows={providers}
                  dimKey="provider_id"
                  onPick={setProvider}
                />
              </Card>

              {/* Side by side only where both eleven-column tables fit unscrolled. */}
              <div className="grid gap-4 2xl:grid-cols-2">
                <PerfTable
                  title={t("performance.byProvider")}
                  dimKey="provider_id"
                  dimLabel={t("performance.dim.provider")}
                  rows={providers}
                  expand={expand}
                />
                <PerfTable
                  title={t("performance.byModel")}
                  dimKey="model"
                  dimLabel={t("performance.dim.model")}
                  rows={models}
                  expand={expand}
                />
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
