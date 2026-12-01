import { useQuery } from "@tanstack/react-query";
import { api, type UsageBudgetLine } from "../api";
import { Card, Empty, Kpi, rowCls, Th, THead } from "../components/ui";
import { MultiLine, useAxisLabels } from "../components/Chart";
import { RangeControls } from "../components/RangeControls";
import { RefreshAll } from "../components/RefreshAll";
import { bucketLabels, compactNum, ms, num, useMoney } from "../lib/format";
import { resetText, spendText } from "../lib/budget";
import { useT, type MessageKey } from "../lib/i18n";
import { useUrlRange } from "../lib/urlState";

// Self-service cost view: what am I spending, on what, and how much is
// left — scoped server-side by the session (own keys / own teams / org-wide).
// OpenRouter's activity page is the UX benchmark.

/** One budget the principal burns against: each window with its spend, share
 *  and reset, the same rows the Budgets overview shows. */
function BurnBar({
  line,
  money,
}: {
  line: UsageBudgetLine;
  money: (n: number | null | undefined) => string;
}) {
  const t = useT();
  return (
    <div className="py-1.5" data-testid="usage-budget">
      <div className="flex items-baseline justify-between text-sm">
        <span>
          <span className="mr-2 rounded bg-slate-100 px-1.5 py-0.5 text-xs uppercase text-slate-500">
            {line.level}
          </span>
          {line.name}
        </span>
        <span className="text-xs text-slate-400">{line.policy ?? ""}</span>
      </div>
      {line.windows.length === 0 ? (
        <p className="text-xs text-amber-700">
          {t("policies.budgetEnforcesNothing", { policy: line.policy ?? "—", source: line.source })}
        </p>
      ) : (
        line.windows.map((w) => {
          const pct = w.spent_share == null ? null : Math.min(100, w.spent_share * 100);
          const barColor =
            pct == null ? "" : pct >= 90 ? "bg-red-500" : pct >= 70 ? "bg-amber-500" : "bg-green-500";
          return (
            <div key={w.period} className="mt-1">
              <div className="flex items-baseline justify-between text-xs text-slate-500">
                <span>
                  {t(`policies.period.${w.period}` as MessageKey)} · {resetText(w, t)}
                </span>
                <span className="tabular-nums">{spendText(w, money, t)}</span>
              </div>
              {pct != null ? (
                <div className="mt-1 h-2 w-full overflow-hidden rounded bg-slate-100">
                  <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
                </div>
              ) : (
                // An unread window: an empty dashed track, never a 0% bar.
                <div className="mt-1 h-2 w-full rounded border border-dashed border-slate-200" />
              )}
            </div>
          );
        })
      )}
    </div>
  );
}

function TokenBreakdown({ row }: { row: { tokens_in: number; tokens_out: number; cached_tokens: number; cache_write_tokens: number; reasoning_tokens: number } }) {
  const t = useT();
  const parts: string[] = [
    `${t("usage.td.in")}: ${num.format(row.tokens_in)}`,
    `${t("usage.td.out")}: ${num.format(row.tokens_out)}`,
  ];
  if (row.cached_tokens) parts.push(`${t("usage.td.cached")}: ${num.format(row.cached_tokens)}`);
  if (row.cache_write_tokens) parts.push(`${t("usage.td.cacheWrite")}: ${num.format(row.cache_write_tokens)}`);
  if (row.reasoning_tokens) parts.push(`${t("usage.td.reasoning")}: ${num.format(row.reasoning_tokens)}`);
  return <span className="text-xs text-slate-500">{parts.join(" · ")}</span>;
}

export function Usage() {
  const t = useT();
  const money = useMoney();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const axis = useAxisLabels();
  const windows = [
    { id: "24h", label: "24h" },
    { id: "7d", label: "7d" },
    { id: "30d", label: "30d" },
    { id: "all", label: t("usage.windowAll") },
  ];
  const [range, setRange] = useUrlRange("30d", { windows });
  const rangeLabel = range.window === "custom" ? t("usage.customRange") : range.window;
  const summary = useQuery({
    queryKey: ["usage-summary", range.window, range.since, range.until],
    queryFn: () => api.usageSummary(range),
  });
  const series = useQuery({
    queryKey: ["usage-timeseries", range.window, range.since, range.until],
    queryFn: () => api.usageTimeseries(range),
  });
  const models = useQuery({
    queryKey: ["usage-models", range.window, range.since, range.until],
    queryFn: () => api.usageModels(range),
  });
  const sessions = useQuery({
    queryKey: ["usage-sessions", range.window, range.since, range.until],
    queryFn: () => api.usageSessions(range),
  });

  const s = summary.data;
  const scopeLabel =
    s?.scope === "own"
      ? t("usage.scope.own")
      : s?.scope === "team"
        ? t("usage.scope.team")
        : t("usage.scope.org");

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-slate-500">{t("usage.intro", { scope: scopeLabel })}</p>
        <div className="flex shrink-0 flex-wrap items-end gap-3 self-end sm:self-auto">
          <RangeControls value={range} onChange={setRange} windows={windows} />
          <RefreshAll />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label={t("usage.kpiSpend", { range: rangeLabel })} value={s ? money(s.summary.cost) : "—"} />
        <Kpi label={t("usage.kpiRequests")} value={s ? num.format(s.summary.requests) : "—"} />
        <Kpi
          label={t("usage.kpiTokens")}
          value={s ? compactNum.format(s.summary.tokens) : "—"}
          title={s ? num.format(s.summary.tokens) : undefined}
        />
        <Kpi label={t("usage.kpiAvgLatency")} value={s && s.summary.requests ? ms(s.summary.avg_latency_ms) : "—"} />
      </div>

      <Card>
        <h3 className="mb-2 text-sm font-semibold">{t("usage.budgetTitle")}</h3>
        {s && s.budgets.length ? (
          s.budgets.map((b) => <BurnBar key={`${b.level}:${b.id}`} line={b} money={money} />)
        ) : (
          <p className="text-sm text-slate-500">{t("usage.noBudgets")}</p>
        )}
      </Card>

      <Card>
        <h3 className="mb-1 text-sm font-semibold">{t("usage.trendTitle")}</h3>
        <p className="mb-3 text-xs text-slate-500">
          {t("usage.trendSub", { bucket: axis.bucket(series.data?.bucket), range: rangeLabel })}
        </p>
        {/* Single series by design: this page is scoped to the caller's own
            keys (costs:read), while the per-model split lives behind
            analytics:read — splitting here would 403 a self-service user and
            take their cost chart with it. The per-model breakdown is the table
            below. */}
        <MultiLine
          labels={bucketLabels(
            (series.data?.points ?? []).map((p) => p.bucket),
            series.data?.bucket ?? "day",
          )}
          series={[
            {
              key: t("usage.trendTitle"),
              values: (series.data?.points ?? []).map((p) => p.cost),
            },
          ]}
          ariaLabel={t("usage.trendTitle")}
          xLabel={axis.time(series.data?.bucket)}
          yLabel={axis.cost}
          format={money}
          legend={false}
          area
        />
      </Card>

      <Card>
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold">{t("usage.exportTitle")}</h3>
          <div className="flex gap-2 text-sm">
            <a
              href={api.usageExportUrl(range, "csv")}
              className="rounded-sm border border-line px-2.5 py-1 text-slate-600 hover:bg-hover"
              download
            >
              CSV
            </a>
            <a
              href={api.usageExportUrl(range, "jsonl")}
              className="rounded-sm border border-line px-2.5 py-1 text-slate-600 hover:bg-hover"
              download
            >
              JSONL
            </a>
          </div>
        </div>
        <p className="text-xs text-slate-500">{t("usage.exportNote")}</p>
      </Card>

      <Card>
        <h3 className="mb-3 text-sm font-semibold">{t("usage.byModelTitle")}</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("usage.th.model")}</Th>
              <Th right>{t("usage.th.requests")}</Th>
              <Th right>{t("usage.th.tokens")}</Th>
              <Th>{t("usage.th.breakdown")}</Th>
              <Th right>{t("usage.th.cost")}</Th>
            </THead>
            <tbody>
              {(models.data?.items ?? []).map((m) => (
                <tr key={String(m.model)} className={rowCls}>
                  <td className="py-1.5 font-medium">{String(m.model)}</td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(m.requests)}</td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(m.tokens)}</td>
                  <td className="py-1.5">
                    <TokenBreakdown row={m} />
                  </td>
                  <td className="py-1.5 text-right tabular-nums">{money(m.cost)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {models.data && models.data.items.length === 0 && <Empty title={t("usage.noUsage")} />}
        </div>
      </Card>

      <Card>
        <h3 className="mb-3 text-sm font-semibold">{t("usage.bySessionTitle")}</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("usage.th.session")}</Th>
              <Th right>{t("usage.th.requests")}</Th>
              <Th right>{t("usage.th.tokens")}</Th>
              <Th>{t("usage.th.breakdown")}</Th>
              <Th right>{t("usage.th.cost")}</Th>
            </THead>
            <tbody>
              {(sessions.data?.items ?? []).map((s, i) => (
                <tr key={s.session_id ?? `untagged-${s.agent}-${i}`} className={rowCls}>
                  <td className="py-1.5 font-medium">
                    {s.untagged ? (
                      <span className="text-slate-500" title={t("usage.noSessionBucket")}>
                        {t("usage.noSessionBucket")}
                        {s.agent && <span className="ml-2">{s.agent}</span>}
                      </span>
                    ) : (
                      String(s.session_id)
                    )}
                  </td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(s.requests)}</td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(s.tokens)}</td>
                  <td className="py-1.5">
                    <TokenBreakdown row={s} />
                  </td>
                  <td className="py-1.5 text-right tabular-nums">{money(s.cost)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {sessions.data && sessions.data.items.length === 0 && (
            <Empty
              title={t("usage.noSessions", {
                header: meta.data?.session_header ?? "X-EinfachLLM-Session",
              })}
            />
          )}
        </div>
      </Card>
    </div>
  );
}
