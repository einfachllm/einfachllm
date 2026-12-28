import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  api,
  ApiError,
  type BudgetRow,
  type BudgetWindowStatus,
  type HealthStatus,
  type McpServerRow,
  type RangeParams,
  type SeriesMetric,
  type TopRow,
} from "../api";
import { Card, Field, Kpi, rowCls, Seg, Select, StatusCard, Th, THead } from "../components/ui";
import { StackedBars, useAxisLabels } from "../components/Chart";
import { RangeControls, rangeMinutes } from "../components/RangeControls";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { TeamFilter, useTeamFilter } from "../components/TeamFilter";
import { bucketLabels, compactNum, ms, num, useMoney } from "../lib/format";
import { useT, useTn, type MessageKey } from "../lib/i18n";
import { useUrlParam, useUrlRange } from "../lib/urlState";

function Delta({
  cur,
  prev,
  invert = false,
  points = false,
  neutral,
}: {
  cur: number;
  prev: number | undefined;
  // When true, an increase is "bad" (red) — e.g. latency, where lower is better.
  invert?: boolean;
  // Render the difference in percentage *points* rather than as a percentage
  // change. For a rate that is already a ratio (cache hit rate, error rate),
  // "+40%" is ambiguous and a prior period of 0 would print "NEW" for what is
  // really a move from 0 pp — the points form says what actually changed.
  points?: boolean;
  // More requests, tokens or cost is neither good nor bad: no color.
  neutral?: boolean;
}) {
  const t = useT();
  const tone = (good: boolean) => (neutral ? "text-slate-500" : good ? "text-green-600" : "text-danger");
  if (prev === undefined) return null;
  if (points) {
    const diff = (cur - prev) * 100;
    if (Math.abs(diff) < 0.05) return null;
    const up = diff > 0;
    return (
      <span className={tone(invert ? !up : up)}>
        {up ? "▲" : "▼"} {Math.abs(diff).toFixed(1)} pp
      </span>
    );
  }
  if (prev === 0)
    return cur > 0 ? <span className={tone(!invert)}>{t("dashboard.deltaNew")}</span> : null;
  const pct = ((cur - prev) / prev) * 100;
  // Rounds to 0%: nothing changed, so there is no arrow to color.
  if (Math.abs(pct) < 0.5) return null;
  const up = pct >= 0;
  const good = invert ? !up : up;
  return (
    <span className={tone(good)}>
      {up ? "▲" : "▼"} {Math.abs(pct).toFixed(0)}%
    </span>
  );
}

/** Share of prompt tokens the provider served from its cache. Derived rather
 * than returned: /stats/summary already carries both terms, and computing it
 * here keeps the KPI and the token figures beside it from ever disagreeing. */
function cacheHitRate(s: { cached_tokens: number; tokens_in: number } | undefined) {
  if (!s || s.tokens_in <= 0) return undefined;
  return s.cached_tokens / s.tokens_in;
}

// "Top {dimension}" headings and singular column labels — per-dimension keys,
// never string concatenation (German compounds differently).
const TOP_TITLE_KEYS: Record<string, MessageKey> = {
  models: "dashboard.top.models",
  providers: "dashboard.top.providers",
  keys: "dashboard.top.keys",
  users: "dashboard.top.users",
  agents: "dashboard.top.agents",
  sessions: "dashboard.top.sessions",
  tools: "dashboard.top.tools",
  teams: "dashboard.top.teams",
};
const TOP_DIM_KEYS: Record<string, MessageKey> = {
  models: "dashboard.dim.models",
  providers: "dashboard.dim.providers",
  keys: "dashboard.dim.keys",
  users: "dashboard.dim.users",
  agents: "dashboard.dim.agents",
  sessions: "dashboard.dim.sessions",
  tools: "dashboard.dim.tools",
  teams: "dashboard.dim.teams",
};
const TOP_DIMENSIONS = Object.keys(TOP_TITLE_KEYS);

function loadTopDimension(): string {
  try {
    const stored = localStorage.getItem("dashboard-top-dimension");
    if (stored && TOP_DIMENSIONS.includes(stored)) return stored;
  } catch {
    // Storage is optional (private mode and locked-down browsers may deny it).
  }
  return "models";
}

function TopTable({
  dimension,
  range,
  team,
  money,
}: {
  dimension: string;
  range: RangeParams;
  team: string;
  money: (n: number) => string;
}) {
  const t = useT();
  const q = useQuery({
    queryKey: ["top", dimension, range.window, range.since, range.until, team],
    queryFn: () => api.top(dimension, range, undefined, team || undefined),
    refetchInterval: 15_000,
  });
  const items = q.data?.items ?? [];
  if (q.isError && items.length === 0) return <Card><h2 className="mb-3 text-sm font-semibold">{t(TOP_TITLE_KEYS[dimension])}</h2><QueryStatus query={q} quiet /></Card>;
  const metrics = new Set(["requests", "tokens", "cost", "avg_latency_ms", "avg_ttft_ms", "calls"]);
  const labelOf = (row: TopRow) => {
    // A team row carries its id and its name: show both, the name first.
    if (dimension === "teams") {
      const id = String(row.team_id);
      return row.team_name != null ? `${String(row.team_name)} (${id})` : id;
    }
    const key = Object.keys(row).find((k) => !metrics.has(k));
    return key ? String(row[key]) : "—";
  };
  // The tools dimension aggregates tool_call_logs and carries only a call
  // count — a two-column table instead of the usage metrics.
  if (dimension === "tools") {
    return (
      <Card>
        <h2 className="mb-3 text-sm font-semibold">{t(TOP_TITLE_KEYS[dimension])}</h2>
        <QueryStatus query={q} quiet />
        {items.length === 0 ? (
          <p className="text-sm text-slate-500">
            {q.isLoading ? t("common.loading") : t("dashboard.noData")}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <THead>
                <Th>{t(TOP_DIM_KEYS[dimension])}</Th>
                <Th right>{t("dashboard.th.calls")}</Th>
              </THead>
              <tbody>
                {items.map((row, i) => (
                  <tr key={i} className={rowCls}>
                    <td className="py-1.5">{labelOf(row)}</td>
                    <td className="py-1.5 text-right tabular-nums">
                      {num.format(Number(row.calls ?? 0))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    );
  }
  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold">{t(TOP_TITLE_KEYS[dimension])}</h2>
      <QueryStatus query={q} quiet />
      {items.length === 0 ? (
        <p className="text-sm text-slate-500">
          {q.isLoading ? t("common.loading") : t("dashboard.noData")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t(TOP_DIM_KEYS[dimension])}</Th>
              <Th right>{t("dashboard.th.requests")}</Th>
              <Th right>{t("dashboard.th.tokens")}</Th>
              <Th right>{t("dashboard.th.latency")}</Th>
              <Th right>{t("dashboard.th.ttft")}</Th>
              <Th right>{t("dashboard.th.cost")}</Th>
            </THead>
            <tbody>
              {items.map((row, i) => (
                <tr key={i} className={rowCls}>
                  <td className="py-1.5">{labelOf(row)}</td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(row.requests)}</td>
                  <td className="py-1.5 text-right tabular-nums">{num.format(row.tokens)}</td>
                  <td className="py-1.5 text-right tabular-nums">{ms(row.avg_latency_ms)}</td>
                  <td className="py-1.5 text-right tabular-nums">{ms(row.avg_ttft_ms)}</td>
                  <td className="py-1.5 text-right tabular-nums">{money(row.cost)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

// Traffic-light dot per provider health status: reachable+authed is green,
// reachable-but-broken is amber, unreachable is red, and a provider that cannot
// be probed at all is grey rather than a colour it has not earned.
const HEALTH_COLOR: Record<HealthStatus, string> = {
  ok: "bg-green-500",
  auth_error: "bg-amber-500",
  error: "bg-amber-500",
  unreachable: "bg-red-500",
  not_probeable: "bg-slate-300",
};


function ProviderHealthRow() {
  const t = useT();
  const health = useQuery({
    queryKey: ["providers-health"],
    queryFn: api.providersHealth,
    refetchInterval: 30_000,
    retry: false,
  });
  if (health.error instanceof ApiError && health.error.status === 403) return null;
  const entries = Object.entries(health.data ?? {}).sort(([a], [b]) => a.localeCompare(b));
  if (health.isError && entries.length === 0) return <Card><h2 className="mb-3 text-sm font-semibold">{t("dashboard.providers")}</h2><QueryStatus query={health} quiet /></Card>;
  if (entries.length === 0) return null;
  const healthy = entries.filter(([, h]) => h.status === "ok").length;
  return (
    <section aria-label={t("dashboard.providers")}>
      <Card className="py-2.5">
        <QueryStatus query={health} quiet />
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
          <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            {t("dashboard.providersHealthy", { ok: healthy, total: entries.length })}
          </span>
          {entries.map(([id, h]) => (
            <span key={id} className="inline-flex items-center gap-1.5" title={h.status}>
              <span
                className={"h-2.5 w-2.5 rounded-full " + (HEALTH_COLOR[h.status] ?? "bg-slate-400")}
              />
              <span>{id}</span>
              {h.latency_ms != null && (
                <span className="text-xs tabular-nums text-slate-500">{ms(h.latency_ms)}</span>
              )}
            </span>
          ))}
        </div>
      </Card>
    </section>
  );
}

/** Three configuration/health counts as tiles, mirroring the stats row above.
 * All three use cached admin reads already on the dashboard; they need no new
 * endpoint. Every tile hides itself when its read is forbidden (403) or empty,
 * so a principal without the matching permission sees no misleading figures. */
function StatusTiles() {
  const t = useT();
  const health = useQuery({
    queryKey: ["providers-health"],
    queryFn: api.providersHealth,
    refetchInterval: 30_000,
    retry: false,
  });
  const mcp = useQuery({
    queryKey: ["mcp-servers", "probe"],
    queryFn: () => api.mcpServers(true),
    refetchInterval: 60_000,
    retry: false,
  });
  const policies = useQuery({
    queryKey: ["policies"],
    queryFn: api.policies,
    refetchInterval: 60_000,
    retry: false,
  });

  const entries = Object.entries(health.data ?? {}).sort(([a], [b]) => a.localeCompare(b));
  // `not_probeable` (Bedrock, Vertex) says nothing about health, so it must not
  // be counted as a failure — the backend keeps such providers in routing.
  const providersOk = entries.filter(([, h]) => h.status === "ok").length;
  const providersUnknown = entries.filter(([, h]) => h.status === "not_probeable").length;
  const providersFailed = entries.length - providersOk - providersUnknown;
  // A failed or malformed probe read must not blank the page: degrade to no
  // tile, the same way the existing health strip degrades. Filter non-object
  // entries too — `Array.isArray` alone accepts `[null]`, which would throw on
  // `s.reachable`.
  const servers = Array.isArray(mcp.data)
    ? mcp.data.filter((s): s is McpServerRow => s != null && typeof s === "object")
    : [];
  const mcpOk = servers.filter((s) => s.reachable === true).length;
  const mcpProbed = servers.filter((s) => s.reachable != null).length;
  // Only probed servers count as reachable: a null probe is "unknown", not a
  // failure, and must never be folded into the unreachable figure.
  const mcpUnknown = servers.length - mcpProbed;
  const guardrails = policies.data?.guardrail_policies ?? [];

  // A tile's note is the honest name of what the number counts, not a trend.
  const providerNote =
    providersFailed === 0
      ? providersUnknown > 0
        ? t("dashboard.status.notProbeableDetail", { n: providersUnknown })
        : t("dashboard.status.allReachable")
      : providersFailed === 1
        ? t("dashboard.status.oneUnreachable")
        : t("dashboard.status.unreachable", { n: providersFailed });
  const mcpNote =
    mcpProbed === 0
      ? t("dashboard.status.notProbed")
      : mcpOk === mcpProbed
        ? t("dashboard.status.allReachable")
        : t("dashboard.status.unreachable", { n: mcpProbed - mcpOk });
  const guardrailNote =
    guardrails.length === 0
      ? t("dashboard.status.noGuardrails")
      : guardrails.some((p) => p.is_default)
        ? t("dashboard.status.guardrailDefault")
        : t("dashboard.status.guardrailActive");

  // A forbidden refresh keeps React Query's last successful data; hide the
  // tile in that case, like the existing health strip and the guardrail tile.
  const providersForbidden = health.error instanceof ApiError && health.error.status === 403;
  const mcpForbidden = mcp.error instanceof ApiError && mcp.error.status === 403;
  const tiles: ReactNode[] = [];
  if (!providersForbidden && entries.length > 0)
    tiles.push(
      <StatusCard
        key="providers"
        label={t("dashboard.status.providers")}
        value={
          providersUnknown === 0
            ? t("dashboard.kpiHealthy", { ok: providersOk, total: entries.length })
            : t("dashboard.kpiHealthyPartial", {
                ok: providersOk,
                total: providersOk + providersFailed,
                unknown: providersUnknown,
              })
        }
        title={providersUnknown > 0 ? t("dashboard.status.notProbeableDetail", { n: providersUnknown }) : undefined}
        note={providerNote}
        tone={providersFailed === 0 ? (providersUnknown === 0 ? "good" : "neutral") : "warn"}
        okLabel={t("dashboard.status.ok")}
        attentionLabel={t("dashboard.status.attention")}
      />,
    );
  if (!mcpForbidden && servers.length > 0)
    tiles.push(
      <StatusCard
        key="mcp"
        label={t("dashboard.status.mcpServers")}
        value={
          mcpProbed === servers.length
            ? t("dashboard.kpiHealthy", { ok: mcpOk, total: servers.length })
            : t("dashboard.kpiHealthyPartial", { ok: mcpOk, total: mcpProbed, unknown: mcpUnknown })
        }
        note={mcpNote}
        title={mcpProbed === servers.length ? undefined : t("dashboard.status.notProbedDetail", { n: mcpUnknown })}
        tone={mcpProbed === 0 ? "neutral" : mcpOk === mcpProbed ? "good" : mcpOk === 0 ? "bad" : "warn"}
        okLabel={t("dashboard.status.ok")}
        attentionLabel={t("dashboard.status.attention")}
      />,
    );
  if (policies.data && !policies.isError)
    tiles.push(
      <StatusCard
        key="guardrails"
        label={t("dashboard.status.guardrails")}
        value={num.format(guardrails.length)}
        note={guardrailNote}
        tone={guardrails.length === 0 ? "neutral" : "good"}
        okLabel={t("dashboard.status.ok")}
        attentionLabel={t("dashboard.status.attention")}
      />,
    );
  if (tiles.length === 0) return null;
  return <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">{tiles}</div>;
}

function BudgetsAtRisk({ money, team }: { money: (n: number) => string; team: string }) {
  const t = useT();
  const tn = useTn();
  const q = useQuery({
    queryKey: ["policies"],
    queryFn: api.policies,
    refetchInterval: 60_000,
    retry: false,
  });
  if (q.error instanceof ApiError && q.error.status === 403) return null;
  // One line per (entity, window): the money ceilings are `budget` policies
  // now, and each entity carries one or more windows. When narrowed to a team,
  // keep only that team's own budget and its members' budgets.
  type Line = { row: BudgetRow; window: BudgetWindowStatus };
  const rows = (q.data?.budgets ?? []).filter(
    (row) => !team || (row.level === "team" && row.id === team) || (row.level === "member" && row.team_id === team),
  );
  const limited: Line[] = rows.flatMap((row) =>
    row.windows
      // A window whose spend could not be read has no honest share: left
      // out rather than shown as unspent.
      .filter((window) => window.amount > 0 && window.spent_share != null)
      .map((window) => ({ row, window })),
  );
  if (q.isError && limited.length === 0) return <Card><h2 className="mb-3 text-sm font-semibold">{t("dashboard.budgetsAtRisk")}</h2><QueryStatus query={q} quiet /></Card>;
  if (limited.length === 0) return null; // nothing configured — no widget
  const ratio = (line: Line) => line.window.spent_share ?? 0;
  const atRisk = limited.filter((line) => ratio(line) >= 0.8).sort((a, b) => ratio(b) - ratio(a));
  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold">{t("dashboard.budgetsAtRisk")}</h2>
      <QueryStatus query={q} quiet />
      {atRisk.length === 0 ? (
        <p className="text-sm text-slate-500">{tn("dashboard.budgetsOk", limited.length)}</p>
      ) : (
        <ul className="space-y-3">
          {atRisk.map(({ row: b, window }) => {
            const pct = ratio({ row: b, window }) * 100;
            const over = pct >= 100;
            return (
              <li key={b.level + b.id + window.period}>
                <div className="mb-1 flex items-baseline justify-between text-sm">
                  <span>
                    {b.name}
                    <span className="ml-1.5 text-xs uppercase text-slate-400">
                      {b.level} · {window.period}
                    </span>
                  </span>
                  <span
                    className={
                      "tabular-nums text-xs font-medium " +
                      (over ? "text-danger" : "text-amber-600")
                    }
                  >
                    {money(window.spend ?? 0)} / {money(window.amount)} ({pct.toFixed(0)}%)
                  </span>
                </div>
                <div className="h-1.5 overflow-hidden rounded bg-slate-100">
                  <div
                    className={"h-full rounded " + (over ? "bg-red-500" : "bg-amber-500")}
                    style={{ width: Math.min(pct, 100) + "%" }}
                  />
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

// Shown instead of a wall of "—" tiles when the selected period has zero
// requests: tells a fresh operator what to do next. Steps are gated on the
// session's permissions; both queries are already cached by App.tsx.
function GettingStarted() {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const setup = useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus });
  const perms = session.data?.permissions ?? {};
  const steps: { to: string; label: string }[] = [];
  if (setup.data?.first_run && "reload:write" in perms)
    steps.push({ to: "/setup", label: t("dashboard.step.setup") });
  if ("keys:read" in perms) steps.push({ to: "/keys", label: t("dashboard.step.key") });
  if ("playground:use" in perms)
    steps.push({ to: "/playground", label: t("dashboard.step.playground") });
  if (steps.length === 0) return null;
  return (
    <Card className="bg-accent-100">
      <h2 className="text-sm font-semibold">{t("dashboard.gettingStarted.title")}</h2>
      <p className="mt-1 text-sm text-slate-600">{t("dashboard.gettingStarted.body")}</p>
      <ol className="mt-2 space-y-1 text-sm">
        {steps.map((st, i) => (
          <li key={st.to}>
            <span className="mr-1.5 text-slate-400">{i + 1}.</span>
            <Link to={st.to} className="text-accent hover:underline">
              {st.label}
            </Link>
          </li>
        ))}
      </ol>
    </Card>
  );
}

function TokenSplit({ local = 0, cloud = 0 }: { local?: number; cloud?: number }) {
  const t = useT();
  const total = local + cloud;
  if (total === 0) return null;
  const localPct = (local / total) * 100;
  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold">{t("dashboard.tokenSplit")}</h2>
      <div className="flex h-3 overflow-hidden rounded bg-slate-100">
        <div className="bg-accent-500" style={{ width: localPct + "%" }} />
        <div className="bg-slate-300" style={{ width: 100 - localPct + "%" }} />
      </div>
      <div className="mt-2 flex justify-between text-xs text-slate-500">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-accent-500" />
          {t("dashboard.localShare", { n: num.format(local), pct: localPct.toFixed(0) })}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-slate-300" />
          {t("dashboard.cloudShare", { n: num.format(cloud), pct: (100 - localPct).toFixed(0) })}
        </span>
      </div>
    </Card>
  );
}

/** What the gateway's response cache answered itself, against what the
 * providers answered: tokens replayed from storage vs. tokens a provider
 * produced, plus the provider cost those hits avoided. Not the provider's
 * prompt cache (the "Cache hit rate" tile). Hidden while nothing was hit. */
function ResponseCacheSplit({
  hits = 0,
  saved = 0,
  savedCost = 0,
  providers = 0,
  money,
}: {
  hits?: number;
  saved?: number;
  savedCost?: number;
  providers?: number;
  money: (n: number) => string;
}) {
  const t = useT();
  const total = saved + providers;
  if (hits === 0 || total === 0) return null;
  const cachePct = (saved / total) * 100;
  return (
    <Card>
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className="text-sm font-semibold">{t("dashboard.responseCache")}</h2>
        <span className="text-xs text-slate-500">
          {t("dashboard.responseCacheSaved", { cost: money(savedCost), hits: num.format(hits) })}
        </span>
      </div>
      <div className="flex h-3 overflow-hidden rounded bg-slate-100">
        <div className="bg-accent" style={{ width: cachePct + "%" }} />
        <div className="bg-slate-300" style={{ width: 100 - cachePct + "%" }} />
      </div>
      <div className="mt-2 flex justify-between text-xs text-slate-500">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-accent" />
          {t("dashboard.responseCacheShare", { n: num.format(saved), pct: cachePct.toFixed(0) })}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-slate-300" />
          {t("dashboard.providerShare", { n: num.format(providers), pct: (100 - cachePct).toFixed(0) })}
        </span>
      </div>
    </Card>
  );
}

/** Refusals in the window, by action. Denials are audit events and carry no
 * usage row, so a throttled client looks like a quiet one in every other panel
 * here. Hidden entirely without audit:read (403) — the dashboard degrades
 * rather than erroring, like the provider-health row. */
function Denials({ window, className = "" }: { window: string; className?: string }) {
  const t = useT();
  const q = useQuery({
    queryKey: ["denials", window],
    queryFn: () => api.denials(window),
    refetchInterval: 60_000,
    retry: false,
  });
  if (q.error instanceof ApiError && q.error.status === 403) return null;
  if (q.isError && (!q.data || q.data.total === 0)) return <Card><h2 className="mb-3 text-sm font-semibold">{t("dashboard.denials")}</h2><QueryStatus query={q} quiet /></Card>;
  if (!q.data || q.data.total === 0) return null;
  const max = Math.max(...q.data.items.map((i) => i.count));
  return (
    <Card className={className}>
      <div className="mb-3 flex items-baseline justify-between">
        <h2 className="text-sm font-semibold">{t("dashboard.denials")}</h2>
        <span className="text-xs tabular-nums text-slate-500">
          {t("dashboard.denialsTotal", { n: num.format(q.data.total) })}
        </span>
      </div>
      <QueryStatus query={q} quiet />
      <ul className="space-y-2">
        {q.data.items.slice(0, 6).map((item) => (
          <li key={item.action}>
            <div className="mb-1 flex items-baseline justify-between text-sm">
              <span className="truncate font-mono text-xs">{item.action}</span>
              <span className="ml-2 shrink-0 tabular-nums text-xs">{num.format(item.count)}</span>
            </div>
            <div className="h-1.5 overflow-hidden rounded bg-slate-100">
              <div
                className="h-full rounded bg-amber-500"
                style={{ width: (item.count / max) * 100 + "%" }}
              />
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

// The subset of SeriesMetric this chart offers, each with an axis title.
type TrendMetric = Extract<SeriesMetric, "cost" | "requests" | "tokens">;
const TREND_METRICS: { id: TrendMetric; label: MessageKey }[] = [
  { id: "cost", label: "dashboard.trendCost" },
  { id: "requests", label: "dashboard.trendRequests" },
  { id: "tokens", label: "dashboard.trendTokens" },
];
const TREND_METRIC_IDS = TREND_METRICS.map((m) => m.id);

type TrendGroup = "model" | "provider" | "team";
const TREND_GROUPS: { id: TrendGroup; label: MessageKey }[] = [
  { id: "model", label: "dashboard.trendGroupModel" },
  { id: "provider", label: "dashboard.trendGroupProvider" },
  { id: "team", label: "dashboard.trendGroupTeam" },
];
const TREND_SUB_KEYS: Record<TrendGroup, MessageKey> = {
  model: "dashboard.callTrendSub",
  provider: "dashboard.callTrendSubProvider",
  team: "dashboard.callTrendSubTeam",
};
const TREND_GROUP_IDS = TREND_GROUPS.map((g) => g.id);

export function Dashboard() {
  const t = useT();
  const money = useMoney();
  const [range, setRange] = useUrlRange("24h");
  const [topDimension, setTopDimension] = useState(loadTopDimension);
  const axis = useAxisLabels();
  // Metric and split live in the URL with the range, so a shared link or a
  // reload lands on the same chart.
  const [trendMetric, setTrendMetric] = useUrlParam<TrendMetric>("metric", "cost", {
    allowed: TREND_METRIC_IDS,
  });
  const [trendGroup, setTrendGroup] = useUrlParam<TrendGroup>("split", "model", {
    allowed: TREND_GROUP_IDS,
  });
  // Every read below is narrowed to this team ("" = every team in reach).
  const [team, setTeam] = useTeamFilter();
  const rangeLabel = range.window === "custom" ? t("dashboard.customRange") : range.window;
  // The previous-period delta only exists for named windows.
  const hasPrev = range.window !== "all" && range.window !== "custom";
  const showTrend = range.window !== "all";

  const cur = useQuery({
    queryKey: ["summary", range.window, range.since, range.until, team],
    queryFn: () => api.summary(range, false, team || undefined),
    refetchInterval: 10_000,
  });
  const prev = useQuery({
    queryKey: ["summary-prev", range.window, team],
    queryFn: () => api.summary(range, true, team || undefined),
    enabled: hasPrev,
  });
  // /stats/series runs three aggregates where /timeseries runs one, so it polls
  // at half the rate of the summary tiles rather than matching them.
  const series = useQuery({
    queryKey: ["series", trendMetric, trendGroup, range.window, range.since, range.until, team],
    queryFn: () =>
      api.series(range, {
        metric: trendMetric,
        group_by: trendGroup,
        limit: 6,
        team: team || undefined,
      }),
    refetchInterval: 30_000,
    enabled: showTrend,
  });

  const s = cur.data;
  const p = hasPrev ? prev.data : undefined;
  const mins = rangeMinutes(range);
  const rpm = s && mins ? s.requests / mins : null;
  const tpm = s && mins ? s.tokens / mins : null;
  const hitRate = cacheHitRate(s);
  // The peak comes from the trend's own buckets, so the tile and the chart
  // beside it always agree on what "a bucket" is.
  const peak = series.data?.buckets.length
    ? Math.max(
        ...series.data.buckets.map((_, i) => {
          const stacked = series.data!.series.reduce((sum, e) => sum + e.values[i], 0);
          return stacked + (series.data!.other?.values[i] ?? 0);
        }),
      )
    : null;
  return (
    <div className="space-y-6">
      {/* One control bar: scope, window and the page's single refresh. */}
      <div className="flex flex-wrap items-end justify-end gap-3">
        <TeamFilter range={range} value={team} onChange={setTeam} />
        <RangeControls value={range} onChange={setRange} />
        <RefreshAll />
      </div>
      <ProviderHealthRow />
      <StatusTiles />

      <QueryStatus query={cur} quiet />
      {s && !cur.isError && !team && s.requests === 0 && s.errors === 0 && <GettingStarted />}

      {/* Six tiles in one row from xl: the token count is abbreviated
          (exact figure on hover), so no tile needs a very wide viewport. */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-6">
        <Kpi
          label={t("dashboard.kpiRequests")}
          value={s ? num.format(s.requests) : "—"}
          delta={s && <Delta cur={s.requests} prev={p?.requests} neutral />}
        />
        <Kpi
          label={t("dashboard.kpiCost")}
          value={s ? money(s.cost) : "—"}
          delta={s && <Delta cur={s.cost} prev={p?.cost} neutral />}
        />
        <Kpi
          label={t("dashboard.kpiAvgLatency")}
          value={s && s.requests ? ms(s.avg_latency_ms) : "—"}
          delta={s && <Delta cur={s.avg_latency_ms} prev={p?.avg_latency_ms} invert />}
        />
        <Kpi
          label={t("dashboard.kpiErrorRate")}
          value={s && (s.requests || s.errors) ? `${(s.error_rate * 100).toFixed(1)}%` : "—"}
          delta={s && <Delta cur={s.error_rate} prev={p?.error_rate} invert points />}
        />
        <Kpi
          label={t("dashboard.kpiCacheHitRate")}
          value={hitRate != null ? `${(hitRate * 100).toFixed(1)}%` : "—"}
          delta={
            hitRate != null && <Delta cur={hitRate} prev={cacheHitRate(p)} points />
          }
        />
        <Kpi
          label={t("dashboard.kpiTokens")}
          value={s ? compactNum.format(s.tokens) : "—"}
          title={s ? num.format(s.tokens) : undefined}
          delta={s && <Delta cur={s.tokens} prev={p?.tokens} neutral />}
        />
      </div>

      <details className="surface rounded-md border border-line-soft bg-white px-4 py-3">
        <summary className="cursor-pointer select-none text-sm font-semibold text-slate-700">
          {t("dashboard.moreMetrics")}
        </summary>
        <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-5">
          <Kpi
            label={t("dashboard.kpiLocalSavings")}
            value={s ? money(s.local_savings) : "—"}
          />
          <Kpi
            label={t("dashboard.kpiAvgRpm")}
            value={rpm == null ? "—" : rpm > 0 && rpm < 0.01 ? "<0.01" : rpm.toFixed(2)}
          />
          <Kpi
            label={t("dashboard.kpiAvgTpm")}
            value={tpm != null ? num.format(Math.round(tpm)) : "—"}
          />
          <Kpi
            label={t("dashboard.kpiAvgTtft")}
            value={s ? ms(s.avg_ttft_ms) : "—"}
          />
          <Kpi
            label={t("dashboard.kpiPeak", { bucket: axis.bucket(series.data?.bucket) })}
            value={
              peak != null
                ? trendMetric === "cost"
                  ? money(peak)
                  : num.format(Math.round(peak))
                : "—"
            }
          />
        </div>
      </details>

      {showTrend && (
        <Card>
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2.5">
            <div className="flex items-baseline gap-2.5">
              <h2 className="text-base font-semibold">{t("dashboard.callTrend")}</h2>
              <span className="text-xs text-slate-500">
                {t(TREND_SUB_KEYS[trendGroup], {
                  metric: t(
                    TREND_METRICS.find((m) => m.id === trendMetric)?.label ?? "dashboard.trendCost",
                  ),
                  bucket: axis.bucket(series.data?.bucket),
                  range: rangeLabel,
                })}
              </span>
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <Seg
                label={t("dashboard.trendMetric")}
                options={TREND_METRICS.map((m) => ({ id: m.id, label: t(m.label) }))}
                value={trendMetric}
                onChange={setTrendMetric}
              />
              <Seg
                label={t("dashboard.trendGroup")}
                options={TREND_GROUPS.map((g) => ({ id: g.id, label: t(g.label) }))}
                value={trendGroup}
                onChange={setTrendGroup}
              />
            </div>
          </div>
          <QueryStatus query={series} quiet />
          {series.data && <StackedBars
            labels={bucketLabels(series.data?.buckets ?? [], series.data?.bucket ?? "day")}
            series={[
              // A team series is keyed by id; its legend reads the name.
              ...(series.data?.series ?? []).map((entry) =>
                entry.name ? { ...entry, key: `${entry.name} (${entry.key})` } : entry,
              ),
              ...(series.data?.other ? [series.data.other] : []),
            ]}
            ariaLabel={t("dashboard.callTrend")}
            xLabel={axis.time(series.data?.bucket)}
            yLabel={axis[trendMetric]}
            integer={trendMetric !== "cost"}
            format={
              trendMetric === "cost" ? money : (v: number) => num.format(Math.round(v))
            }
          />}
        </Card>
      )}

      {/* Refusals on the left spanning two rows, budgets and the token split
          stacked beside them; without refusals the two share one row. */}
      <div className="grid gap-4 lg:grid-flow-dense lg:grid-cols-2">
        {/* Denials reads audit_logs and does not accept a team_id filter: hide
            while a team is selected rather than showing org-wide counts beside
            one team's numbers. */}
        {hasPrev && !team && <Denials window={range.window} className="lg:row-span-2" />}
        <BudgetsAtRisk money={money} team={team} />
        {s && <TokenSplit local={s.tokens_local} cloud={s.tokens_cloud} />}
        {s && (
          <ResponseCacheSplit
            hits={s.response_cache_hits}
            saved={s.response_cache_saved_tokens}
            savedCost={s.response_cache_saved_cost}
            providers={s.tokens}
            money={money}
          />
        )}
      </div>

      <section className="space-y-3" aria-labelledby="usage-ranking-title">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 id="usage-ranking-title" className="text-base font-semibold">
              {t("dashboard.rankingTitle")}
            </h2>
            <p className="mt-1 text-sm text-slate-500">{rangeLabel}</p>
          </div>
          <Field label={t("dashboard.rankingDimension")}>
            <Select
              className="sm:w-56"
              value={topDimension}
              onChange={(event) => {
                const dimension = event.target.value;
                setTopDimension(dimension);
                try {
                  localStorage.setItem("dashboard-top-dimension", dimension);
                } catch {
                  // Storage is optional.
                }
              }}
            >
              {TOP_DIMENSIONS.map((dimension) => (
                <option key={dimension} value={dimension}>
                  {t(TOP_TITLE_KEYS[dimension])}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <TopTable dimension={topDimension} range={range} team={team} money={money} />
      </section>
    </div>
  );
}
