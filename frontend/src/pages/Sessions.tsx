import { Fragment, useState, type ReactNode } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  api,
  type AgentStatRow,
  type SessionDetailResponse,
  type SessionRow,
  type SessionSort,
  type SessionTurn,
  type ToolOutcomeRow,
  type ToolStatRow,
} from "../api";
import { Card, Empty, Input, Kpi, Seg, Select, Tag, Th, THead, rowCls } from "../components/ui";
import { RangeControls } from "../components/RangeControls";
import { TeamFilter, useTeamFilter, useTeamOptions } from "../components/TeamFilter";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { MultiLine } from "../components/Chart";
import { ms, num, useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { rawToolCall } from "../lib/toolCalls";
import { useUrlOffset, useUrlParam, useUrlRange, useUrlState, useUrlText } from "../lib/urlState";

// Agent-session analytics: what the per-request browser cannot show — a whole
// agent run as one record (its turns, the client's time between them, the
// tools it asked for and what became of them), and the same figures rolled
// up per agent and per tool. Content-free: names, counts and timings only.

const PAGE_SIZE = 50;
const TABS = ["sessions", "agents", "registered", "tools"] as const;
type Tab = (typeof TABS)[number];
const SORTS: readonly SessionSort[] = ["recent", "cost", "requests", "duration"];
const SORT_LABELS: Record<SessionSort, MessageKey> = {
  recent: "sessions.sort.recent",
  cost: "sessions.sort.cost",
  requests: "sessions.sort.requests",
  duration: "sessions.sort.duration",
};

function pct(x: number | null | undefined): string {
  if (x == null || !Number.isFinite(x)) return "—";
  return `${(x * 100).toFixed(x > 0 && x < 0.1 ? 1 : 0)} %`;
}

/** A span that may legitimately be 0 (one request) — `ms` dashes those. */
function span(x: number | null | undefined): string {
  if (x == null) return "—";
  if (x < 1000) return `${Math.round(x)} ms`;
  const s = x / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s % 60)} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** The same tool gets the same chip tint on every page. */
function toolHue(name: string): number {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return h % 6;
}

function ToolChip({ name, error, suffix }: { name: string; error?: boolean; suffix?: string }) {
  return (
    <span className="mr-1 mb-1 inline-block">
      <Tag color={error ? "accent2" : "neutral"} hue={toolHue(name)}>
        {error && !suffix ? "✗ " : ""}
        {name}
        {suffix ? ` ${suffix}` : ""}
      </Tag>
    </span>
  );
}

function ToolsTable({ items, empty }: { items: ToolStatRow[]; empty: string }) {
  const t = useT();
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <THead>
          <Th>{t("sessions.th.tool")}</Th>
          <Th>{t("sessions.th.source")}</Th>
          <Th right>{t("sessions.th.requested")}</Th>
          <Th right>{t("sessions.th.results")}</Th>
          <Th right>{t("sessions.th.errors")}</Th>
          <Th right>{t("sessions.th.errorRate")}</Th>
          <Th right>{t("sessions.th.avgTime")}</Th>
          <Th right>{t("sessions.th.maxTime")}</Th>
        </THead>
        <tbody>
          {items.map((tool) => (
            <tr key={tool.tool_name} className={rowCls}>
              <td className="py-1.5 font-medium">{tool.tool_name}</td>
              <td className="py-1.5 text-slate-500">{tool.source ?? "—"}</td>
              <td className="py-1.5 text-right tabular-nums">{num.format(tool.requested)}</td>
              <td className="py-1.5 text-right tabular-nums">{num.format(tool.results)}</td>
              <td className="py-1.5 text-right tabular-nums">{num.format(tool.errors)}</td>
              <td className={"py-1.5 text-right tabular-nums " + (tool.errors > 0 ? "text-accent2-700" : "")}>
                {tool.results > 0 ? pct(tool.error_rate) : "—"}
              </td>
              <td className="py-1.5 text-right tabular-nums" title={t("sessions.timedHint", { n: tool.timed })}>
                {tool.avg_duration_ms == null ? "—" : `${span(tool.avg_duration_ms)} (${num.format(tool.timed)})`}
              </td>
              <td className="py-1.5 text-right tabular-nums">{span(tool.max_duration_ms)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {items.length === 0 && <Empty title={empty} />}
    </div>
  );
}

const ACTION_LABELS: Record<string, MessageKey> = {
  runs_hidden_code: "sessions.action.runs_hidden_code",
  sends_data: "sessions.action.sends_data",
  reads_secrets: "sessions.action.reads_secrets",
  deletes_files: "sessions.action.deletes_files",
  pushes_code: "sessions.action.pushes_code",
  changes_system: "sessions.action.changes_system",
  contacts_network: "sessions.action.contacts_network",
  installs_packages: "sessions.action.installs_packages",
  runs_script: "sessions.action.runs_script",
  unknown: "sessions.action.unknown",
  uses_database: "sessions.action.uses_database",
  changes_files: "sessions.action.changes_files",
  changes_git: "sessions.action.changes_git",
  runs_tests: "sessions.action.runs_tests",
  builds: "sessions.action.builds",
  contacts_local_service: "sessions.action.contacts_local_service",
  reads_git: "sessions.action.reads_git",
  reads_files: "sessions.action.reads_files",
  searches: "sessions.action.searches",
  lists_files: "sessions.action.lists_files",
  harmless: "sessions.action.harmless",
};

const NOTEWORTHY = new Set(["runs_hidden_code", "sends_data", "reads_secrets", "deletes_files", "pushes_code", "changes_system"]);

function useActionLabel(): (id: string) => string {
  const t = useT();
  return (id) => (ACTION_LABELS[id] ? t(ACTION_LABELS[id]) : id);
}

/** One executed call: the command first when it was captured, else the tool's
 * name, with what it did beside it. Opens the call's details. */
function CallButton({ call, open, onToggle }: { call: ToolOutcomeRow; open: boolean; onToggle: () => void }) {
  const t = useT();
  const label = useActionLabel();
  const primary = call.actions[0];
  return (
    <button type="button" aria-expanded={open} onClick={onToggle}
      className={`mb-1 flex max-w-md items-center gap-1.5 rounded-sm px-1 py-0.5 text-left hover:bg-hover ${open ? "bg-hover" : ""}`}>
      {call.is_error && <span className="text-accent2-700" title={t("sessions.call.failed")}>✗</span>}
      {call.command
        ? <code className="min-w-0 truncate text-xs" title={call.command}>{call.command}</code>
        : <Tag color="neutral" hue={toolHue(call.tool_name)}>{call.tool_name}</Tag>}
      {primary && (
        <span className={`shrink-0 text-xs ${NOTEWORTHY.has(primary) ? "font-medium text-accent2-700" : "text-slate-500"}`}>
          {label(primary)}
          {call.confidence === "low" && primary !== "unknown" ? " ?" : ""}
        </span>
      )}
    </button>
  );
}

/** What is known about one call, and the raw call itself on request: it comes
 * from the request's captured content, whose view the server gates and audits. */
function CallPanel({ call, requestId }: { call: ToolOutcomeRow; requestId: string }) {
  const t = useT();
  const label = useActionLabel();
  const [wanted, setWanted] = useState(false);
  const request = useQuery({
    queryKey: ["request-detail", requestId],
    queryFn: () => api.requestLog(requestId),
    enabled: wanted,
  });
  const raw = request.data?.content ? rawToolCall(request.data.content.prompt, call.call_id) : null;
  const pre = "max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-hover p-2 text-xs";
  return (
    <div className="space-y-2 border-l-2 border-accent bg-hover-soft px-3 py-2 text-xs">
      {call.command && <pre className={pre}>{call.command}</pre>}
      <p className="text-slate-500">
        {t("sessions.call.tool")}: <code>{call.tool_name}</code>
        {call.actions.length > 0 && <> · {t("sessions.call.does")}: {call.actions.map(label).join(", ")}</>}
        {call.confidence && <> · {t("sessions.call.howSure")}: {t(`sessions.confidence.${call.confidence}`)}</>}
        {call.duration_ms != null && <> · {span(call.duration_ms)}</>}
      </p>
      {call.source !== "mcp" && !wanted && (
        <button type="button" className="text-accent hover:underline" onClick={() => setWanted(true)}>
          {t("sessions.call.showRaw")}
        </button>
      )}
      {wanted && <QueryStatus query={request} quiet />}
      {request.data?.content_state === "none" && <p className="text-slate-500">{t("sessions.call.rawNone")}</p>}
      {request.data?.content_state === "hidden" && <p className="text-slate-500">{t("sessions.call.rawHidden")}</p>}
      {request.data?.content && !raw && <p className="text-slate-500">{t("sessions.call.rawMissing")}</p>}
      {raw && (
        <>
          <div>
            <p className="text-slate-500">{t("sessions.call.rawCall")}</p>
            <pre className={pre}>{raw.call}</pre>
          </div>
          <div>
            <p className="text-slate-500">{t("sessions.call.rawResult")}</p>
            <pre className={pre}>{raw.result ?? "—"}</pre>
          </div>
        </>
      )}
    </div>
  );
}

const TURN_COLUMNS = 11;

function TurnRow({ turn, index }: { turn: SessionTurn; index: number }) {
  const t = useT();
  const money = useMoney();
  const [openCall, setOpenCall] = useState<number | null>(null);
  const opened = openCall === null ? undefined : turn.tool_results[openCall];
  const failed = turn.status !== "success";
  return (
    <>
    <tr className={rowCls + " align-top"}>
      <td className="py-1.5 tabular-nums text-slate-500">{index + 1}</td>
      <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-500">
        {turn.ts ? new Date(turn.ts).toLocaleTimeString() : "—"}
      </td>
      <td className="py-1.5 text-right tabular-nums text-slate-500">
        {turn.client_ms == null ? "—" : span(turn.client_ms)}
      </td>
      <td className="py-1.5">
        {turn.tool_results.length === 0
          ? <span className="text-slate-400">—</span>
          : turn.tool_results.map((r, i) => (
              <CallButton key={`${r.call_id ?? r.tool_name}-${i}`} call={r} open={openCall === i}
                onToggle={() => setOpenCall(openCall === i ? null : i)} />
            ))}
      </td>
      <td className="py-1.5">
        <Link
          className="text-accent hover:underline"
          to={`/requests?window=all&id=${encodeURIComponent(turn.request_id)}&request=${encodeURIComponent(turn.request_id)}`}
          title={t("sessions.openRequest")}
        >
          {turn.model || "—"}
        </Link>
        {failed && (
          <span className="ml-1">
            <Tag color="accent2">{`${turn.status}${turn.status_code ? ` ${turn.status_code}` : ""}`}</Tag>
          </span>
        )}
        {turn.fallbacks > 0 && (
          <span className="ml-1 text-xs text-slate-500">{t("sessions.fallbacks", { n: turn.fallbacks })}</span>
        )}
        {turn.response_cache_hit && (
          <span className="ml-1 rounded-sm bg-accent-100 px-1.5 py-px text-[10px] uppercase tracking-wide text-accent-700">
            {t("requests.localCacheBadge")}
          </span>
        )}
      </td>
      <td className="py-1.5 text-right tabular-nums">{num.format(turn.tokens_in)}</td>
      <td className="py-1.5 text-right tabular-nums text-slate-500">{pct(turn.cache_hit_ratio)}</td>
      <td className="py-1.5 text-right tabular-nums">{num.format(turn.tokens_out)}</td>
      <td className="py-1.5 text-right tabular-nums">{ms(turn.latency_ms)}</td>
      <td className="py-1.5 text-right tabular-nums">{money(turn.cost)}</td>
      <td className="py-1.5">
        {turn.tools_requested.length === 0
          ? <span className="text-slate-400">{turn.finish_reason ?? "—"}</span>
          : turn.tools_requested.map((r) => (
              <ToolChip key={r.tool_name} name={r.tool_name} suffix={r.calls > 1 ? `×${r.calls}` : undefined} />
            ))}
      </td>
    </tr>
    {opened && (
      <tr>
        <td colSpan={TURN_COLUMNS} className="pb-2">
          <CallPanel key={openCall} call={opened} requestId={turn.request_id} />
        </td>
      </tr>
    )}
    </>
  );
}

function SessionDetail({ sessionId, team, onClose }: { sessionId: string; team: string; onClose: () => void }) {
  const t = useT();
  const money = useMoney();
  const detail = useQuery({
    queryKey: ["session-detail", sessionId, team],
    queryFn: () => api.sessionDetail(sessionId, team || undefined),
  });
  const d: SessionDetailResponse | undefined = detail.data;
  return (
    <div className="space-y-4 border-l-2 border-accent bg-hover-soft px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">
          {t("sessions.detailTitle")} <code className="text-xs">{sessionId}</code>
          {d && d.agents.length > 0 && <span className="ml-2 font-normal text-slate-500">{d.agents.join(", ")}</span>}
        </h3>
        <span className="flex gap-3 text-[13px]">
          <Link className="text-accent hover:underline"
            to={`/requests?window=all&session=${encodeURIComponent(sessionId)}${team ? `&team=${encodeURIComponent(team)}` : ""}`}>
            {t("sessions.allRequests")}
          </Link>
          <button type="button" className="text-accent hover:underline" onClick={onClose}>
            {t("sessions.close")}
          </button>
        </span>
      </div>
      <QueryStatus query={detail} quiet />
      {d && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <Kpi label={t("sessions.kpi.cost")} value={money(d.summary.cost)} />
            <Kpi label={t("sessions.kpi.duration")} value={span(d.summary.duration_ms)} />
            <Kpi label={t("sessions.kpi.turns")} value={num.format(d.summary.requests + d.summary.errors)}
              delta={d.summary.errors > 0 ? <span className="text-accent2-700">{t("sessions.kpi.failed", { n: d.summary.errors })}</span> : undefined} />
            <Kpi label={t("sessions.kpi.toolOutcomes")} value={num.format(d.summary.tool_results)}
              delta={d.summary.tool_errors > 0 ? <span className="text-accent2-700">{t("sessions.kpi.toolErrors", { n: d.summary.tool_errors })}</span> : undefined} />
            <Kpi label={t("sessions.kpi.cacheHit")} value={pct(d.summary.cache_hit_ratio)} />
            <Kpi label={t("sessions.kpi.peakContext")} value={num.format(d.summary.peak_context)} />
          </div>
          <p className="text-xs text-slate-500">
            {t("sessions.timeSplit", {
              model: span(d.summary.model_ms),
              client: span(d.summary.client_ms),
              calls: num.format(d.summary.tool_calls),
              fallbacks: num.format(d.summary.fallbacks),
            })}
          </p>
          {(d.summary.response_cache_hits ?? 0) > 0 && (
            <p className="text-xs text-accent-700">
              {t("sessions.responseCache", {
                n: num.format(d.summary.response_cache_hits ?? 0),
                tokens: num.format(d.summary.response_cache_saved_tokens ?? 0),
                cost: money(d.summary.response_cache_saved_cost ?? 0),
              })}
            </p>
          )}
          {d.turns.length > 1 && (
            <Card>
              <h4 className="mb-2 text-sm font-semibold">{t("sessions.contextTitle")}</h4>
              <MultiLine
                labels={d.turns.map((_, i) => String(i + 1))}
                series={[
                  { key: t("sessions.series.prompt"), values: d.turns.map((x) => x.tokens_in) },
                  { key: t("sessions.series.cached"), values: d.turns.map((x) => x.cached_tokens) },
                ]}
                ariaLabel={t("sessions.contextTitle")}
                xLabel={t("sessions.axisTurn")}
                yLabel={t("chart.axisTokens")}
                integer
                smooth={false}
              />
            </Card>
          )}
          <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
            <Card>
              <h4 className="mb-2 text-sm font-semibold">{t("sessions.toolsTitle")}</h4>
              <ToolsTable items={d.tools} empty={t("sessions.noTools")} />
            </Card>
            <Card>
              <h4 className="mb-2 text-sm font-semibold">{t("sessions.modelsTitle")}</h4>
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("sessions.th.model")}</Th>
                  <Th right>{t("sessions.th.turns")}</Th>
                  <Th right>{t("sessions.th.tokens")}</Th>
                  <Th right>{t("sessions.th.cost")}</Th>
                </THead>
                <tbody>
                  {d.models.map((m) => (
                    <tr key={m.model} className={rowCls}>
                      <td className="py-1.5">{m.model || "—"}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(m.requests)}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(m.tokens)}</td>
                      <td className="py-1.5 text-right tabular-nums">{money(m.cost)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
          <Card>
            <h4 className="text-sm font-semibold">{t("sessions.timelineTitle")}</h4>
            <p className="mb-2 text-xs text-slate-500">
              {t("sessions.timelineIntro")}
              {d.content_state === "hidden" && ` ${t("sessions.commandsHidden")}`}
              {d.content_state === "none" && d.summary.tool_results > 0 && ` ${t("sessions.commandsNone")}`}
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>#</Th>
                  <Th>{t("sessions.th.time")}</Th>
                  <Th right>{t("sessions.th.clientTime")}</Th>
                  <Th>{t("sessions.th.toolResults")}</Th>
                  <Th>{t("sessions.th.model")}</Th>
                  <Th right>{t("sessions.th.prompt")}</Th>
                  <Th right>{t("sessions.th.cacheHit")}</Th>
                  <Th right>{t("sessions.th.output")}</Th>
                  <Th right>{t("sessions.th.latency")}</Th>
                  <Th right>{t("sessions.th.cost")}</Th>
                  <Th>{t("sessions.th.toolsRequested")}</Th>
                </THead>
                <tbody>
                  {d.turns.map((turn, i) => (
                    <TurnRow key={`${turn.request_id}-${i}`} turn={turn} index={i} />
                  ))}
                </tbody>
              </table>
            </div>
            {d.truncated && <p className="mt-2 text-xs text-slate-500">{t("sessions.truncated", { n: d.turns.length })}</p>}
          </Card>
        </>
      )}
    </div>
  );
}

function SessionsTab({ range, team }: { range: { window: string; since?: string; until?: string }; team: string }) {
  const t = useT();
  const money = useMoney();
  const [params, update] = useUrlState();
  const reset = ["offset"];
  const [agentInput, setAgentInput, agent] = useUrlText("agent", { delayMs: 300, reset });
  const [sort, setSort] = useUrlParam<SessionSort>("sort", "recent", { allowed: SORTS, reset });
  const [offset, setOffset] = useUrlOffset();
  const selected = params.get("session");
  const setSelected = (id: string | null) => update({ session: id });

  const list = useQuery({
    queryKey: ["sessions", range, agent, team, sort, offset],
    queryFn: () =>
      api.sessions({ ...range, agent: agent || undefined, team: team || undefined, sort, limit: PAGE_SIZE, offset }),
    placeholderData: keepPreviousData,
  });
  const total = list.isPlaceholderData ? 0 : list.data?.total ?? 0;
  const items: SessionRow[] = list.isPlaceholderData ? [] : list.data?.items ?? [];
  const from = total === 0 ? 0 : offset + 1;
  const to = offset + items.length;
  // Team names for the team column: the same in-reach list the filter offers.
  const teamNames = new Map(useTeamOptions(range, "costs:read").map((o) => [o.id, o.name]));
  const teamCell = (s: SessionRow) => {
    if (!s.team_id) return "—";
    const name = teamNames.get(s.team_id);
    const extra = (s.teams ?? 0) > 1 ? ` +${(s.teams ?? 0) - 1}` : "";
    return (name ?? s.team_id) + extra;
  };
  const COLS = 12;

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="w-56">
          <Input placeholder={t("sessions.filterAgent")} aria-label={t("sessions.filterAgent")}
            value={agentInput} onChange={(e) => setAgentInput(e.target.value)} />
        </div>
        <div className="w-48">
          <Select aria-label={t("sessions.sortLabel")} value={sort}
            onChange={(e) => setSort(e.target.value as SessionSort)}>
            {SORTS.map((s) => <option key={s} value={s}>{t(SORT_LABELS[s])}</option>)}
          </Select>
        </div>
      </div>
      <QueryStatus query={list} quiet />
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <THead>
            <Th>{t("sessions.th.session")}</Th>
            <Th>{t("sessions.th.agent")}</Th>
            <Th>{t("sessions.th.team")}</Th>
            <Th>{t("sessions.th.lastActivity")}</Th>
            <Th right>{t("sessions.th.duration")}</Th>
            <Th right>{t("sessions.th.turns")}</Th>
            <Th right>{t("sessions.th.tokens")}</Th>
            <Th right>{t("sessions.th.cacheHit")}</Th>
            <Th right>{t("sessions.th.peakContext")}</Th>
            <Th right>{t("sessions.th.toolCalls")}</Th>
            <Th right>{t("sessions.th.toolErrors")}</Th>
            <Th right>{t("sessions.th.cost")}</Th>
          </THead>
          <tbody>
            {items.map((s) => {
              const open = !s.untagged && s.session_id === selected;
              // The untagged bucket is a label over session-less agent rows,
              // not a session: it renders its own tag and opens nothing.
              const bucket = s.untagged === true || s.session_id == null;
              return (
                <Fragment key={s.session_id ?? `untagged-${s.agent}`}>
                  {bucket ? (
                    <tr className="border-b border-line-soft">
                      <td className="max-w-[18rem] truncate py-1.5 font-medium text-slate-500" title={t("sessions.noSessionId")}>
                        {t("sessions.noSessionId")}
                      </td>
                      <td className="py-1.5 text-slate-500">{s.agent ?? "—"}</td>
                      <td className="py-1.5 text-slate-500" title={s.team_id ?? undefined}>{teamCell(s)}</td>
                      <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-500">
                        {s.last_ts ? new Date(s.last_ts).toLocaleString() : "—"}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">{span(s.duration_ms)}</td>
                      <td className="py-1.5 text-right tabular-nums">
                        {num.format(s.requests + s.errors)}
                        {s.errors > 0 && <span className="ml-1 text-accent2-700">({num.format(s.errors)} ✗)</span>}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.tokens)}</td>
                      <td className="py-1.5 text-right tabular-nums">{pct(s.cache_hit_ratio)}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.peak_context)}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.tool_calls)}</td>
                      <td className={"py-1.5 text-right tabular-nums " + ((s.tool_errors ?? 0) > 0 ? "text-accent2-700" : "")}>
                        {s.tool_results ? `${num.format(s.tool_errors ?? 0)} / ${num.format(s.tool_results)}` : "—"}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">
                        {money(s.cost)}
                        {(s.response_cache_hits ?? 0) > 0 && (
                          <span className="block text-[11px] text-accent-700"
                            title={t("sessions.responseCacheHits", { n: num.format(s.response_cache_hits ?? 0) })}>
                            {t("requests.costSaved", { cost: money(s.response_cache_saved_cost ?? 0) })}
                          </span>
                        )}
                      </td>
                    </tr>
                  ) : (
                    <tr onClick={() => setSelected(open ? null : s.session_id!)} aria-selected={open || undefined}
                      className={"cursor-pointer border-b border-line-soft hover:bg-hover " + (open ? "bg-hover" : "")}>
                      <td className="max-w-[18rem] truncate py-1.5 font-medium">
                        <button type="button" className="text-left text-accent hover:underline" aria-expanded={open}
                          aria-label={t("sessions.openSession", { id: s.session_id! })}
                          onClick={(e) => { e.stopPropagation(); setSelected(open ? null : s.session_id!); }}>
                          {s.session_id}
                        </button>
                      </td>
                      <td className="py-1.5 text-slate-500">{s.agent ?? "—"}{s.agents > 1 ? ` +${s.agents - 1}` : ""}</td>
                      <td className="py-1.5 text-slate-500" title={s.team_id ?? undefined}>{teamCell(s)}</td>
                      <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-500">
                        {s.last_ts ? new Date(s.last_ts).toLocaleString() : "—"}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">{span(s.duration_ms)}</td>
                      <td className="py-1.5 text-right tabular-nums">
                        {num.format(s.requests + s.errors)}
                        {s.errors > 0 && <span className="ml-1 text-accent2-700">({num.format(s.errors)} ✗)</span>}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.tokens)}</td>
                      <td className="py-1.5 text-right tabular-nums">{pct(s.cache_hit_ratio)}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.peak_context)}</td>
                      <td className="py-1.5 text-right tabular-nums">{num.format(s.tool_calls)}</td>
                      <td className={"py-1.5 text-right tabular-nums " + ((s.tool_errors ?? 0) > 0 ? "text-accent2-700" : "")}>
                        {s.tool_results ? `${num.format(s.tool_errors ?? 0)} / ${num.format(s.tool_results)}` : "—"}
                      </td>
                      <td className="py-1.5 text-right tabular-nums">
                        {money(s.cost)}
                        {(s.response_cache_hits ?? 0) > 0 && (
                          <span className="block text-[11px] text-accent-700"
                            title={t("sessions.responseCacheHits", { n: num.format(s.response_cache_hits ?? 0) })}>
                            {t("requests.costSaved", { cost: money(s.response_cache_saved_cost ?? 0) })}
                          </span>
                        )}
                      </td>
                    </tr>
                  )}
                  {open && (
                    <tr className="border-b border-line-soft">
                      <td colSpan={COLS} className="p-0">
                        <SessionDetail sessionId={s.session_id!} team={team} onClose={() => setSelected(null)} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {items.length === 0 && !list.isFetching && !list.isError && <Empty title={t("sessions.noSessions")} hint={t("sessions.noSessionsHint")} />}
      <div className="mt-3 flex items-center justify-between text-[13px] text-slate-500">
        <span>{t("sessions.pageInfo", { from, to, total })}</span>
        <span className="flex gap-3">
          <button onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} disabled={offset === 0 || list.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline">
            {t("sessions.prev")}
          </button>
          <button onClick={() => setOffset(offset + PAGE_SIZE)} disabled={to >= total || list.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline">
            {t("sessions.next")}
          </button>
        </span>
      </div>
      {/* A session opened from a link that is not on this page still shows. */}
      {selected && list.data && !list.isPlaceholderData && !items.some((s) => s.session_id === selected) && (
        <div className="mt-4">
          <SessionDetail sessionId={selected} team={team} onClose={() => setSelected(null)} />
        </div>
      )}
    </>
  );
}

function AgentsTab({ range, team, onAgent }: { range: { window: string; since?: string; until?: string }; team: string; onAgent: (agent: string) => void }) {
  const t = useT();
  const money = useMoney();
  const agents = useQuery({
    queryKey: ["session-agents", range, team],
    queryFn: () => api.sessionAgents(range, team || undefined),
  });
  const items: AgentStatRow[] = agents.data?.items ?? [];
  return (
    <>
      <QueryStatus query={agents} quiet />
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <THead>
            <Th>{t("sessions.th.agent")}</Th>
            <Th right>{t("sessions.th.sessions")}</Th>
            <Th right>{t("sessions.th.cost")}</Th>
            <Th right>{t("sessions.th.costPerSession")}</Th>
            <Th right>{t("sessions.th.turnsPerSession")}</Th>
            <Th right>{t("sessions.th.avgDuration")}</Th>
            <Th right>{t("sessions.th.errorRate")}</Th>
            <Th right>{t("sessions.th.cacheHit")}</Th>
            <Th right>{t("sessions.th.toolErrorRate")}</Th>
            <Th>{t("sessions.th.topTools")}</Th>
          </THead>
          <tbody>
            {items.map((a) => (
              <tr key={a.agent ?? ""} className={rowCls + " align-top"}>
                <td className="py-1.5 font-medium">
                  {a.agent ? (
                    <button type="button" className="text-accent hover:underline" onClick={() => onAgent(a.agent!)}
                      title={t("sessions.agentSessions")}>
                      {a.agent}
                    </button>
                  ) : <span className="text-slate-500">{t("sessions.untagged")}</span>}
                </td>
                <td className="py-1.5 text-right tabular-nums">{num.format(a.sessions)}</td>
                <td className="py-1.5 text-right tabular-nums">{money(a.cost)}</td>
                <td className="py-1.5 text-right tabular-nums" title={t("sessions.maxSessionCost", { cost: money(a.max_session_cost) })}>
                  {money(a.avg_session_cost)}
                </td>
                <td className="py-1.5 text-right tabular-nums">{a.avg_session_requests.toFixed(1)}</td>
                <td className="py-1.5 text-right tabular-nums">{span(a.avg_session_duration_ms)}</td>
                <td className="py-1.5 text-right tabular-nums">{pct(a.error_rate)}</td>
                <td className="py-1.5 text-right tabular-nums">{pct(a.cache_hit_ratio)}</td>
                <td className={"py-1.5 text-right tabular-nums " + (a.tool_errors > 0 ? "text-accent2-700" : "")}>
                  {a.tool_results > 0 ? `${pct(a.tool_error_rate)} (${num.format(a.tool_errors)}/${num.format(a.tool_results)})` : "—"}
                </td>
                <td className="py-1.5">
                  {a.top_tools.map((tool) => (
                    <ToolChip key={tool.tool_name} name={tool.tool_name} error={tool.errors > 0}
                      suffix={`${num.format(tool.results)}${tool.errors > 0 ? ` · ${t("sessions.chipErrors", { n: num.format(tool.errors) })}` : ""}`} />
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {items.length === 0 && !agents.isFetching && !agents.isError && <Empty title={t("sessions.noAgents")} />}
    </>
  );
}

/** Usage by the agent the API key belongs to: a service user marked as an
 * agent. Trusted, unlike the agent tag a client sends (the Agents tab). */
function RegisteredAgentsTab({ range, team }: { range: { window: string; since?: string; until?: string }; team: string }) {
  const t = useT();
  const money = useMoney();
  const top = useQuery({
    queryKey: ["registered-agents", range, team],
    queryFn: () => api.top("registered_agents", range, 100, team || undefined),
  });
  const items = top.data?.items ?? [];
  return (
    <>
      <p className="mb-3 text-xs text-slate-500">{t("sessions.registeredIntro")}</p>
      <QueryStatus query={top} quiet />
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <THead>
            <Th>{t("sessions.th.registeredAgent")}</Th>
            <Th right>{t("sessions.th.requests")}</Th>
            <Th right>{t("sessions.th.tokens")}</Th>
            <Th right>{t("sessions.th.cost")}</Th>
            <Th right>{t("sessions.th.latency")}</Th>
          </THead>
          <tbody>
            {items.map((a) => (
              <tr key={String(a.agent_id)} className={rowCls}>
                <td className="py-1.5 font-mono text-xs">{String(a.agent_id)}</td>
                <td className="py-1.5 text-right tabular-nums">{num.format(a.requests)}</td>
                <td className="py-1.5 text-right tabular-nums">{num.format(a.tokens)}</td>
                <td className="py-1.5 text-right tabular-nums">{money(a.cost)}</td>
                <td className="py-1.5 text-right tabular-nums">{ms(a.avg_latency_ms)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {items.length === 0 && !top.isFetching && !top.isError && <Empty title={t("sessions.noRegisteredAgents")} />}
    </>
  );
}

function ToolsTab({ range, team }: { range: { window: string; since?: string; until?: string }; team: string }) {
  const t = useT();
  const [agentInput, setAgentInput, agent] = useUrlText("tool_agent", { delayMs: 300 });
  const tools = useQuery({
    queryKey: ["session-tools", range, agent, team],
    queryFn: () => api.sessionTools(range, agent || undefined, team || undefined),
    placeholderData: keepPreviousData,
  });
  const totals = tools.data?.totals;
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="w-56">
          <Input placeholder={t("sessions.filterAgent")} aria-label={t("sessions.filterAgent")}
            value={agentInput} onChange={(e) => setAgentInput(e.target.value)} />
        </div>
        {totals && (
          <span className="text-xs text-slate-500">
            {t("sessions.toolTotals", {
              requested: num.format(totals.requested),
              results: num.format(totals.results),
              errors: num.format(totals.errors),
              rate: pct(totals.error_rate),
            })}
          </span>
        )}
      </div>
      <QueryStatus query={tools} quiet />
      <ToolsTable items={tools.data?.items ?? []} empty={t("sessions.noTools")} />
      <p className="mt-3 text-xs text-slate-500">{t("sessions.toolsNote")}</p>
    </>
  );
}

export function Sessions() {
  const t = useT();
  const [, update] = useUrlState();
  const [range, setRange] = useUrlRange("24h", { reset: ["offset", "session"] });
  const [tab, setTab] = useUrlParam<Tab>("tab", "sessions", { allowed: TABS });
  const [team, setTeam] = useTeamFilter(["offset", "session"]);
  const tabLabel: Record<Tab, ReactNode> = {
    sessions: t("sessions.tab.sessions"),
    agents: t("sessions.tab.agents"),
    registered: t("sessions.tab.registered"),
    tools: t("sessions.tab.tools"),
  };
  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <span className="space-y-2">
          <span className="block">
            <h2 className="text-sm font-semibold">{t("sessions.title")}</h2>
            <p className="text-xs text-slate-500">{t("sessions.intro")}</p>
          </span>
          <Seg options={TABS.map((id) => ({ id, label: String(tabLabel[id]) }))} value={tab} onChange={setTab} />
        </span>
        <span className="flex flex-wrap items-end gap-3">
          <TeamFilter range={range} value={team} onChange={setTeam} permission="costs:read" />
          <RangeControls value={range} onChange={setRange} />
          <RefreshAll />
        </span>
      </div>
      {tab === "sessions" && <SessionsTab range={range} team={team} />}
      {tab === "agents" && (
        <AgentsTab range={range} team={team} onAgent={(agent) => update({ tab: null, agent, offset: null, session: null })} />
      )}
      {tab === "registered" && <RegisteredAgentsTab range={range} team={team} />}
      {tab === "tools" && <ToolsTab range={range} team={team} />}
    </Card>
  );
}
