import { Fragment, useMemo, useState, type ReactNode } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api, ApiError, currencySymbol, type RequestLogRow } from "../api";
import { Card, CopyButton, Empty, Input, Kpi, Select, Tag, Th, THead } from "../components/ui";
import { RangeControls, rangeMinutes } from "../components/RangeControls";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { computeCost } from "../lib/computeCost";
import { ms, msMeasured, num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { useUrlOffset, useUrlParam, useUrlRange, useUrlState, useUrlText } from "../lib/urlState";

// Per-request browser: the view the aggregates cannot give — which request
// cost that, which provider served it, what it was tagged with. Content-free:
// prompt/response appear in the detail panel only where the deployment enabled
// `observability.audit.expose_content_in_admin` for an org-wide auditor.

const PAGE_SIZE = 50;
// Live tail: the dashboard's fast-refresh cadence. Only while the operator
// asked for it — a log table that repaints under the cursor is hostile.
const TAIL_MS = 15_000;

/** One compact line of attribution under the model: where it was served. */
function providerHint(row: RequestLogRow): string {
  if (!row.provider_id) return "—";
  const upstream =
    row.upstream_model && row.upstream_model !== row.model ? ` → ${row.upstream_model}` : "";
  const protocol = row.protocol ? ` · ${row.protocol}` : "";
  return `${row.provider_id}${upstream}${protocol}`;
}

/** The duration cell: a 52px hairline track filled by the row's share of the
 * slowest request on the loaded page (amber for that slowest row), then the
 * ttft · latency pair the table always showed. */
function DurationCell({ row, maxLatency }: { row: RequestLogRow; maxLatency: number }) {
  // A failed row that never got a usable timing keeps the plain duration.
  if (row.status !== "success" && row.latency_ms <= 0) return <>{ms(row.latency_ms)}</>;
  const slowest = maxLatency > 0 && row.latency_ms === maxLatency;
  const width = maxLatency > 0 ? Math.min(100, (row.latency_ms / maxLatency) * 100) : 0;
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className="inline-block h-[3px] w-[52px] overflow-hidden rounded-full bg-line"
        aria-hidden="true"
      >
        <span
          className={"block h-full rounded-full " + (slowest ? "bg-amber-500" : "bg-accent")}
          style={{ width: `${width}%` }}
        />
      </span>
      <span>
        {row.ttft_ms == null ? "—" : ms(row.ttft_ms)} · {ms(row.latency_ms)}
      </span>
    </span>
  );
}

const TAG_CHIP =
  "inline-flex items-center rounded-sm border border-line-soft bg-hover-soft px-1.5 py-px " +
  "text-[11.5px] text-slate-500 whitespace-nowrap";

/** Whether the row carries a receipt at all — old rows and tool rows do not. */
function hasReceipt(row: RequestLogRow): boolean {
  return (
    row.price_input != null ||
    row.price_output != null ||
    row.price_cached_input != null ||
    row.price_cache_write != null ||
    row.price_reasoning_output != null ||
    row.currency != null ||
    row.config_hash != null ||
    row.tried_targets != null
  );
}

/**
 * The cost receipt: the stored amount, broken into the lines that
 * produced it, priced with the rule recorded on the very row — so the figure
 * stays auditable after the config's prices have moved on. The arithmetic is
 * the gateway's own `compute_cost`, mirrored in `computeCost`.
 */
function Receipt({ row }: { row: RequestLogRow }) {
  const t = useT();
  if (!hasReceipt(row)) return null;
  const symbol = currencySymbol(row.currency ?? "EUR");
  const money = (n: number) => {
    if (n === 0) return `${symbol}0`;
    const abs = Math.abs(n);
    // A per-token price can sit below a millionth (a cached-input rate of
    // 0.3 per 1M is 3e-7): six decimals would print it as zero.
    return symbol + n.toFixed(abs < 0.00001 ? 9 : abs < 0.01 ? 6 : abs < 1 ? 4 : 2);
  };
  // A row is priced by any rate the entry set: an entry may price only a
  // token kind (say, reasoning) and leave both sides null.
  const priced =
    row.price_input != null ||
    row.price_output != null ||
    row.price_cached_input != null ||
    row.price_cache_write != null ||
    row.price_reasoning_output != null;
  // The same clamps as `computeCost`: the subsets never exceed their whole.
  const tokensIn = Math.max(0, row.tokens_in);
  const tokensOut = Math.max(0, row.tokens_out);
  const cached = Math.min(Math.max(0, row.cached_tokens), tokensIn);
  const cacheWrite = Math.min(Math.max(0, row.cache_write_tokens), tokensIn - cached);
  const reasoning = Math.min(Math.max(0, row.reasoning_tokens), tokensOut);
  const inPrice = row.price_input ?? 0;
  const outPrice = row.price_output ?? 0;
  const ratio = row.price_cache_ratio ?? 1;
  // Each kind at the price the row was settled with: its own, else the
  // ratio / the plain side price.
  const cachedPrice = row.price_cached_input ?? inPrice * ratio;
  const cacheWritePrice = row.price_cache_write ?? inPrice;
  const reasoningPrice = row.price_reasoning_output ?? outPrice;
  const lines: [string, string][] = priced
    ? [
        [
          t("requests.receipt.input"),
          `${num.format(tokensIn - cached - cacheWrite)} × ${money(inPrice / 1e6)}`,
        ],
        [t("requests.receipt.cached"), `${num.format(cached)} × ${money(cachedPrice / 1e6)}`],
        ...(cacheWrite > 0
          ? [
              [
                t("requests.receipt.cacheWrite"),
                `${num.format(cacheWrite)} × ${money(cacheWritePrice / 1e6)}`,
              ] as [string, string],
            ]
          : []),
        [
          t("requests.receipt.output"),
          `${num.format(tokensOut - reasoning)} × ${money(outPrice / 1e6)}`,
        ],
        ...(reasoning > 0
          ? [
              [
                t("requests.receipt.reasoning"),
                `${num.format(reasoning)} × ${money(reasoningPrice / 1e6)}`,
              ] as [string, string],
            ]
          : []),
      ]
    : [];
  const recomputed = priced
    ? computeCost({
        inputPrice: row.price_input,
        outputPrice: row.price_output,
        cacheRatio: ratio,
        cachedInputPrice: row.price_cached_input,
        cacheWritePrice: row.price_cache_write,
        reasoningOutputPrice: row.price_reasoning_output,
        tokensIn: row.tokens_in,
        tokensOut: row.tokens_out,
        cachedTokens: row.cached_tokens,
        cacheWriteTokens: row.cache_write_tokens,
        reasoningTokens: row.reasoning_tokens,
      })
    : null;
  return (
    <div className="mt-4">
      <h4 className="mb-1 text-sm font-semibold">{t("requests.receiptTitle")}</h4>
      {lines.length > 0 && (
        <table className="w-full text-sm">
          <tbody>
            {lines.map(([label, value]) => (
              <tr key={label} className="border-t border-line-soft">
                <td className="py-1 text-slate-500">{label}</td>
                <td className="py-1 text-right tabular-nums">{value}</td>
              </tr>
            ))}
            <tr className="border-t border-line font-medium">
              <td className="py-1">{t("requests.receipt.total")}</td>
              <td className="py-1 text-right tabular-nums">
                {money(row.cost)}
                {recomputed != null && Math.abs(recomputed - row.cost) > 1e-9 && (
                  <span className="ml-2 font-normal text-amber-600" title={String(recomputed)}>
                    ≠ {money(recomputed)}
                  </span>
                )}
              </td>
            </tr>
          </tbody>
        </table>
      )}
      <dl className="mt-2 grid grid-cols-2 gap-x-6 gap-y-1 text-sm md:grid-cols-3">
        {row.currency != null && (
          <div className="flex justify-between gap-2 border-b border-line-soft py-1">
            <dt className="text-slate-500">{t("requests.receipt.currency")}</dt>
            <dd>{row.currency}</dd>
          </div>
        )}
        {row.price_cache_ratio != null && (
          <div className="flex justify-between gap-2 border-b border-line-soft py-1">
            <dt className="text-slate-500">{t("requests.receipt.rule")}</dt>
            <dd
              className="truncate tabular-nums"
              title={`${row.price_input ?? 0} / ${row.price_output ?? 0} / 1M · ×${row.price_cache_ratio}`}
            >
              {t("requests.receipt.ruleValue", {
                input: String(row.price_input ?? 0),
                output: String(row.price_output ?? 0),
                ratio: String(row.price_cache_ratio),
              })}
              {(row.price_cached_input != null ||
                row.price_cache_write != null ||
                row.price_reasoning_output != null) &&
                " · " +
                  t("requests.receipt.kinds", {
                    cached: row.price_cached_input == null ? "—" : String(row.price_cached_input),
                    write: row.price_cache_write == null ? "—" : String(row.price_cache_write),
                    reasoning:
                      row.price_reasoning_output == null ? "—" : String(row.price_reasoning_output),
                  })}
            </dd>
          </div>
        )}
        {row.config_hash != null && (
          <div className="flex justify-between gap-2 border-b border-line-soft py-1">
            <dt className="text-slate-500">{t("requests.receipt.configHash")}</dt>
            <dd className="flex items-center gap-1 font-mono text-xs">
              <span title={row.config_hash}>{row.config_hash.slice(0, 12)}…</span>
              <CopyButton text={row.config_hash} />
            </dd>
          </div>
        )}
      </dl>
      {row.tried_targets != null && (
        <p className="mt-2 text-xs text-slate-500">
          <span className="font-medium">{t("requests.receipt.fallbacks")}: </span>
          {row.tried_targets.length === 0 ? (
            t("requests.receipt.noFallbacks")
          ) : (
            <span className="ml-1 flex flex-wrap gap-x-3">
              {row.tried_targets.map((entry, i) => (
                <code key={i} className="font-mono">
                  {t("requests.receipt.fallbackEntry", {
                    provider: entry.provider_id,
                    model: entry.upstream_model,
                    status: String(entry.status),
                  })}
                </code>
              ))}
            </span>
          )}
        </p>
      )}
    </div>
  );
}

function Detail({
  requestId,
  onClose,
  inline = false,
}: {
  requestId: string;
  onClose: () => void;
  /** Rendered in a table row under the clicked request rather than as a card. */
  inline?: boolean;
}) {
  const t = useT();
  const money = useMoney();
  const detail = useQuery({
    queryKey: ["request-log", requestId],
    queryFn: () => api.requestLog(requestId),
  });

  const row = detail.data?.requests[0];
  const fields: [string, string][] = row
    ? [
        [t("requests.f.time"), new Date(row.ts).toLocaleString()],
        [t("requests.f.status"), `${row.status}${row.status_code ? ` ${row.status_code}` : ""}`],
        [t("requests.f.model"), row.model],
        [t("requests.f.provider"), row.provider_id ?? "—"],
        [t("requests.f.upstream"), row.upstream_model ?? "—"],
        [t("requests.f.protocol"), row.protocol ?? "—"],
        [t("requests.f.key"), row.api_key_id],
        [t("requests.f.team"), row.team_id ?? "—"],
        [t("requests.f.user"), row.user_id ?? "—"],
        [t("requests.f.tokens"), `${num.format(row.tokens_in)} / ${num.format(row.tokens_out)}`],
        [t("requests.f.cached"), num.format(row.cached_tokens)],
        [t("requests.f.cacheWrite"), num.format(row.cache_write_tokens)],
        [t("requests.f.reasoning"), num.format(row.reasoning_tokens)],
        [t("requests.f.cost"), money(row.cost)],
        [
          t("requests.f.measurement"),
          row.estimated == null ? "—" : row.estimated ? t("requests.f.estimated") : t("requests.f.measured"),
        ],
        [t("requests.f.latency"), ms(row.latency_ms)],
        [t("requests.f.ttft"), row.ttft_ms == null ? "—" : ms(row.ttft_ms)],
        [t("requests.f.overhead"), msMeasured(row.gateway_overhead_ms)],
        [t("requests.f.upstreamTtfb"), msMeasured(row.upstream_ttfb_ms)],
        [t("requests.f.finish"), row.finish_reason ?? "—"],
        [t("requests.f.toolCalls"), num.format(row.tool_call_count)],
        [t("requests.f.endUser"), row.end_user ?? "—"],
        [t("requests.f.agent"), row.agent ?? "—"],
        [t("requests.f.session"), row.session_id ?? "—"],
        [
          t("requests.f.responseCache"),
          row.response_cache_hit
            ? t("requests.f.responseCacheHit", {
                n: num.format(row.response_cache_saved_tokens ?? 0),
                cost: money(row.response_cache_saved_cost ?? 0),
              })
            : "—",
        ],
      ]
    : [];

  const Wrap = inline ? InlineDetail : Card;
  return (
    <Wrap className={inline ? "" : "mt-3"}>
      <div className="mb-3 flex items-center justify-between gap-3">
        <span className="flex items-center gap-2">
          <h3 className="text-sm font-semibold">{t("requests.detailTitle")}</h3>
          <code className="break-all font-mono text-xs text-slate-600">{requestId}</code>
          <CopyButton text={requestId} />
        </span>
        <button onClick={onClose} className="text-sm text-accent hover:underline">
          {t("requests.close")}
        </button>
      </div>

      {detail.isLoading && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
      {detail.isError && <div role="alert" className="space-y-2 text-sm text-accent2">
        <p>{detail.error instanceof ApiError && detail.error.status === 404
          ? t("requests.detailMissing") : detail.error.message}</p>
        <button type="button" onClick={() => detail.refetch()} disabled={detail.isFetching}
          className="text-accent hover:underline disabled:opacity-50">{t("monitoring.retry")}</button>
      </div>}

      {fields.length > 0 && (
        <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm md:grid-cols-3">
          {fields.map(([label, value]) => (
            <div key={label} className="flex justify-between gap-2 border-b border-line-soft py-1">
              <dt className="text-slate-500">{label}</dt>
              <dd className="truncate tabular-nums" title={value}>
                {value}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {row && <Receipt row={row} />}
      {detail.data && detail.data.requests.length > 1 && (
        <p className="mt-2 text-xs text-slate-500">
          {t("requests.multipleRows", { n: detail.data.requests.length })}
        </p>
      )}

      {detail.data && detail.data.audit_events.length > 0 && (
        <div className="mt-4">
          <h4 className="mb-1 text-sm font-semibold">{t("requests.auditTitle")}</h4>
          <table className="w-full text-sm">
            <tbody>
              {detail.data.audit_events.map((e) => (
                <tr key={e.id} className="border-t border-line-soft">
                  <td className="whitespace-nowrap py-1 text-slate-500">
                    {new Date(e.ts).toLocaleString()}
                  </td>
                  <td className="py-1">
                    <Tag color="accent2">{e.action}</Tag>
                  </td>
                  <td className="py-1 font-mono text-xs">{e.actor}</td>
                  <td className="break-all py-1 text-slate-600">{e.target || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {detail.data && (
        <div className="mt-4">
          <h4 className="mb-1 text-sm font-semibold">{t("requests.contentTitle")}</h4>
          {detail.data.content_state === "none" && (
            <p className="text-xs text-slate-500">{t("requests.contentNone")}</p>
          )}
          {detail.data.content_state === "hidden" && (
            <p className="text-xs text-slate-500">{t("requests.contentHidden")}</p>
          )}
          {detail.data.content && (
            <div className="space-y-2">
              <div>
                <p className="text-xs text-slate-500">{t("requests.prompt")}</p>
                <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md border border-line bg-hover p-2 text-xs">
                  {detail.data.content.prompt ?? "—"}
                </pre>
              </div>
              <div>
                <p className="text-xs text-slate-500">{t("requests.response")}</p>
                <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md border border-line bg-hover p-2 text-xs">
                  {detail.data.content.response ?? "—"}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </Wrap>
  );
}

function InlineDetail({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={"border-l-2 border-accent bg-hover-soft px-4 py-3 " + (className ?? "")}>{children}</div>;
}

export function Requests() {
  const t = useT();
  const tn = useTn();
  const money = useMoney();
  // Filters, page and the open request live in the URL (lib/urlState). A new
  // filter is a new result set, so each filter change also clears the pager.
  const reset = ["offset"];
  const [params, update] = useUrlState();
  const [range, setRange] = useUrlRange("24h", { reset });
  const [idInput, setIdInput, requestId] = useUrlText("id", { delayMs: 300, reset });
  const [modelInput, setModelInput, model] = useUrlText("model", { delayMs: 300, reset });
  const [providerInput, setProviderInput, provider] = useUrlText("provider", { delayMs: 300, reset });
  const [status, setStatus] = useUrlParam<string>("status", "", { allowed: ["", "success", "error"], reset });
  // Attribution filters: set from the table's owner/key and tag chips.
  const [apiKeyId, setApiKeyId] = useUrlParam<string>("api_key_id", "", { reset });
  const [agent, setAgent] = useUrlParam<string>("agent", "", { reset });
  const [endUser, setEndUser] = useUrlParam<string>("end_user", "", { reset });
  // A session's requests, opened from Traffic → Sessions; cleared from its chip.
  const session = params.get("session") ?? "";
  // A team's requests, opened from its detail page; cleared from its chip.
  const team = params.get("team") ?? "";
  const [tail, setTail] = useState(false);
  const [offset, setOffset] = useUrlOffset();
  const selected = params.get("request");
  // Opening a request pushes a history entry, so back closes it again.
  const setSelected = (id: string | null) => update({ request: id });
  const toggleSelected = (id: string) => setSelected(selected === id ? null : id);

  // The band above the table: the same window and the same summary endpoint
  // as the dashboard. A reader without analytics:read still gets the log table
  // (it only needs costs:read) — the tiles then show "—".
  const summary = useQuery({
    queryKey: ["summary", range.window, range.since, range.until],
    queryFn: () => api.summary(range),
    refetchInterval: tail ? TAIL_MS : false,
    retry: false,
  });
  // Resolving an api_key_id to its name is an enhancement: the keys list may be
  // unreadable (or the key deleted), and the table must never wait on it.
  const sessionQuery = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canReadKeys = "keys:read" in (sessionQuery.data?.permissions ?? {});
  const keys = useQuery({
    queryKey: ["keys"],
    queryFn: api.keys,
    enabled: canReadKeys,
    retry: false,
  });
  const keyById = useMemo(
    () => new Map((keys.data ?? []).map((k) => [k.id, k] as const)),
    [keys.data],
  );

  const logs = useQuery({
    queryKey: [
      "request-logs",
      range,
      requestId,
      model,
      provider,
      status,
      session,
      team,
      apiKeyId,
      agent,
      endUser,
      offset,
    ],
    queryFn: () =>
      api.requestLogs({
        ...range,
        request_id: requestId || undefined,
        model: model || undefined,
        provider_id: provider || undefined,
        status: status || undefined,
        session_id: session || undefined,
        team_id: team || undefined,
        api_key_id: apiKeyId || undefined,
        agent: agent || undefined,
        end_user: endUser || undefined,
        limit: PAGE_SIZE,
        offset,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: tail ? TAIL_MS : false,
  });

  const total = logs.isPlaceholderData ? 0 : logs.data?.total ?? 0;
  const items = logs.isPlaceholderData ? [] : logs.data?.items ?? [];
  const from = total === 0 ? 0 : offset + 1;
  const to = offset + items.length;

  const s = summary.data;
  const mins = rangeMinutes(range);
  const rpm = s && mins ? s.requests / mins : null;
  const tpm = s && mins ? s.tokens / mins : null;
  const attempts = s ? s.requests + s.errors : 0;
  const errorRate = s && attempts > 0 ? s.errors / attempts : null;
  const localTokens = s ? s.tokens_local + s.tokens_cloud : 0;
  const localShare = s && localTokens > 0 ? s.tokens_local / localTokens : null;
  // The duration track is relative to the slowest row on this page only.
  const maxLatency = items.reduce((max, r) => Math.max(max, r.latency_ms), 0);

  return (
    <>
      <Card>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <span>
            <h2 className="text-sm font-semibold">{t("requests.title")}</h2>
            <p className="text-xs text-slate-500">{t("requests.intro")}</p>
          </span>
          <span className="flex flex-wrap items-end gap-3">
            <RangeControls value={range} onChange={setRange} />
            <RefreshAll />
          </span>
        </div>

        <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
          <Kpi label={t("requests.band.usage")} value={s ? money(s.cost) : "—"} />
          <Kpi label={t("requests.band.requests")} value={s ? num.format(s.requests) : "—"} />
          <Kpi
            label={t("requests.band.rpm")}
            value={rpm == null ? "—" : rpm > 0 && rpm < 0.01 ? "<0.01" : rpm.toFixed(2)}
          />
          <Kpi
            label={t("requests.band.tpm")}
            value={tpm == null ? "—" : num.format(Math.round(tpm))}
          />
          <Kpi
            label={t("requests.band.errors")}
            value={errorRate == null ? "—" : `${(errorRate * 100).toFixed(1)}%`}
            accent2={s != null && s.errors > 0}
          />
          <Kpi
            label={t("requests.band.localShare")}
            value={localShare == null ? "—" : `${(localShare * 100).toFixed(0)}%`}
          />
        </div>

        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="w-72">
            <Input
              placeholder={t("requests.filterId")}
              aria-label={t("requests.filterId")}
              value={idInput}
              onChange={(e) => setIdInput(e.target.value)}
            />
          </div>
          <div className="w-48">
            <Input
              placeholder={t("requests.filterModel")}
              aria-label={t("requests.filterModel")}
              value={modelInput}
              onChange={(e) => setModelInput(e.target.value)}
            />
          </div>
          <div className="w-48">
            <Input placeholder={t("requests.filterProvider")} aria-label={t("requests.filterProvider")}
              value={providerInput} onChange={(e) => setProviderInput(e.target.value)} />
          </div>
          <div className="w-40">
            <Select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">{t("requests.statusAny")}</option>
              <option value="success">{t("requests.statusSuccess")}</option>
              <option value="error">{t("requests.statusError")}</option>
            </Select>
          </div>
          <label className="flex items-center gap-1.5 text-[13px] text-slate-600">
            <input type="checkbox" checked={tail} onChange={(e) => {
              setTail(e.target.checked);
              if (e.target.checked) setOffset(0);
            }} />
            {t("requests.liveTail")}
          </label>
          {apiKeyId && (
            <button type="button" onClick={() => update({ api_key_id: null, offset: null })}
              aria-label={t("requests.clearApiKey")} title={t("requests.clearApiKey")}>
              <Tag color="accent">
                {t("requests.apiKeyFilter", { id: keyById.get(apiKeyId)?.name ?? apiKeyId })} ✕
              </Tag>
            </button>
          )}
          {agent && (
            <button type="button" onClick={() => update({ agent: null, offset: null })}
              aria-label={t("requests.clearAgent")} title={t("requests.clearAgent")}>
              <Tag color="accent">{t("requests.agentFilter", { id: agent })} ✕</Tag>
            </button>
          )}
          {endUser && (
            <button type="button" onClick={() => update({ end_user: null, offset: null })}
              aria-label={t("requests.clearEndUser")} title={t("requests.clearEndUser")}>
              <Tag color="accent">{t("requests.endUserFilter", { id: endUser })} ✕</Tag>
            </button>
          )}
          {session && (
            <button type="button" onClick={() => update({ session: null, offset: null })}
              aria-label={t("requests.clearSession")} title={t("requests.clearSession")}>
              <Tag color="accent">{t("requests.sessionFilter", { id: session })} ✕</Tag>
            </button>
          )}
          {team && (
            <button type="button" onClick={() => update({ team: null, offset: null })}
              aria-label={t("requests.clearTeam")} title={t("requests.clearTeam")}>
              <Tag color="accent">{t("requests.teamFilter", { id: team })} ✕</Tag>
            </button>
          )}
        </div>

        <QueryStatus query={logs} quiet />
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("requests.th.time")}</Th>
              <Th>{t("requests.th.model")}</Th>
              <Th>{t("requests.owner")}</Th>
              <Th>{t("requests.th.stream")}</Th>
              <Th right>{t("requests.th.tokens")}</Th>
              <Th right>{t("requests.th.duration")}</Th>
              <Th right>{t("requests.th.cost")}</Th>
              <Th>{t("requests.th.tags")}</Th>
            </THead>
            <tbody>
              {items.map((r, i) => {
                const open = r.request_id !== null && r.request_id === selected;
                // A fallback chain logs several rows under one request id; the
                // detail opens under the first of them.
                const detailHere = open && items.findIndex((x) => x.request_id === selected) === i;
                const ok = r.status === "success";
                const key = keyById.get(r.api_key_id);
                const owner = key?.name ?? r.api_key_id;
                const ownerMeta = key
                  ? [key.team_name, key.user_label].filter(Boolean).join(" · ")
                  : "";
                const agentName = r.agent;
                const endUserName = r.end_user;
                const sessionId = r.session_id;
                // Streaming throughput after the first token.
                const tps =
                  r.stream && r.ttft_ms != null && r.latency_ms > r.ttft_ms
                    ? Math.round(r.tokens_out / ((r.latency_ms - r.ttft_ms) / 1000))
                    : null;
                const hasTags =
                  Boolean(agentName || endUserName || sessionId) || r.tool_call_count > 0;
                return (
                <Fragment key={r.id}>
                <tr
                  onClick={() => r.request_id && toggleSelected(r.request_id)}
                  aria-selected={open || undefined}
                  className={
                    "border-b border-line-soft " +
                    (open ? "bg-hover " : "") +
                    (r.request_id ? "cursor-pointer hover:bg-hover" : "")
                  }
                >
                  <td className={"whitespace-nowrap py-1.5 tabular-nums " + (ok ? "text-slate-500" : "font-semibold text-accent2")}>
                    <span
                      className={"mr-1.5 inline-block h-[7px] w-[7px] rounded-full align-middle " + (ok ? "bg-accent" : "bg-accent2")}
                      aria-hidden="true"
                    />
                    <span className="sr-only">
                      {r.status}{r.status_code ? ` ${r.status_code}` : ""}
                    </span>
                    {new Date(r.ts).toLocaleString()}
                  </td>
                  <td className="py-1.5">
                    {r.request_id ? (
                      <button type="button" className="whitespace-nowrap text-left font-medium text-accent-600 hover:underline"
                        aria-label={t("requests.openRequest", { id: r.request_id })}
                        aria-expanded={open}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (r.request_id) toggleSelected(r.request_id);
                        }}>{r.model || "—"}</button>
                    ) : <span className="whitespace-nowrap font-medium">{r.model || "—"}</span>}
                    <span className="block whitespace-nowrap text-[11px] leading-tight text-slate-500">
                      {r.response_cache_hit ? t("requests.localCacheHint") : providerHint(r)}
                    </span>
                  </td>
                  <td className="py-1.5">
                    <button type="button" className="whitespace-nowrap font-mono text-xs text-accent-600 hover:underline"
                      aria-label={t("requests.filterByKey", { name: owner })}
                      title={t("requests.filterByKey", { name: owner })}
                      onClick={(e) => {
                        e.stopPropagation();
                        setApiKeyId(r.api_key_id);
                      }}>{owner}</button>
                    {ownerMeta && (
                      <span className="block whitespace-nowrap text-[11px] leading-tight text-slate-500">{ownerMeta}</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap py-1.5">
                    <span className={"inline-flex items-center whitespace-nowrap rounded-sm px-1.5 py-px text-[10px] uppercase tracking-wide " + (r.stream ? "bg-accent-100 text-accent-600" : "bg-hover text-slate-500")}>
                      {r.stream ? t("requests.streamBadge") : t("requests.nonStreamBadge")}
                    </span>
                    {r.response_cache_hit && (
                      <span className="ml-1.5 inline-flex items-center whitespace-nowrap rounded-sm bg-violet-100 px-1.5 py-px text-[10px] uppercase tracking-wide text-violet-700">
                        {t("requests.localCacheBadge")}
                      </span>
                    )}
                    {tps != null && !r.response_cache_hit && (
                      <span className="ml-1.5 whitespace-nowrap text-[11px] tabular-nums text-slate-500">
                        {t("requests.tps", { n: num.format(tps) })}
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap py-1.5 text-right tabular-nums">
                    <span className="font-medium">
                      {num.format(r.tokens_in)} / {num.format(r.tokens_out)}
                    </span>
                    {r.cached_tokens > 0 && (
                      <span className="ml-1.5 text-[11px] text-slate-500">
                        {t("requests.tokens.cached")} ↓{num.format(r.cached_tokens)}
                      </span>
                    )}
                    {r.cache_write_tokens > 0 && (
                      <span className="ml-1.5 text-[11px] text-slate-500">
                        {t("requests.tokens.cacheWrite")} ↑{num.format(r.cache_write_tokens)}
                      </span>
                    )}
                    {r.reasoning_tokens > 0 && (
                      <span className="ml-1.5 text-[11px] text-slate-500">
                        {t("requests.tokens.reasoning")} ◆{num.format(r.reasoning_tokens)}
                      </span>
                    )}
                    {r.response_cache_hit && (r.response_cache_saved_tokens ?? 0) > 0 && (
                      <span className="ml-1.5 text-[11px] text-violet-700">
                        {t("requests.tokens.saved", { n: num.format(r.response_cache_saved_tokens ?? 0) })}
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap py-1.5 text-right tabular-nums">
                    <DurationCell row={r} maxLatency={maxLatency} />
                  </td>
                  <td className="whitespace-nowrap py-1.5 text-right tabular-nums">
                    <span className={r.cost === 0 ? "text-slate-400" : ""}>{money(r.cost)}</span>
                    {r.response_cache_hit && (r.response_cache_saved_cost ?? 0) > 0 && (
                      <span className="ml-1 text-[11px] text-violet-700">
                        {t("requests.costSaved", { cost: money(r.response_cache_saved_cost ?? 0) })}
                      </span>
                    )}
                    {r.estimated === true && (
                      <span className="ml-1 text-[10px] text-amber-600" title={t("requests.f.estimated")}>
                        {t("requests.costEstimated")}
                      </span>
                    )}
                  </td>
                  <td className="py-1.5">
                    {hasTags ? (
                      <span className="flex items-center gap-1 whitespace-nowrap">
                        {agentName && (
                          <button type="button" className={TAG_CHIP + " hover:bg-hover"}
                            aria-label={t("requests.filterByAgent", { name: agentName })}
                            onClick={(e) => {
                              e.stopPropagation();
                              setAgent(agentName);
                            }}>{t("requests.tag.agent", { name: agentName })}</button>
                        )}
                        {endUserName && (
                          <button type="button" className={TAG_CHIP + " hover:bg-hover"}
                            aria-label={t("requests.filterByEndUser", { name: endUserName })}
                            onClick={(e) => {
                              e.stopPropagation();
                              setEndUser(endUserName);
                            }}>{t("requests.tag.endUser", { name: endUserName })}</button>
                        )}
                        {sessionId && (
                          <button type="button" className={TAG_CHIP + " hover:bg-hover"}
                            aria-label={t("requests.filterBySession", { id: sessionId })}
                            onClick={(e) => {
                              e.stopPropagation();
                              update({ session: sessionId, offset: null });
                            }}>{sessionId}</button>
                        )}
                        {r.tool_call_count > 0 && (
                          <span className={TAG_CHIP}
                            aria-label={tn("requests.tag.tools", r.tool_call_count)}>
                            {tn("requests.tag.tools", r.tool_call_count)}
                          </span>
                        )}
                      </span>
                    ) : <span className="text-slate-500">—</span>}
                  </td>
                </tr>
                {detailHere && selected && (
                  <tr className="border-b border-line-soft">
                    <td colSpan={8} className="p-0">
                      <Detail inline requestId={selected} onClose={() => setSelected(null)} />
                    </td>
                  </tr>
                )}
                </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
        {items.length === 0 && !logs.isFetching && !logs.isError && <Empty title={t("requests.noMatch")} />}

        <div className="mt-3 flex items-center justify-between text-[13px] text-slate-500">
          <span>{t("requests.pageInfo", { from, to, total })}</span>
          <span className="flex gap-3">
            <button
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              disabled={offset === 0 || logs.isFetching || tail}
              className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
            >
              {t("requests.newer")}
            </button>
            <button
              onClick={() => setOffset(offset + PAGE_SIZE)}
              disabled={to >= total || logs.isFetching || tail}
              className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
            >
              {t("requests.older")}
            </button>
          </span>
        </div>
      </Card>

      {/* A request opened from a link that is not on this page of results
          still shows, under the list. */}
      {selected && logs.data && !logs.isPlaceholderData && !items.some((r) => r.request_id === selected) && (
        <Detail requestId={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}
