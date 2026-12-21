import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { EffectiveLimitsPanel } from "../components/EffectiveLimitsPanel";
import { CachePolicySelect, canChangeCache } from "../components/CachePolicySelect";
import { ConnectClient } from "../components/ConnectClient";
import { McpAccessPanel } from "../components/McpAccessPanel";
import { ToolPolicySelect, useToolPolicyNames } from "../components/ToolPolicySelect";
import { Card, Kpi, Seg } from "../components/ui";
import { MultiLine, useAxisLabels } from "../components/Chart";
import { bucketLabels, ms, num, useMoney } from "../lib/format";
import { useT } from "../lib/i18n";
import { useUrlParam } from "../lib/urlState";

// Per-key detail: usage totals, a spend/requests trend, and metadata for
// one key. Gated by keys:read with the same own/team/all scope as the list — an
// member opens their own key here without org-wide analytics.

const WINDOWS = ["1h", "24h", "7d", "30d", "all"];
type Metric = "requests" | "cost" | "tokens";

const fmtDateTime = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString() : "—";

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex justify-between gap-4 py-1">
      <span className="text-slate-500">{label}</span>
      <span className="text-right tabular-nums">{children}</span>
    </div>
  );
}

export function KeyDetail() {
  const t = useT();
  const { id = "" } = useParams();
  const money = useMoney();
  const [window, setWindow] = useUrlParam("window", "all", { allowed: WINDOWS });
  const [metric, setMetric] = useState<Metric>("requests");
  const axis = useAxisLabels();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });

  const detail = useQuery({ queryKey: ["key", id], queryFn: () => api.keyDetail(id) });
  const series = useQuery({
    queryKey: ["key-timeseries", id, window],
    queryFn: () => api.keyTimeseries(id, window),
  });
  const { defaultName: toolPolicyDefault } = useToolPolicyNames();

  if (detail.isLoading) {
    return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  }
  if (detail.isError || !detail.data) {
    return (
      <Card>
        <p role="alert" className="text-sm text-danger">{detail.error?.message ?? t("keyDetail.notFound")}</p>
        <Link to="/keys" className="mt-2 inline-block text-sm text-slate-500 hover:underline">
          {t("keyDetail.backToKeys")}
        </Link>
      </Card>
    );
  }

  const k = detail.data;
  // The tool_policy attachment needs team-wide keys:write — an own-scoped
  // (self-service) caller is refused server-side, so the select stays read-only
  // for them rather than offering a change that would 403.
  const keysWriteReach = session.data?.permission_reach?.["keys:write"];
  const canAttachToolPolicy =
    !!keysWriteReach && (keysWriteReach.everything || keysWriteReach.teams.includes(k.team_id));
  const points = series.data?.points ?? [];
  const metricLabel: Record<Metric, string> = {
    requests: t("keyDetail.metricRequests"),
    cost: t("keyDetail.metricSpend"),
    tokens: t("keyDetail.metricTokens"),
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <Link to="/keys" className="text-sm text-slate-500 hover:underline">
          {t("keyDetail.back")}
        </Link>
        <h2 className="text-lg font-semibold">{k.name}</h2>
        <code className="font-mono text-xs text-slate-500" title={k.workload?.issuer ?? undefined}>
          {k.credential === "workload"
            ? t("keys.workloadPrefix", { subject: k.workload?.subject ?? "" })
            : `${k.prefix}…`}
        </code>
        {k.revoked ? (
          <span className="rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-700">
            {t("common.revoked")}
          </span>
        ) : k.expires_at && new Date(k.expires_at).getTime() <= Date.now() ? (
          <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-700">
            {t("keys.expired")}
          </span>
        ) : (
          <span className="rounded-full bg-green-100 px-2 py-0.5 text-xs font-medium text-green-700">
            {t("common.active")}
          </span>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label={t("keyDetail.kpiRequests")} value={num.format(k.usage.requests)} />
        <Kpi label={t("keyDetail.kpiTokens")} value={num.format(k.usage.tokens)} />
        <Kpi label={t("keyDetail.kpiSpend")} value={money(k.usage.cost)} />
        <Kpi label={t("keyDetail.kpiLatency")} value={ms(k.usage.avg_latency_ms)} />
      </div>

      <Card>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold">{t("keyDetail.usageTrend")}</h3>
          <div className="flex flex-wrap items-end gap-3">
            <Seg
              label={t("keyDetail.metric")}
              options={(["requests", "cost", "tokens"] as const).map((id) => ({
                id,
                label: metricLabel[id],
              }))}
              value={metric}
              onChange={setMetric}
            />
            <Seg
              label={t("range.label")}
              options={WINDOWS.map((w) => ({
                id: w,
                label: w === "all" ? t("keyDetail.windowAll") : w,
              }))}
              value={window}
              onChange={setWindow}
            />
          </div>
        </div>
        {series.isError ? (
          <p role="alert" className="text-sm text-danger">
            {series.error.message}
          </p>
        ) : (
          <MultiLine
            labels={bucketLabels(
              points.map((p) => p.bucket),
              series.data?.bucket ?? "day",
            )}
            series={[{ key: metricLabel[metric], values: points.map((p) => p[metric]) }]}
            ariaLabel={t("keyDetail.usageTrend")}
            xLabel={axis.time(series.data?.bucket)}
            yLabel={axis[metric]}
            integer={metric !== "cost"}
            format={metric === "cost" ? money : (v: number) => num.format(Math.round(v))}
            legend={false}
            area
          />
        )}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <h3 className="mb-2 text-sm font-semibold">{t("keyDetail.details")}</h3>
          <div className="text-sm">
            <Meta label={t("common.team")}>{k.team_name}</Meta>
            <Meta label={t("common.user")}>{k.user_label}</Meta>
            {k.delegation_client && (
              <Meta label={t("keys.delegationClient")}>
                <span title={k.delegation_client.issuer}>{k.delegation_client.client_id}</span>
              </Meta>
            )}
            <Meta label={t("keyDetail.created")}>{fmtDateTime(k.created_at)}</Meta>
            <Meta label={t("keyDetail.lastUsed")}>
              {k.last_used ? fmtDateTime(k.last_used) : t("common.never")}
            </Meta>
            <Meta label={t("keyDetail.expires")}>
              {k.expires_at ? fmtDateTime(k.expires_at) : t("common.never")}
            </Meta>
          </div>
        </Card>
        <Card>
          <div className="mb-2 flex items-center justify-between">
            <h3 className="text-sm font-semibold">{t("keyDetail.limits")}</h3>
          </div>
          {/* A key carries no limits of its own: they come from its owner's
              membership in the team, which is where they are edited. */}
          <p className="mb-2 text-xs text-slate-500">
            {t("keyDetail.limitsFrom", { user: k.user_label, team: k.team_name })}{" "}
            <Link to={`/teams/${encodeURIComponent(k.team_id)}`} className="text-accent hover:underline">
              {t("keyDetail.limitsFromLink")}
            </Link>
          </p>
          <EffectiveLimitsPanel
            load={(model) => api.keyEffectiveLimits(id, model)}
            queryKey={["key-effective-limits", id]}
          />
          <div className="text-sm">
            <Meta label={t("keyDetail.spend")}>{money(k.spend)}</Meta>
            <Meta label={t("keyDetail.contentAudit")}>
              {k.audit_content ? t("keyDetail.enabled") : t("keyDetail.off")}
            </Meta>
            <Meta label={t("keyDetail.riskClass")}>
              {k.risk_class ?? t("keyDetail.inheritsTeam")}
            </Meta>
            {k.use_case && <Meta label={t("keyDetail.useCase")}>{k.use_case}</Meta>}
            <Meta label={t("keyDetail.allowedModels")}>
              {k.allowed_models.length ? k.allowed_models.join(", ") : t("keyDetail.all")}
            </Meta>
            <Meta label={t("keyDetail.mcpServers")}>
              {k.allowed_mcp_servers.length
                ? k.allowed_mcp_servers.join(", ")
                : t("keyDetail.all")}
            </Meta>
            <Meta label={t("keyDetail.a2aAgents")}>
              {k.allowed_a2a_agents.length
                ? k.allowed_a2a_agents.join(", ")
                : t("keyDetail.all")}
            </Meta>
            <Meta label={t("keyDetail.ipAllowlist")}>
              {k.ip_allowlist.length ? k.ip_allowlist.join(", ") : t("keyDetail.anyIp")}
            </Meta>
          </div>
        </Card>
      </div>

      <Card>
        <h3 className="mb-2 text-sm font-semibold">{t("keyDetail.toolAccess")}</h3>
        <p className="mb-3 text-xs text-slate-500">{t("keyDetail.toolAccessHint")}</p>
        <div className="max-w-sm">
          <ToolPolicySelect
            scope="keys"
            id={k.id}
            value={k.tool_policy}
            canWrite={canAttachToolPolicy && !k.revoked}
            inherited={toolPolicyDefault}
          />
        </div>
      </Card>
      <Card>
        <h3 className="mb-2 text-sm font-semibold">{t("keyDetail.cache")}</h3>
        <p className="mb-3 text-xs text-slate-500">{t("keyDetail.cacheHint")}</p>
        <div className="max-w-sm">
          <CachePolicySelect
            scope="keys"
            id={k.id}
            value={k.cache_policy}
            canWrite={canChangeCache(session.data, "keys", k.team_id) && !k.revoked}
            teamId={k.team_id}
          />
        </div>
      </Card>
      {!k.revoked && k.credential !== "workload" && (
        <Card>
          <ConnectClient models={k.allowed_models} />
        </Card>
      )}
      <McpAccessPanel keyId={k.id} />
    </div>
  );
}
