import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { ProviderForm } from "../components/ProviderForm";
import { Card, CopyButton, Empty, Kpi, rowCls, Seg, Tag, Th, THead } from "../components/ui";
import { RegionBadge, RegionTag } from "../components/RegionPicker";
import { ms, num, useMoney } from "../lib/format";
import { useT } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { USAGE_WINDOWS, usePerformanceRow, useTopUsage, type UsageWindow } from "../lib/usage";
import { useUrlParam } from "../lib/urlState";
import { HealthBadge, keySource, KeySourceLabel } from "./Providers";
import { useConfirm } from "../components/confirm";

// One provider at a glance: its traffic and errors, what it is configured as,
// which models route to it, and what its upstream actually lists. There is no
// single-provider read endpoint; the row comes from the same list the
// Providers page shows (and caches), so both always agree.

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 border-b border-line-soft py-1.5 last:border-b-0">
      <span className="text-slate-500">{label}</span>
      <span className="min-w-0 break-all text-right tabular-nums">{children}</span>
    </div>
  );
}

export function ProviderDetail() {
  const t = useT();
  const confirm = useConfirm();
  const money = useMoney();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { id = "" } = useParams();
  const [usageWindow, setUsageWindow] = useUrlParam<UsageWindow>("window", "24h", {
    allowed: USAGE_WINDOWS,
  });
  const [editing, setEditing] = useState(false);
  const [probe, setProbe] = useState(false);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canEdit = "config:write" in perms;
  const canReload = "reload:write" in perms;
  const canAnalytics = "analytics:read" in perms;
  const canRequests = "costs:read" in perms;
  const providers = useQuery({ queryKey: ["providers"], queryFn: api.providers });
  const entries = useQuery({
    queryKey: ["config-items", "providers"],
    queryFn: () => api.configItems("providers"),
    enabled: canEdit,
  });
  const health = useQuery({
    queryKey: ["providers-health"],
    queryFn: api.providersHealth,
    refetchInterval: 15_000,
  });
  const usage = useTopUsage("providers", usageWindow, canAnalytics);
  const modelUsage = useTopUsage("models", usageWindow, canAnalytics);
  const perf = usePerformanceRow(usageWindow, { provider: id }, canAnalytics);
  const upstream = useQuery({
    queryKey: ["provider-models", id],
    queryFn: () => api.providerModels(id),
    enabled: probe,
    retry: false,
  });

  const remove = useMutation({
    mutationFn: async () => {
      await api.deleteConfigItem("providers", id, entries.data?.revision);
      await publish(canReload);
    },
    onSuccess: () => navigate("/providers"),
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["providers"] });
      qc.invalidateQueries({ queryKey: ["config-items", "providers"] });
    },
  });

  if (providers.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  const p = providers.data?.providers.find((x) => x.id === id);
  if (providers.isError || !p) {
    return (
      <Card>
        <p role="alert" className="text-sm text-red-600">
          {providers.error?.message ?? t("providerDetail.notFound", { id })}
        </p>
        <Link to="/providers" className="mt-2 inline-block text-sm text-slate-500 hover:underline">
          {t("providerDetail.backToProviders")}
        </Link>
      </Card>
    );
  }

  const raw = (entries.data?.items ?? []).find((e) => String(e.id) === id);
  const models = (providers.data?.models ?? []).filter((m) => m.provider === id);
  const h = health.data?.[id];
  const u = usage.get(id);
  const unknown = canAnalytics ? "—" : t("providerDetail.noAnalytics");
  const errorRate = perf.row ? `${(perf.row.error_rate * 100).toFixed(1)} %` : u ? "0.0 %" : "—";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <Link to="/providers" className="text-sm text-slate-500 hover:underline">
          {t("providerDetail.back")}
        </Link>
        <h2 className="text-lg font-semibold">{p.id}</h2>
        <RegionTag region={p.region} />
        <Tag>{p.protocol}</Tag>
        <HealthBadge status={h?.status} latency={h?.latency_ms} />
        <div className="ml-auto flex items-center gap-3">
          {canRequests && (
            <Link
              to={`/requests?provider=${encodeURIComponent(p.id)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("providerDetail.viewRequests")}
            </Link>
          )}
          {canAnalytics && (
            <Link
              to={`/performance?provider=${encodeURIComponent(p.id)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("providerDetail.viewPerformance")}
            </Link>
          )}
          {canEdit && raw && !editing && (
            <button className="text-xs text-accent hover:underline" onClick={() => setEditing(true)}>
              {t("providers.edit")}
            </button>
          )}
          {canEdit && (
            <button
              className="text-xs text-red-600 hover:underline"
              disabled={remove.isPending}
              onClick={async () => {
                if ((await confirm({ title: t("providers.confirmDelete", { id: p.id }), confirmLabel: t("confirm.remove"), danger: true }))) remove.mutate();
              }}
            >
              {t("providers.delete")}
            </button>
          )}
        </div>
      </div>
      {remove.isError && (
        <p role="alert" className="text-sm text-red-600">
          {writeErrorMessage(remove.error, t, "providers.deleteFailed")}
        </p>
      )}
      {canEdit && editing && raw && (
        <ProviderForm
          existing={raw}
          revision={entries.data?.revision}
          canReload={canReload}
          onClose={() => setEditing(false)}
        />
      )}

      {canAnalytics && (
        <div className="flex justify-end">
          <Seg
            label={t("range.label")}
            options={USAGE_WINDOWS.map((w) => ({ id: w, label: w }))}
            value={usageWindow}
            onChange={setUsageWindow}
          />
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label={t("providerDetail.kpiRequests")} value={u ? num.format(u.requests) : unknown} />
        <Kpi label={t("providerDetail.kpiCost")} value={u ? money(u.cost) : unknown} />
        <Kpi
          label={t("providerDetail.kpiP95")}
          value={perf.row ? ms(perf.row.p95_latency_ms) : canAnalytics ? "—" : unknown}
        />
        <Kpi label={t("providerDetail.kpiErrors")} value={canAnalytics ? errorRate : unknown} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <h3 className="mb-2 text-sm font-semibold">{t("providerDetail.details")}</h3>
          <div className="text-sm">
            <Meta label={t("providers.th.type")}>{p.type}</Meta>
            <Meta label={t("providers.th.region")}><RegionBadge region={p.region} /></Meta>
            <Meta label={t("providers.th.protocol")}>{p.protocol}</Meta>
            <Meta label={t("providers.th.baseUrl")}>
              <span className="inline-flex items-center gap-2">
                {p.base_url} <CopyButton text={p.base_url} />
              </span>
            </Meta>
            <Meta label={t("providers.th.key")}>
              <KeySourceLabel source={keySource(p, canEdit ? raw : undefined)} />
            </Meta>
            <Meta label={t("providers.th.maxConcurrency")}>
              {p.max_concurrency == null ? t("providerForm.unlimited") : num.format(p.max_concurrency)}
            </Meta>
            <Meta label={t("providers.th.health")}>
              {h ? t(`providers.health.${h.status}`) : "…"}
            </Meta>
          </div>
        </Card>
        <Card>
          <div className="mb-2 flex items-center justify-between">
            <h3 className="text-sm font-semibold">{t("providerDetail.upstreamModels")}</h3>
            <button
              className="rounded border border-slate-300 px-2 py-1 text-xs hover:bg-slate-50"
              disabled={upstream.isFetching}
              onClick={() => (probe ? upstream.refetch() : setProbe(true))}
            >
              {upstream.isFetching ? t("common.loading") : t("providerDetail.probe")}
            </button>
          </div>
          {!probe && <p className="text-sm text-slate-500">{t("providerDetail.probeHint")}</p>}
          {upstream.isError && (
            <p role="alert" className="text-sm text-red-600">{upstream.error.message}</p>
          )}
          {upstream.data && (
            <>
              <p className="mb-2 text-xs text-slate-500">
                <HealthBadge status={upstream.data.status} latency={upstream.data.latency_ms} />{" "}
                {t("providerDetail.upstreamCount", { count: upstream.data.models.length })}
              </p>
              <div className="flex max-h-48 flex-wrap gap-1.5 overflow-y-auto">
                {upstream.data.models.map((m) => (
                  <Tag key={m} color={models.some((x) => x.upstream_model === m) ? "accent" : "neutral"}>
                    {m}
                  </Tag>
                ))}
              </div>
            </>
          )}
        </Card>
      </div>

      <Card>
        <h3 className="mb-2 text-sm font-semibold">
          {t("providerDetail.models", { count: models.length })}
        </h3>
        {models.length === 0 ? (
          <Empty title={t("providerDetail.noModels")} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <THead>
                <Th>{t("providers.th.name")}</Th>
                <Th>{t("providers.th.upstream")}</Th>
                <Th right>{t("providers.th.inPer1M")}</Th>
                <Th right>{t("providers.th.outPer1M")}</Th>
                {canAnalytics && <Th right>{t("providers.th.requests")}</Th>}
                {canAnalytics && <Th right>{t("providers.th.cost")}</Th>}
              </THead>
              <tbody>
                {models.map((m) => {
                  const mu = modelUsage.get(m.name);
                  return (
                    <tr key={m.name} className={rowCls}>
                      <td className="py-2">
                        <Link
                          to={`/models/${encodeURIComponent(m.name)}`}
                          className="font-medium hover:underline"
                        >
                          {m.name}
                        </Link>
                      </td>
                      <td className="py-2 text-slate-500">{m.upstream_model}</td>
                      <td className="py-2 text-right tabular-nums">{money(m.input_price)}</td>
                      <td className="py-2 text-right tabular-nums">{money(m.output_price)}</td>
                      {canAnalytics && (
                        <td className="py-2 text-right tabular-nums">
                          {mu ? num.format(mu.requests) : "—"}
                        </td>
                      )}
                      {canAnalytics && (
                        <td className="py-2 text-right tabular-nums">{mu ? money(mu.cost) : "—"}</td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {canAnalytics && models.length > 0 && (
          <p className="mt-2 text-xs text-slate-500">{t("providerDetail.modelUsageNote")}</p>
        )}
      </Card>
    </div>
  );
}
