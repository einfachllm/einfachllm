import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { CatalogEntryForm } from "../components/ModelForms";
import { Card, CopyButton, Kpi, Seg, Tag } from "../components/ui";
import { ms, num, useMoney } from "../lib/format";
import { useT } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { USAGE_WINDOWS, usePerformanceRow, useTopUsage, type UsageWindow } from "../lib/usage";
import { useUrlParam } from "../lib/urlState";
import { AliasDetail, curlFor, RegionBadge, ROUTING_KEYS, SubscriptionBadge, useRawCatalog } from "./Models";
import { useConfirm } from "../components/confirm";
import { confirmLeave } from "../components/form";

// One model or alias: what it costs, what it can do, where it routes, and how
// it is used. Visible with catalog:read like the catalog itself; the usage
// figures need analytics:read and the provider details providers:read.

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 border-b border-line-soft py-1.5 last:border-b-0">
      <span className="text-slate-500">{label}</span>
      <span className="min-w-0 break-words text-right tabular-nums">{children}</span>
    </div>
  );
}

export function ModelDetail() {
  const t = useT();
  const confirm = useConfirm();
  const money = useMoney();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { name = "" } = useParams();
  const [usageWindow, setUsageWindow] = useUrlParam<UsageWindow>("window", "24h", {
    allowed: USAGE_WINDOWS,
  });
  const [editing, setEditing] = useState(false);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canProviders = "providers:read" in perms;
  const canEdit = "config:write" in perms;
  const canTry = "playground:use" in perms;
  const canReload = "reload:write" in perms;
  const canAnalytics = "analytics:read" in perms;
  const canRequests = "costs:read" in perms;
  const catalog = useQuery({ queryKey: ["model-catalog"], queryFn: api.modelCatalog });
  const providers = useQuery({
    queryKey: ["providers"],
    queryFn: api.providers,
    enabled: canProviders,
  });
  const health = useQuery({
    queryKey: ["providers-health"],
    queryFn: api.providersHealth,
    enabled: canProviders,
    refetchInterval: 30_000,
  });
  const usage = useTopUsage("models", usageWindow, canAnalytics);
  const perf = usePerformanceRow(usageWindow, { model: name }, canAnalytics);
  const { rawByName, revisionOf, writable } = useRawCatalog(canEdit);

  const remove = useMutation({
    mutationFn: async (kind: "model" | "alias") => {
      await api.deleteConfigItem(kind === "model" ? "models" : "aliases", name, revisionOf(kind));
      await publish(canReload);
    },
    onSuccess: () => navigate("/models"),
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["model-catalog"] });
      qc.invalidateQueries({ queryKey: ["config-items"] });
    },
  });

  if (catalog.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  const entry = catalog.data?.find((e) => e.name === name);
  if (catalog.isError || !entry) {
    return (
      <Card>
        <p role="alert" className="text-sm text-danger">
          {catalog.error?.message ?? t("modelDetail.notFound", { name })}
        </p>
        <Link to="/models" className="mt-2 inline-block text-sm text-slate-500 hover:underline">
          {t("modelDetail.backToModels")}
        </Link>
      </Card>
    );
  }

  const byName = new Map((catalog.data ?? []).map((e) => [e.name, e]));
  const usedBy = (catalog.data ?? []).filter(
    (e) => e.kind === "alias" && e.targets.some((x) => x.model === name),
  );
  const upstreamModel = providers.data?.models.find((m) => m.name === name)?.upstream_model;
  const raw = canEdit ? rawByName(entry.kind, entry.name) : null;
  const u = usage.get(entry.name);
  const unknown = canAnalytics ? "—" : t("providerDetail.noAnalytics");
  const errorRate = perf.row ? `${(perf.row.error_rate * 100).toFixed(1)} %` : u ? "0.0 %" : "—";
  const price = (v: number | null) => (v == null ? "—" : money(v));
  const modelNames = (catalog.data ?? []).filter((e) => e.kind === "model").map((e) => e.name);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <Link to="/models" className="text-sm text-slate-500 hover:underline">
          {t("modelDetail.back")}
        </Link>
        <h2 className="text-lg font-semibold">{entry.name}</h2>
        <RegionBadge entry={entry} />
        <SubscriptionBadge entry={entry} />
        {entry.kind === "alias" && entry.routing && (
          <Tag color="neutral">
            {ROUTING_KEYS[entry.routing] ? t(ROUTING_KEYS[entry.routing]) : entry.routing}
          </Tag>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-3">
          <CopyButton text={curlFor(entry.name)} label="curl" />
          {canTry && (
            <button
              type="button"
              className="rounded-sm border border-line px-2 py-0.5 text-xs text-slate-600 hover:bg-hover"
              onClick={() => void confirmLeave().then((ok) => ok && navigate(`/playground?model=${encodeURIComponent(entry.name)}`))}
            >
              {t("modelDetail.try")}
            </button>
          )}
          {canRequests && (
            <Link
              to={`/requests?model=${encodeURIComponent(entry.name)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("providerDetail.viewRequests")}
            </Link>
          )}
          {canAnalytics && (
            <Link
              to={`/performance?model=${encodeURIComponent(entry.name)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("providerDetail.viewPerformance")}
            </Link>
          )}
          {canEdit && raw && !editing && (
            <button
              className="text-xs text-accent hover:underline"
              disabled={!writable.ok}
              onClick={() => setEditing(true)}
            >
              {t("models.edit")}
            </button>
          )}
          {canEdit && (
            <button
              className="text-xs text-danger hover:underline"
              disabled={!writable.ok || remove.isPending}
              onClick={async () => {
                if ((await confirm({ title: t("models.confirmDelete", { name: entry.name }), confirmLabel: t("confirm.remove"), danger: true }))) {
                  remove.mutate(entry.kind);
                }
              }}
            >
              {t("models.delete")}
            </button>
          )}
        </div>
      </div>
      {entry.description && <p className="text-sm text-ink-70">{entry.description}</p>}
      {remove.isError && (
        <p role="alert" className="text-sm text-danger">
          {writeErrorMessage(remove.error, t, "models.deleteFailed")}
        </p>
      )}
      {canEdit && editing && raw && (
        <CatalogEntryForm
          kind={entry.kind}
          existing={raw}
          revision={revisionOf(entry.kind)}
          modelNames={modelNames}
          providerIds={(providers.data?.providers ?? []).map((p) => p.id)}
          canReload={canReload}
          canWrite={canEdit}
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
        <Kpi label={t("modelDetail.kpiTokens")} value={u ? num.format(u.tokens) : unknown} />
        <Kpi label={t("providerDetail.kpiCost")} value={u ? money(u.cost) : unknown} />
        <Kpi
          label={t("providerDetail.kpiP95")}
          value={perf.row ? ms(perf.row.p95_latency_ms) : canAnalytics ? "—" : unknown}
          delta={
            canAnalytics ? (
              <span className="text-slate-500">
                {t("modelDetail.errorRate", { rate: errorRate })}
              </span>
            ) : undefined
          }
        />
      </div>

      {entry.kind === "alias" ? (
        <Card>
          <h3 className="mb-2 text-sm font-semibold">{t("modelDetail.routing")}</h3>
          <AliasDetail entry={entry} byName={byName} health={health.data} />
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <h3 className="mb-2 text-sm font-semibold">{t("modelDetail.pricing")}</h3>
            <div className="text-sm">
              <Meta label={t("models.th.inputPer1M")}>{price(entry.input_price)}</Meta>
              <Meta label={t("models.th.outputPer1M")}>{price(entry.output_price)}</Meta>
              <Meta label={t("modelDetail.cachedInput")}>{price(entry.cached_input_price)}</Meta>
              <Meta label={t("modelDetail.cacheWrite")}>{price(entry.cache_write_price)}</Meta>
              <Meta label={t("modelDetail.reasoningOutput")}>
                {price(entry.reasoning_output_price)}
              </Meta>
              <Meta label={t("modelDetail.referenceInput")}>
                {price(entry.reference_input_price)}
              </Meta>
              <Meta label={t("modelDetail.referenceOutput")}>
                {price(entry.reference_output_price)}
              </Meta>
              <Meta label={t("modelDetail.cacheRatio")}>
                {entry.cache_ratio == null ? "—" : `${Math.round(entry.cache_ratio * 100)} %`}
              </Meta>
            </div>
          </Card>
          <Card>
            <h3 className="mb-2 text-sm font-semibold">{t("modelDetail.details")}</h3>
            <div className="text-sm">
              <Meta label={t("models.th.provider")}>
                {entry.provider && canProviders ? (
                  <Link
                    to={`/providers/${encodeURIComponent(entry.provider)}`}
                    className="text-accent hover:underline"
                  >
                    {entry.provider}
                  </Link>
                ) : (
                  (entry.provider ?? "—")
                )}
              </Meta>
              {upstreamModel && (
                <Meta label={t("providers.th.upstream")}>{upstreamModel}</Meta>
              )}
              <Meta label={t("providers.th.protocol")}>{entry.protocol ?? "—"}</Meta>
              <Meta label={t("models.th.context")}>
                {entry.context_length == null ? "—" : num.format(entry.context_length)}
              </Meta>
              <Meta label={t("models.th.maxOutput")}>
                {entry.max_output_tokens == null ? "—" : num.format(entry.max_output_tokens)}
              </Meta>
              <Meta label={t("models.th.capabilities")}>
                {entry.capabilities.length ? entry.capabilities.join(" · ") : "—"}
              </Meta>
              {canProviders && entry.provider && (
                <Meta label={t("models.th.health")}>
                  {health.data?.[entry.provider]?.status ?? "…"}
                </Meta>
              )}
            </div>
          </Card>
        </div>
      )}

      <Card>
        <h3 className="mb-2 text-sm font-semibold">{t("modelDetail.usedBy")}</h3>
        {usedBy.length === 0 ? (
          <p className="text-sm text-slate-500">{t("modelDetail.usedByNone")}</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {usedBy.map((a) => (
              <Link
                key={a.name}
                to={`/models/${encodeURIComponent(a.name)}`}
                className="rounded-sm bg-accent-100 px-2.5 py-[3px] text-[11px] text-accent-800 hover:underline"
              >
                {a.name}
              </Link>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
