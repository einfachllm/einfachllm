import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ConfigItem, type HealthStatus, type Provider } from "../api";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { DataTable, type Column } from "../components/DataTable";
import { ProviderForm } from "../components/ProviderForm";
import { Button, Card, Empty, Input, Kpi, Seg } from "../components/ui";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { ms, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { isStoredReference } from "../lib/secretStorage";
import { USAGE_WINDOWS, useTopUsage, type UsageWindow } from "../lib/usage";
import { useUrlParam, useUrlText } from "../lib/urlState";
import { normalizeRegion } from "../lib/regions";
import { RegionBadge } from "../components/RegionPicker";

const STATUS_STYLES: Record<HealthStatus, string> = {
  ok: "bg-green-100 text-green-700",
  auth_error: "bg-amber-100 text-amber-700",
  error: "bg-red-100 text-red-700",
  unreachable: "bg-slate-200 text-slate-700",
  not_probeable: "bg-slate-100 text-slate-500",
};

export function HealthBadge({ status, latency }: { status?: HealthStatus; latency?: number }) {
  const t = useT();
  if (!status) return <span className="text-slate-400">…</span>;
  return (
    <span
      className={"rounded px-2 py-0.5 text-xs font-medium " + STATUS_STYLES[status]}
      title={t(`providers.health.${status}`)}
    >
      {status}
      {latency != null ? ` · ${latency}ms` : ""}
    </span>
  );
}

export type KeySource = "encrypted" | "local" | "reference" | "entra" | "set" | "none";

/** Where a provider's credential comes from. The raw entry (config:write) tells
 * a stored key from a reference; without it only "set or not" is known. */
export function keySource(provider: Provider, raw: ConfigItem | undefined): KeySource {
  const value = raw?.api_key;
  if (raw) {
    // An Azure service principal stands in for the key.
    if (raw.azure_client_id) return "entra";
    if (typeof value !== "string" || value === "") return "none";
    if (isStoredReference(value)) return value.startsWith("${enc:") ? "encrypted" : "local";
    return "reference";
  }
  return provider.has_api_key ? "set" : "none";
}

export function KeySourceLabel({ source }: { source: KeySource }) {
  const t = useT();
  if (source === "none") return <span className="text-slate-400">{t("providers.key.none")}</span>;
  return <span>{t(`providers.key.${source}`)}</span>;
}

interface ProviderRow {
  p: Provider;
  models: number;
  key: KeySource;
  status: HealthStatus | undefined;
  latency: number | undefined;
  requests: number | null;
  cost: number | null;
  avgLatency: number | null;
}

// Health sorts worst first on a descending sort.
const HEALTH_RANK: Record<HealthStatus, number> = {
  ok: 0,
  not_probeable: 1,
  auth_error: 2,
  error: 3,
  unreachable: 4,
};

// Quick filters. "Needs attention" is any probe that answered with a fault;
// a provider that cannot be probed at all is not a fault.
const PROBLEM: HealthStatus[] = ["auth_error", "error", "unreachable"];
const QUICK_FILTERS = {
  all: () => true,
  problems: ({ status }: ProviderRow) => !!status && PROBLEM.includes(status),
  local: ({ p }: ProviderRow) => normalizeRegion(p.region) === "local",
  eu: ({ p }: ProviderRow) => normalizeRegion(p.region) === "eu",
  elsewhere: ({ p }: ProviderRow) => !["local", "eu", "unassigned"].includes(normalizeRegion(p.region)),
  unassigned: ({ p }: ProviderRow) => normalizeRegion(p.region) === "unassigned",
};

function providerColumns(
  t: ReturnType<typeof useT>,
  money: (n: number | null) => string,
  withUsage: boolean,
): Column<ProviderRow>[] {
  const columns: (Column<ProviderRow> | false)[] = [
    { id: "id", label: "providers.th.id", value: ({ p }) => p.id },
    { id: "type", label: "providers.th.type", value: ({ p }) => p.type },
    {
      id: "region",
      label: "providers.th.region",
      value: ({ p }) => normalizeRegion(p.region),
      cell: ({ p }) => <RegionBadge region={p.region} />,
    },
    { id: "protocol", label: "providers.th.protocol", value: ({ p }) => p.protocol },
    {
      id: "base_url",
      label: "providers.th.baseUrl",
      value: ({ p }) => p.base_url,
      cell: ({ p }) => <span className="text-slate-500">{p.base_url}</span>,
    },
    {
      id: "key",
      label: "providers.th.key",
      value: (r) => r.key,
      cell: (r) => <KeySourceLabel source={r.key} />,
      csv: (r) => [r.key === "none" ? "" : t(`providers.key.${r.key}`)],
    },
    {
      id: "health",
      label: "providers.th.health",
      value: (r) => (r.status ? HEALTH_RANK[r.status] : null),
      cell: (r) => <HealthBadge status={r.status} latency={r.latency} />,
      csv: (r) => [r.status ?? ""],
    },
    { id: "models", label: "providers.th.models", right: true, value: (r) => r.models },
    withUsage && {
      id: "requests",
      label: "providers.th.requests",
      right: true,
      value: (r) => r.requests,
    },
    withUsage && {
      id: "cost",
      label: "providers.th.cost",
      right: true,
      value: (r) => r.cost,
      cell: (r) => (r.cost == null ? "—" : money(r.cost)),
      csv: (r) => [r.cost == null ? "" : String(r.cost)],
    },
    withUsage && {
      id: "latency",
      label: "providers.th.avgLatency",
      right: true,
      value: (r) => (r.requests ? r.avgLatency : null),
      cell: (r) => (r.requests ? ms(r.avgLatency) : "—"),
    },
    {
      id: "max_concurrency",
      label: "providers.th.maxConcurrency",
      right: true,
      value: ({ p }) => p.max_concurrency,
    },
  ];
  return columns.filter((c): c is Column<ProviderRow> => c !== false);
}

const DEFAULT_COLUMNS = [
  "id",
  "region",
  "protocol",
  "base_url",
  "key",
  "health",
  "models",
  "requests",
  "cost",
];

export function Providers() {
  const t = useT();
  const tn = useTn();
  const qc = useQueryClient();
  const money = useMoney();
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [view, setView] = useQuickFilter(QUICK_FILTERS);
  const [usageWindow, setUsageWindow] = useUrlParam<UsageWindow>("window", "30d", {
    allowed: USAGE_WINDOWS,
  });
  // undefined = closed, null = adding, an entry = editing that one.
  const [editing, setEditing] = useState<ConfigItem | null | undefined>(undefined);
  const providers = useQuery({ queryKey: ["providers"], queryFn: api.providers });
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canEdit = "config:write" in perms;
  const canReload = "reload:write" in perms;
  const canAnalytics = "analytics:read" in perms;
  // The raw entries carry the unresolved reference an edit form has to
  // round-trip; GET /admin/api/providers reports only has_api_key.
  const entries = useQuery({
    queryKey: ["config-items", "providers"],
    queryFn: () => api.configItems("providers"),
    enabled: canEdit,
  });
  const byId = new Map((entries.data?.items ?? []).map((e) => [String(e.id), e]));
  const health = useQuery({
    queryKey: ["providers-health"],
    queryFn: api.providersHealth,
    refetchInterval: 15_000,
  });
  const usage = useTopUsage("providers", usageWindow, canAnalytics);
  const catalog = useQuery({ queryKey: ["catalog"], queryFn: api.catalog });

  const remove = useMutation({
    mutationFn: async (id: string) => {
      await api.deleteConfigItem("providers", id, entries.data?.revision);
      await publish(canReload);
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["providers"] });
      qc.invalidateQueries({ queryKey: ["config-items", "providers"] });
    },
  });

  const modelCount = new Map<string, number>();
  for (const m of providers.data?.models ?? []) {
    modelCount.set(m.provider, (modelCount.get(m.provider) ?? 0) + 1);
  }
  const q = filter.toLowerCase();
  const all = providers.data?.providers ?? [];
  const matching: ProviderRow[] = all
    .filter(
      (p) =>
        p.id.toLowerCase().includes(q) ||
        p.base_url.toLowerCase().includes(q) ||
        p.region.toLowerCase().includes(q),
    )
    .map((p) => {
      const u = usage.get(p.id);
      return {
        p,
        models: modelCount.get(p.id) ?? 0,
        key: keySource(p, canEdit ? byId.get(p.id) : undefined),
        status: health.data?.[p.id]?.status,
        latency: health.data?.[p.id]?.latency_ms,
        requests: u ? u.requests : null,
        cost: u ? u.cost : null,
        avgLatency: u ? u.avg_latency_ms : null,
      };
    });
  const rows = matching.filter(QUICK_FILTERS[view]);
  const probed = all.filter((p) => health.data?.[p.id]?.status);
  const healthy = probed.filter((p) => health.data?.[p.id]?.status === "ok").length;
  const problems = probed.filter((p) => PROBLEM.includes(health.data![p.id].status)).length;
  const windowCost = canAnalytics
    ? all.reduce((sum, p) => sum + (usage.get(p.id)?.cost ?? 0), 0)
    : null;

  return (
    <div className="space-y-6">
      {canEdit && editing !== undefined && (
        <ProviderForm
          existing={editing}
          revision={entries.data?.revision}
          canReload={canReload}
          onClose={() => setEditing(undefined)}
        />
      )}

      {providers.isSuccess && all.length > 0 && (
        <div className={"grid gap-4 " + (windowCost != null ? "sm:grid-cols-3" : "sm:grid-cols-2")}>
          <Kpi
            label={t("providers.kpi.providers")}
            value={t("providers.kpi.regions", {
              regions: new Set(all.map((p) => normalizeRegion(p.region)).filter((r) => r !== "unassigned")).size,
              unassigned: all.filter((p) => normalizeRegion(p.region) === "unassigned").length,
            })}
          />
          <Kpi
            label={t("providers.kpi.health")}
            value={
              health.data
                ? problems > 0
                  ? tn("providers.kpi.problems", problems)
                  : t("providers.kpi.healthy", { ok: healthy, total: probed.length })
                : "—"
            }
          />
          {windowCost != null && (
            <Kpi label={t("providers.kpi.cost", { window: usageWindow })} value={money(windowCost)} />
          )}
        </div>
      )}

      <Card>
        {canEdit && <ConfigWriteNotice reason={entries.data?.reason} />}
        {remove.isError && (
          <p className="mb-2 text-sm text-red-600">
            {writeErrorMessage(remove.error, t, "providers.deleteFailed")}
          </p>
        )}
        <QuickFilters
          label={t("providers.quickFilter")}
          filters={QUICK_FILTERS}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`providers.quick.${key}`, { n })}
        />
        <DataTable
          table="providers"
          columns={providerColumns(t, money, canAnalytics)}
          defaultColumns={DEFAULT_COLUMNS}
          rows={rows}
          rowKey={({ p }) => p.id}
          href={({ p }) => `/providers/${encodeURIComponent(p.id)}`}
          rowTitle={({ p }) => t("providers.openTitle", { id: p.id })}
          total={providers.data ? all.length : undefined}
          title={<h2 className="text-sm font-semibold">{t("providers.title")}</h2>}
          toolbar={
            <>
              {canEdit && entries.data?.writable !== false && (
                <Button className="px-3 py-1 text-xs" onClick={() => setEditing(null)}>
                  {t("providers.add")}
                </Button>
              )}
              {canAnalytics && (
                <Seg
                  options={USAGE_WINDOWS.map((w) => ({ id: w, label: w }))}
                  value={usageWindow}
                  onChange={setUsageWindow}
                />
              )}
              <div className="w-48">
                <Input
                  placeholder={t("providers.filterPlaceholder")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
            </>
          }
          actions={
            canEdit
              ? ({ p }) => (
                  <>
                    <button
                      type="button"
                      className="text-xs text-accent hover:underline"
                      onClick={() => setEditing(byId.get(p.id) ?? null)}
                      disabled={!byId.has(p.id)}
                    >
                      {t("providers.edit")}
                    </button>
                    <button
                      type="button"
                      className="ml-3 text-xs text-red-600 hover:underline"
                      onClick={() => {
                        if (window.confirm(t("providers.confirmDelete", { id: p.id }))) {
                          remove.mutate(p.id);
                        }
                      }}
                      disabled={remove.isPending}
                    >
                      {t("providers.delete")}
                    </button>
                  </>
                )
              : undefined
          }
          empty={
            providers.isLoading ? (
              <p className="text-sm text-slate-500">{t("common.loading")}</p>
            ) : (
              <Empty title={filter ? t("ui.emptyFiltered") : t("ui.empty")} />
            )
          }
        />
        {canAnalytics && (
          <p className="mt-2 text-xs text-slate-500">
            {t("providers.usageNote", { window: usageWindow })}
            {usage.isError && ` ${t("providers.usageUnavailable")}`}
          </p>
        )}
        {providers.isError && (
          <p role="alert" className="text-sm text-red-600">{providers.error.message}</p>
        )}
      </Card>

      <Card>
        <h2 className="mb-1 text-sm font-semibold">{t("providers.catalogTitle")}</h2>
        <p className="mb-3 text-xs text-slate-500">{t("providers.catalogNote")}</p>
        <div className="grid gap-3 md:grid-cols-2">
          {(catalog.data ?? []).map((c) => (
            <div key={c.id} className="min-w-0 rounded-md border border-line p-3">
              <div className="flex items-baseline justify-between">
                <span className="font-medium">{c.name}</span>
                <span className="text-xs text-slate-500">{c.country}</span>
              </div>
              <p className="mt-1 text-xs text-slate-500">{c.note}</p>
              <pre className="mt-2 overflow-x-auto rounded bg-slate-50 p-2 text-xs">
                {c.snippet}
              </pre>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

