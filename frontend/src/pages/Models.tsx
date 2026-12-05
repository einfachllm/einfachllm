import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { type ConfigItem, type HealthMap, type ModelCatalogEntry, api } from "../api";
import { DataTable, type Column } from "../components/DataTable";
import { Button, Card, CopyButton, Input, Kpi, Seg, Tag, Th, THead } from "../components/ui";
import { chipCls, QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { CatalogEntryForm } from "../components/ModelForms";
import { ChooseModels } from "../components/ChooseModels";
import { ms, useMoney } from "../lib/format";
import { useT, useTn, type MessageKey } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { USAGE_WINDOWS, useTopUsage, type UsageWindow } from "../lib/usage";
import { useUrlParam, useUrlText } from "../lib/urlState";

// The end-user model catalog: every requestable model/alias with region,
// prices, and context — OpenRouter-style discovery. Visible to every role with
// catalog:read (incl. members); data comes from the model entries in the
// config, never fetched at runtime. A row opens the entry's detail page (an
// alias's routing view: strategy, per-target weight, live provider health) and
// roles with config:write get guided add-model/add-alias forms.

export function curlFor(model: string): string {
  return (
    `curl ${window.location.origin}/v1/chat/completions \\\n` +
    `  -H "Authorization: Bearer $EINFACHLLM_API_KEY" \\\n` +
    `  -H 'content-type: application/json' \\\n` +
    `  -d '${JSON.stringify({ model, messages: [{ role: "user", content: "Hello" }] })}'`
  );
}

export function RegionBadge({ entry }: { entry: ModelCatalogEntry }) {
  const t = useT();
  if (entry.kind === "alias") {
    const label = entry.allow_non_eu ? t("models.badge.alias") : t("models.badge.aliasEuOnly");
    // Press register (no off-palette blues/indigos — they ignore the themes):
    // alias = magenta family, EU = cyan, local = quiet ink, non-EU = process
    // yellow.
    return (
      <span className="whitespace-nowrap rounded bg-accent2-100 px-2 py-0.5 text-xs font-medium text-accent2-800">
        {label}
      </span>
    );
  }
  const styles: Record<string, string> = {
    eu: "bg-accent-100 text-accent-800",
    local: "bg-hover text-slate-700",
    other: "bg-amber-100 text-amber-700",
  };
  const label: Record<string, MessageKey> = {
    eu: "models.badge.eu",
    local: "models.badge.local",
    other: "models.badge.nonEu",
  };
  const r = entry.region ?? "other";
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${styles[r] ?? styles.other}`}>
      {label[r] ? t(label[r]) : r}
    </span>
  );
}

// The flat-rate marker: a model covered by a subscription bills 0 per token,
// which would otherwise read as "free/unpriced". The badge says why it is 0.
export function SubscriptionBadge({ entry }: { entry: ModelCatalogEntry }) {
  const t = useT();
  if (!entry.subscription) return null;
  return (
    <span
      className="whitespace-nowrap rounded bg-accent2-100 px-2 py-0.5 text-xs font-medium text-accent2-800"
      title={t("models.badge.subscriptionHint")}
    >
      {t("models.badge.subscription")}
    </span>
  );
}

// Routing strategies → message keys, translated at render (hooks stay inside
// components).
export const ROUTING_KEYS: Record<string, MessageKey> = {
  round_robin: "models.routing.roundRobin",
  priority: "models.routing.priority",
  weighted: "models.routing.weighted",
};

export function ModelHealthBadge({ health }: { health?: HealthMap[string] }) {
  const t = useT();
  if (!health) return <span className="text-xs text-slate-400">—</span>;
  const styles: Record<string, string> = {
    ok: "bg-green-100 text-green-700",
    auth_error: "bg-amber-100 text-amber-700",
    error: "bg-red-100 text-red-700",
    unreachable: "bg-red-100 text-red-700",
    not_probeable: "bg-slate-100 text-slate-500",
  };
  const label = health.status === "ok" && health.latency_ms != null
    ? `ok · ${health.latency_ms} ms`
    : health.status.replace("_", " ");
  return (
    <span
      className={`rounded px-2 py-0.5 text-xs font-medium ${styles[health.status]}`}
      title={t(`providers.health.${health.status}`)}
    >
      {label}
    </span>
  );
}

// An alias's routing view (on its detail page): strategy + policy flags, then one
// row per target with weight, region, provider, and live health.
export function AliasDetail({
  entry,
  byName,
  health,
}: {
  entry: ModelCatalogEntry;
  byName: Map<string, ModelCatalogEntry>;
  health?: HealthMap;
}) {
  const t = useT();
  const flags = [
    entry.fallback ? t("models.flag.fallback") : null,
    entry.local_first ? t("models.flag.localFirst") : null,
    entry.allow_non_eu ? t("models.flag.nonEuAllowed") : t("models.flag.euOnly"),
  ].filter(Boolean);
  const totalWeight = entry.targets.reduce((s, t) => s + t.weight, 0);
  const routingKey = ROUTING_KEYS[entry.routing ?? ""];
  return (
    <div className="rounded-md bg-slate-50 p-3">
      <div className="mb-2 flex items-center gap-2 text-xs text-slate-500">
        <Tag color={entry.routing === "weighted" ? "accent" : "neutral"}>
          {routingKey ? t(routingKey) : entry.routing}
        </Tag>
        <span>{flags.join(" · ")}</span>
      </div>
      <table className="w-full text-xs">
        <THead>
          <Th>#</Th>
          <Th>{t("models.th.target")}</Th>
          {entry.routing === "weighted" && <Th>{t("models.th.weight")}</Th>}
          <Th>{t("models.th.region")}</Th>
          <Th>{t("models.th.provider")}</Th>
          <Th>{t("models.th.health")}</Th>
        </THead>
        <tbody>
          {entry.targets.map((t, i) => {
            const target = byName.get(t.model);
            const providerId = target?.provider ?? null;
            return (
              <tr key={t.model + i} className="border-b border-line-soft">
                <td className="py-1 text-slate-400">{i + 1}</td>
                <td className="py-1 font-medium">
                  <Link to={`/models/${encodeURIComponent(t.model)}`} className="hover:underline">
                    {t.model}
                  </Link>
                </td>
                {entry.routing === "weighted" && (
                  <td className="py-1 tabular-nums">
                    {t.weight}
                    <span className="ml-1 text-slate-400">
                      ({totalWeight > 0 ? Math.round((t.weight / totalWeight) * 100) : 0}%)
                    </span>
                  </td>
                )}
                <td className="py-1">{target ? <RegionBadge entry={target} /> : "—"}</td>
                <td className="py-1 text-slate-500">{providerId ?? "—"}</td>
                <td className="py-1">
                  {health && providerId ? (
                    <ModelHealthBadge health={health[providerId]} />
                  ) : (
                    <span className="text-slate-400">—</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

interface ModelRow {
  e: ModelCatalogEntry;
  requests: number | null;
  tokens: number | null;
  cost: number | null;
  avgLatency: number | null;
}

// Region sorts EU, local, then non-EU; aliases last.
const REGION_RANK: Record<string, number> = { eu: 0, local: 1, other: 2 };

function modelColumns(
  t: ReturnType<typeof useT>,
  money: (n: number | null) => string,
  withUsage: boolean,
): Column<ModelRow>[] {
  const columns: (Column<ModelRow> | false)[] = [
    {
      id: "name",
      label: "models.th.model",
      value: ({ e }) => e.name.toLowerCase(),
      cell: ({ e }) => (
        <span className="inline-flex items-center gap-2">
          {e.name}
          <SubscriptionBadge entry={e} />
        </span>
      ),
      csv: ({ e }) => [e.name],
      sub: ({ e }) => (
        <>
          {e.kind === "alias" && (
            <span className="ml-2 text-xs text-slate-400">
              → {e.targets.map((x) => x.model).join(" → ")}
            </span>
          )}
          {e.kind === "alias" && e.routing && e.routing !== "round_robin" && (
            <span className="ml-2">
              <Tag color={e.routing === "weighted" ? "accent" : "accent2"}>
                {ROUTING_KEYS[e.routing] ? t(ROUTING_KEYS[e.routing]) : e.routing}
              </Tag>
            </span>
          )}
          {e.description && <div className="text-xs text-ink-70">{e.description}</div>}
        </>
      ),
    },
    {
      id: "kind",
      label: "models.th.kind",
      value: ({ e }) => e.kind,
      cell: ({ e }) => t(e.kind === "alias" ? "models.kind.alias" : "models.kind.model"),
    },
    {
      id: "region",
      label: "models.th.region",
      value: ({ e }) => (e.kind === "alias" ? 3 : (REGION_RANK[e.region ?? "other"] ?? 2)),
      cell: ({ e }) => <RegionBadge entry={e} />,
      csv: ({ e }) => [e.kind === "alias" ? "alias" : (e.region ?? "")],
    },
    {
      id: "provider",
      label: "models.th.provider",
      value: ({ e }) => e.provider,
      cell: ({ e }) => <span className="text-slate-500">{e.provider ?? "—"}</span>,
    },
    {
      id: "input",
      label: "models.th.inputPer1M",
      right: true,
      value: ({ e }) => e.input_price,
      cell: ({ e }) => (e.input_price != null ? money(e.input_price) : "—"),
      csv: ({ e }) => [e.input_price == null ? "" : String(e.input_price)],
    },
    {
      id: "output",
      label: "models.th.outputPer1M",
      right: true,
      value: ({ e }) => e.output_price,
      cell: ({ e }) => (e.output_price != null ? money(e.output_price) : "—"),
      csv: ({ e }) => [e.output_price == null ? "" : String(e.output_price)],
    },
    {
      id: "context",
      label: "models.th.context",
      right: true,
      value: ({ e }) => e.context_length,
    },
    {
      id: "max_output",
      label: "models.th.maxOutput",
      right: true,
      value: ({ e }) => e.max_output_tokens,
    },
    {
      id: "capabilities",
      label: "models.th.capabilities",
      value: ({ e }) => (e.capabilities.length ? e.capabilities.join(" · ") : null),
      cell: ({ e }) => <span className="text-xs text-slate-500">{e.capabilities.join(" · ") || "—"}</span>,
    },
    withUsage && { id: "requests", label: "models.th.requests", right: true, value: (r) => r.requests },
    withUsage && { id: "tokens", label: "models.th.tokens", right: true, value: (r) => r.tokens },
    withUsage && {
      id: "cost",
      label: "models.th.cost",
      right: true,
      value: (r) => r.cost,
      cell: (r) => (r.cost == null ? "—" : money(r.cost)),
      csv: (r) => [r.cost == null ? "" : String(r.cost)],
    },
    withUsage && {
      id: "latency",
      label: "models.th.avgLatency",
      right: true,
      value: (r) => (r.requests ? r.avgLatency : null),
      cell: (r) => (r.requests ? ms(r.avgLatency) : "—"),
    },
  ];
  return columns.filter((c): c is Column<ModelRow> => c !== false);
}

const DEFAULT_COLUMNS = ["name", "region", "provider", "input", "output", "context", "requests", "cost"];

// Model types map to the catalog's `capabilities` (core's CAPABILITIES). A
// capability signal is used when present; untagged models count as text
// generation — the default a chat completion request targets. Aliases inherit
// the type of the models they route to, so a type filter shows an alias when
// any of its targets matches.
type ModelType = "text" | "embeddings" | "image" | "audio" | "video" | "utility";

const MODEL_TYPES: ModelType[] = ["text", "embeddings", "image", "audio", "video", "utility"];

const TYPE_CAPABILITIES: Record<ModelType, string[]> = {
  text: [], // the fallback type, matched when no other type capability applies
  embeddings: ["embeddings"],
  image: ["images"], // `vision` is an input modality, not image generation
  audio: ["audio", "transcriptions"],
  video: [], // no dedicated capability; matched by name hint only
  utility: ["rerank", "tools", "json_schema", "reasoning", "responses", "cost", "latency"],
};

function modelTypes(e: ModelCatalogEntry, byName: Map<string, ModelCatalogEntry>): ModelType[] {
  if (e.kind === "alias") {
    const types = new Set<ModelType>();
    for (const target of e.targets) {
      const t = byName.get(target.model);
      if (t) for (const type of modelTypes(t, byName)) types.add(type);
    }
    return [...types];
  }
  const caps = new Set(e.capabilities.map((c) => c.toLowerCase()));
  const types = MODEL_TYPES.filter((type) =>
    type !== "text" && type !== "video" && TYPE_CAPABILITIES[type].some((c) => caps.has(c)),
  );
  if (/\bvideo\b/i.test(e.name)) types.push("video");
  return types.length ? types : ["text"];
}

// Quick filters. "Unused" needs a known zero from the usage ranking: a model
// whose usage is unknown (no analytics, or beyond the ranking) is not listed.
const QUICK_FILTERS = {
  all: () => true,
  models: ({ e }: ModelRow) => e.kind === "model",
  aliases: ({ e }: ModelRow) => e.kind === "alias",
  unused: ({ requests }: ModelRow) => requests === 0,
};
type QuickFilter = keyof typeof QUICK_FILTERS;

export function Models() {
  const t = useT();
  const tn = useTn();
  const money = useMoney();
  const navigate = useNavigate();
  const catalog = useQuery({ queryKey: ["model-catalog"], queryFn: api.modelCatalog });
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canProviders = "providers:read" in perms;
  const canEdit = "config:write" in perms;
  const canTry = "playground:use" in perms;
  const canReload = "reload:write" in perms;
  const canAnalytics = "analytics:read" in perms;
  const providers = useQuery({
    queryKey: ["providers"],
    queryFn: api.providers,
    enabled: canProviders && canEdit,
  });
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  // Without analytics there is no usage to call a model unused by.
  const filters: Partial<typeof QUICK_FILTERS> & Pick<typeof QUICK_FILTERS, "all"> = canAnalytics
    ? QUICK_FILTERS
    : { all: QUICK_FILTERS.all, models: QUICK_FILTERS.models, aliases: QUICK_FILTERS.aliases };
  const [view, setView] = useQuickFilter(filters as Record<QuickFilter, (row: ModelRow) => boolean>);
  const [type, setType] = useUrlParam<ModelType | "all">("type", "all", {
    allowed: ["all", ...MODEL_TYPES],
  });
  const [usageWindow, setUsageWindow] = useUrlParam<UsageWindow>("window", "30d", {
    allowed: USAGE_WINDOWS,
  });
  const usage = useTopUsage("models", usageWindow, canAnalytics);
  // { kind, entry } — entry null means adding, otherwise editing that one.
  const [form, setForm] = useState<{
    kind: "model" | "alias";
    entry: ConfigItem | null;
  } | null>(null);
  const [choose, setChoose] = useState(false);
  const qc = useQueryClient();
  const { rawByName, revisionOf, writable } = useRawCatalog(canEdit);

  const remove = useMutation({
    mutationFn: async (target: { kind: "model" | "alias"; name: string }) => {
      const section = target.kind === "model" ? "models" : "aliases";
      await api.deleteConfigItem(section, target.name, revisionOf(target.kind));
      await publish(canReload);
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["model-catalog"] });
      qc.invalidateQueries({ queryKey: ["config-items"] });
    },
  });

  const q = filter.toLowerCase();
  const entries = (catalog.data ?? []).filter(
    (e) => e.name.toLowerCase().includes(q) || (e.provider ?? "").toLowerCase().includes(q),
  );
  const matching: ModelRow[] = entries.map((e) => {
    const u = usage.get(e.name);
    return {
      e,
      requests: u ? u.requests : null,
      tokens: u ? u.tokens : null,
      cost: u ? u.cost : null,
      avgLatency: u ? u.avg_latency_ms : null,
    };
  });
  const byName = new Map((catalog.data ?? []).map((e) => [e.name, e]));
  const typed = type === "all"
    ? matching
    : matching.filter(({ e }) => modelTypes(e, byName).includes(type));
  const rows = typed.filter(QUICK_FILTERS[view]);
  const all = catalog.data ?? [];
  const modelCount = all.filter((e) => e.kind === "model").length;
  // Cost over the rows the ranking knows; unknown rows add nothing.
  const windowCost = canAnalytics
    ? all.reduce((sum, e) => sum + (usage.get(e.name)?.cost ?? 0), 0)
    : null;

  const modelNames = (catalog.data ?? []).filter((e) => e.kind === "model").map((e) => e.name);

  return (
    <div className="space-y-4">
      {form && (
        <CatalogEntryForm
          key={`${form.kind}:${String(form.entry?.name ?? "")}`}
          kind={form.kind}
          existing={form.entry}
          revision={revisionOf(form.kind)}
          modelNames={modelNames}
          providerIds={(providers.data?.providers ?? []).map((p) => p.id)}
          canReload={canReload}
          canWrite={canEdit}
          onClose={() => setForm(null)}
        />
      )}
      {choose && (
        <ChooseModels
          providerIds={(providers.data?.providers ?? []).map((p) => p.id)}
          existingNames={modelNames}
          revision={revisionOf("model")}
          canReload={canReload}
          onClose={() => setChoose(false)}
        />
      )}
      {canEdit && <ConfigWriteNotice reason={writable.reason} />}
      {remove.isError && (
        <p className="text-sm text-red-600">
          {writeErrorMessage(remove.error, t, "models.deleteFailed")}
        </p>
      )}
      {catalog.isSuccess && all.length > 0 && (
        <div className={"grid gap-4 " + (windowCost != null ? "sm:grid-cols-3" : "sm:grid-cols-2")}>
          <Kpi
            label={t("models.kpi.catalog")}
            value={`${tn("models.kpi.modelCount", modelCount)} · ${tn("models.kpi.aliasCount", all.length - modelCount)}`}
          />
          {windowCost != null && (
            <Kpi label={t("models.kpi.cost", { window: usageWindow })} value={money(windowCost)} />
          )}
        </div>
      )}
      <Card>
        <p className="mb-3 text-xs text-slate-500">{t("models.intro")}</p>
        <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label={t("models.typeFilter")}>
          {(["all", ...MODEL_TYPES] as const).map((key) => (
            <button
              key={key}
              type="button"
              aria-pressed={type === key}
              className={chipCls(type === key)}
              onClick={() => setType(key)}
            >
              {t(`models.type.${key}`, {
                n: key === "all"
                  ? matching.length
                  : matching.filter(({ e }) => modelTypes(e, byName).includes(key)).length,
              })}
            </button>
          ))}
        </div>
        <QuickFilters
          label={t("models.quickFilter")}
          filters={filters as Record<QuickFilter, (row: ModelRow) => boolean>}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`models.quick.${key}`, { n })}
        />
        <DataTable
          table="models"
          columns={modelColumns(t, money, canAnalytics)}
          defaultColumns={DEFAULT_COLUMNS}
          rows={rows}
          rowKey={({ e }) => e.name}
          href={({ e }) => `/models/${encodeURIComponent(e.name)}`}
          rowTitle={({ e }) => t("models.openTitle", { name: e.name })}
          total={catalog.data?.length}
          title={<h2 className="text-sm font-semibold">{t("models.title")}</h2>}
          toolbar={
            <>
              {canEdit && (
                <>
                  <Button
                    className="px-3 py-1 text-xs"
                    onClick={() => setForm({ kind: "model", entry: null })}
                  >
                    {t("models.addModel")}
                  </Button>
                  <button
                    type="button"
                    className="rounded-md border border-line px-3 py-1 text-xs text-slate-700 hover:border-line-strong"
                    onClick={() => setForm({ kind: "alias", entry: null })}
                  >
                    {t("models.addAlias")}
                  </button>
                  <button
                    type="button"
                    className="rounded-md border border-line px-3 py-1 text-xs text-slate-700 hover:border-line-strong"
                    onClick={() => setChoose(true)}
                  >
                    {t("chooseModels.button")}
                  </button>
                </>
              )}
              {canAnalytics && (
                <Seg
                  options={USAGE_WINDOWS.map((w) => ({ id: w, label: w }))}
                  value={usageWindow}
                  onChange={setUsageWindow}
                />
              )}
              <div className="w-56">
                <Input
                  placeholder={t("models.filterPlaceholder")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
            </>
          }
          actions={({ e }) => (
            <>
              <CopyButton text={curlFor(e.name)} label="curl" />
              {canTry && (
                <button
                  type="button"
                  className="ml-2 rounded-sm border border-line px-2 py-0.5 text-xs text-slate-600 hover:bg-hover"
                  onClick={() => navigate(`/playground?model=${encodeURIComponent(e.name)}`)}
                >
                  {t("models.try")}
                </button>
              )}
              {canEdit && (
                <>
                  <button
                    type="button"
                    className="ml-3 text-xs text-accent hover:underline"
                    onClick={() => setForm({ kind: e.kind, entry: rawByName(e.kind, e.name) })}
                    disabled={!writable.ok || rawByName(e.kind, e.name) === null}
                  >
                    {t("models.edit")}
                  </button>
                  <button
                    type="button"
                    className="ml-3 text-xs text-red-600 hover:underline"
                    onClick={() => {
                      if (window.confirm(t("models.confirmDelete", { name: e.name }))) {
                        remove.mutate({ kind: e.kind, name: e.name });
                      }
                    }}
                    disabled={!writable.ok || remove.isPending}
                  >
                    {t("models.delete")}
                  </button>
                </>
              )}
            </>
          )}
          empty={
            catalog.isLoading ? (
              <p className="text-sm text-slate-500">{t("common.loading")}</p>
            ) : (
              <p className="text-sm text-slate-500">
                {catalog.data?.length ? t("models.noMatch") : t("models.none")}
              </p>
            )
          }
        />
        {canAnalytics && (
          <p className="mt-2 text-xs text-slate-500">
            {t("models.usageNote", { window: usageWindow })}
          </p>
        )}
        {catalog.isError && (
          <p role="alert" className="text-sm text-red-600">{catalog.error.message}</p>
        )}
      </Card>
    </div>
  );
}

/** The raw model and alias entries an edit form prefills from: the catalog
 *  view is derived and resolved, so it cannot round-trip what is written. */
export function useRawCatalog(canEdit: boolean) {
  const rawModels = useQuery({
    queryKey: ["config-items", "models"],
    queryFn: () => api.configItems("models"),
    enabled: canEdit,
  });
  const rawAliases = useQuery({
    queryKey: ["config-items", "aliases"],
    queryFn: () => api.configItems("aliases"),
    enabled: canEdit,
  });
  const source = (kind: "model" | "alias") => (kind === "model" ? rawModels.data : rawAliases.data);
  return {
    rawByName: (kind: "model" | "alias", name: string): ConfigItem | null =>
      (source(kind)?.items ?? []).find((item) => item.name === name) ?? null,
    revisionOf: (kind: "model" | "alias") => source(kind)?.revision,
    writable: { ok: rawModels.data?.writable !== false, reason: rawModels.data?.reason },
  };
}
