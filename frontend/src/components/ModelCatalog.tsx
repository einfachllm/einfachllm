import { useMemo, useState } from "react";
import type { PublicModel } from "../api";
import { Input } from "./ui";
import { tokenCount } from "../lib/tokens";
import { useT } from "../lib/i18n";
import type { MessageKey } from "../locales/en";

// The login page's public catalog (`access.login.model_catalog`): what this
// gateway serves, before anyone signs in. The endpoint carries names and
// specifications only — no prices, providers or upstream names — so nothing
// here can show them either.

const REGION_STYLE: Record<string, string> = {
  eu: "bg-accent-100 text-accent-800",
  local: "bg-hover text-slate-700",
  other: "bg-amber-100 text-amber-700",
};
const REGION_LABEL: Record<string, MessageKey> = {
  eu: "models.badge.eu",
  local: "models.badge.local",
  other: "models.badge.nonEu",
};

function ModelCard({ model }: { model: PublicModel }) {
  const t = useT();
  return (
    <li className="flex flex-col gap-2 rounded-lg border border-slate-200 bg-white p-4">
      <div className="flex items-start justify-between gap-2">
        <code className="break-all font-mono text-sm font-semibold text-slate-900">{model.name}</code>
        <span
          className={`shrink-0 rounded px-2 py-0.5 text-xs font-medium ${REGION_STYLE[model.region] ?? REGION_STYLE.other}`}
        >
          {REGION_LABEL[model.region] ? t(REGION_LABEL[model.region]) : model.region}
        </span>
      </div>
      {model.description && <p className="text-sm text-slate-600">{model.description}</p>}
      <dl className="mt-auto flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
        <div className="flex gap-1">
          <dt>{t("login.catalog.kind")}</dt>
          <dd className="text-slate-700">
            {model.kind === "alias" ? t("login.catalog.alias") : t("login.catalog.model")}
          </dd>
        </div>
        {model.context_length != null && (
          <div className="flex gap-1">
            <dt>{t("login.catalog.context")}</dt>
            <dd className="tabular-nums text-slate-700">{tokenCount(model.context_length)}</dd>
          </div>
        )}
        {model.max_output_tokens != null && (
          <div className="flex gap-1">
            <dt>{t("login.catalog.maxOutput")}</dt>
            <dd className="tabular-nums text-slate-700">{tokenCount(model.max_output_tokens)}</dd>
          </div>
        )}
      </dl>
      {model.capabilities.length > 0 && (
        <ul className="flex flex-wrap gap-1" aria-label={t("login.catalog.capabilities")}>
          {model.capabilities.map((c) => (
            <li key={c} className="rounded border border-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
              {c}
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

/** The catalog itself; the login page owns the read, so that a failed one
 * can drop the whole catalog layout, not only this section. */
export function ModelCatalog({ models, loading }: { models: PublicModel[]; loading: boolean }) {
  const t = useT();
  const [query, setQuery] = useState("");
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return models;
    return models.filter((m) =>
      [m.name, m.description ?? "", ...m.capabilities].some((s) => s.toLowerCase().includes(q)),
    );
  }, [models, query]);

  const eu = models.filter((m) => m.region !== "other").length;
  const aliases = models.filter((m) => m.kind === "alias").length;
  const longest = Math.max(0, ...models.map((m) => m.context_length ?? 0));
  const stats: [string, string][] = [
    [String(models.length), t("login.catalog.statModels")],
    [String(eu), t("login.catalog.statEu")],
    ...(aliases > 0 ? [[String(aliases), t("login.catalog.statAliases")] as [string, string]] : []),
    ...(longest > 0 ? [[tokenCount(longest), t("login.catalog.statContext")] as [string, string]] : []),
  ];
  return (
    <section aria-labelledby="catalog-title" className="w-full">
      <h2 id="catalog-title" className="text-2xl font-semibold tracking-tight">
        {t("login.catalog.title")}
      </h2>
      <p className="mt-2 max-w-2xl text-sm text-slate-600">{t("login.catalog.intro")}</p>
      {loading ? (
        <p className="mt-3 text-sm text-slate-500">{t("common.loading")}</p>
      ) : (
        <p className="sr-only">{t("login.catalog.summary", { n: models.length, eu })}</p>
      )}
      {!loading && models.length > 0 && (
        <dl className="mt-4 flex flex-wrap gap-3">
          {stats.map(([value, label]) => (
            // dt before dd in the markup, the figure above its label on screen.
            <div key={label} className="flex flex-col-reverse rounded-lg border border-slate-200 bg-white px-4 py-2">
              <dt className="text-xs text-slate-500">{label}</dt>
              <dd className="text-xl font-semibold tabular-nums text-slate-900">{value}</dd>
            </div>
          ))}
        </dl>
      )}
      {models.length > 6 && (
        <Input
          className="mt-3 max-w-xs"
          type="search"
          placeholder={t("login.catalog.search")}
          aria-label={t("login.catalog.search")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      )}
      {!loading && shown.length === 0 && (
        <p className="mt-4 text-sm text-slate-500">
          {models.length === 0 ? t("login.catalog.empty") : t("login.catalog.noMatch")}
        </p>
      )}
      <ul className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {shown.map((m) => (
          <ModelCard key={m.name} model={m} />
        ))}
      </ul>
    </section>
  );
}
