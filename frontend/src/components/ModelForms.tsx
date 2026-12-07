import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type ConfigItem } from "../api";
import { Button, Field, Input, Select, Tag } from "./ui";
import { useT } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { BudgetPicker, LimitPicker } from "./PolicyPickers";

// Add or edit one routing.models / routing.aliases entry.
//
// This used to build a YAML block in the browser and PUT the whole file back.
// The server now takes the entry as JSON and splices it in, which is what makes
// editing and deleting possible at all: appending after a section header is easy
// in a string, finding an existing entry's exact line range is not — and that
// logic belongs where there are tests, not in untested TypeScript that rewrites
// the user's config file.

export type Routing = "round_robin" | "priority" | "weighted" | "least_busy" | "cost" | "latency";

const ROUTINGS: Routing[] = [
  "round_robin",
  "priority",
  "weighted",
  "least_busy",
  "cost",
  "latency",
];
// The schema's `CAPABILITIES` (core/src/config/schema.rs), same order.
const CAPABILITIES = [
  "tools",
  "vision",
  "json_schema",
  "reasoning",
  "audio",
  "embeddings",
  "rerank",
  "transcriptions",
  "images",
  "responses",
] as const;

interface Target {
  model: string;
  weight: string;
}

function str(item: ConfigItem | null, key: string): string {
  const raw = item?.[key];
  return raw == null ? "" : String(raw);
}

/** Targets are stored either as plain names or as {model, weight} mappings. */
function targetsFrom(item: ConfigItem | null): Target[] {
  const raw = item?.targets;
  if (!Array.isArray(raw) || raw.length === 0) return [{ model: "", weight: "1" }];
  return raw.map((entry) =>
    typeof entry === "string"
      ? { model: entry, weight: "1" }
      : {
          model: String((entry as Record<string, unknown>).model ?? ""),
          weight: String((entry as Record<string, unknown>).weight ?? 1),
        },
  );
}

function policyFlag(item: ConfigItem | null, key: string): boolean {
  const policy = item?.policy;
  return typeof policy === "object" && policy !== null
    ? Boolean((policy as Record<string, unknown>)[key])
    : false;
}

function Check({
  label,
  checked,
  onChange,
  hint,
}: {
  label: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  hint?: string;
}) {
  return (
    <label className="flex items-center gap-1.5 text-sm" title={hint}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
  );
}

export function CatalogEntryForm({
  kind,
  existing,
  revision,
  modelNames,
  providerIds,
  canReload,
  canWrite,
  onClose,
}: {
  kind: "model" | "alias";
  existing: ConfigItem | null; // null = add, otherwise edit that entry
  revision: string | undefined; // the version this form was filled from
  modelNames: string[]; // level-1 model names (valid alias targets)
  providerIds: string[]; // empty when the session lacks providers:read
  canReload: boolean;
  canWrite: boolean; // config:write — gates the limit-policy options fetch
  onClose: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const editing = existing !== null;

  const [name, setName] = useState(str(existing, "name"));
  const [description, setDescription] = useState(str(existing, "description"));
  const [provider, setProvider] = useState(str(existing, "provider") || (providerIds[0] ?? ""));
  const [upstream, setUpstream] = useState(str(existing, "upstream_model"));
  const [inputPrice, setInputPrice] = useState(str(existing, "input_price"));
  const [outputPrice, setOutputPrice] = useState(str(existing, "output_price"));
  const [cachedInputPrice, setCachedInputPrice] = useState(str(existing, "cached_input_price"));
  const [cacheWritePrice, setCacheWritePrice] = useState(str(existing, "cache_write_price"));
  const [reasoningOutputPrice, setReasoningOutputPrice] = useState(
    str(existing, "reasoning_output_price"),
  );
  // Counterfactual pay-as-you-go prices (local-savings metric only) and the
  // flat-rate "subscription" marker. Neither feeds routing or budgets.
  const [referenceInputPrice, setReferenceInputPrice] = useState(
    str(existing, "reference_input_price"),
  );
  const [referenceOutputPrice, setReferenceOutputPrice] = useState(
    str(existing, "reference_output_price"),
  );
  const [subscription, setSubscription] = useState(existing?.subscription === true);
  // The named limit policy this model (or alias) attaches: per-minute
  // ceilings shared by every key that dispatches this name.
  const [limitPolicy, setLimitPolicy] = useState(str(existing, "limit_policy"));
  // Its money windows: a `budget` policy measured over this name's spend
  // (a lifetime window cannot be, so those policies are not offered).
  const [budgetPolicy, setBudgetPolicy] = useState(str(existing, "budget_policy"));
  const [contextLength, setContextLength] = useState(str(existing, "context_length"));
  const [maxOutputTokens, setMaxOutputTokens] = useState(str(existing, "max_output_tokens"));
  // The provider's own model list, fetched on demand with its credential:
  // the upstream name is then a pick rather than a transcription.
  const [discoverFor, setDiscoverFor] = useState<string | null>(null);
  const discovered = useQuery({
    queryKey: ["provider-models", discoverFor],
    queryFn: () => api.providerModels(discoverFor ?? ""),
    enabled: kind === "model" && discoverFor !== null && discoverFor === provider,
  });
  const [capabilities, setCapabilities] = useState<string[]>(
    Array.isArray(existing?.capabilities) ? (existing.capabilities as string[]).map(String) : [],
  );
  const [routing, setRouting] = useState<Routing>(
    (str(existing, "routing") || "round_robin") as Routing,
  );
  const [targets, setTargets] = useState<Target[]>(() =>
    editing ? targetsFrom(existing) : [{ model: modelNames[0] ?? "", weight: "1" }],
  );
  const [fallback, setFallback] = useState(editing ? policyFlag(existing, "fallback") : true);
  const [localFirst, setLocalFirst] = useState(policyFlag(existing, "local_first"));
  const [allowNonEu, setAllowNonEu] = useState(policyFlag(existing, "allow_non_eu"));
  // Pin a conversation to the target holding its prompt cache. Read from the
  // stored entry like the other flags — a new alias starts off (the schema's
  // default), and an edit must not silently reset a flag that was set by API.
  const [sessionAffinity, setSessionAffinity] = useState(policyFlag(existing, "session_affinity"));

  const number = (raw: string): number | undefined => {
    if (raw.trim() === "") return undefined;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : undefined;
  };

  // Only the fields this form renders. A model also carries access_groups,
  // reference_*_price, parameter_override. The server merges rather than
  // replaces, so those survive an edit here — dropping access_groups would
  // turn a gated model into a reachable one.
  const entry = (): { entry: ConfigItem; remove: string[] } => {
    const remove: string[] = [];
    if (kind === "model") {
      const model: ConfigItem = {
        name: name.trim(),
        provider: provider.trim(),
        upstream_model: upstream.trim(),
      };
      // An emptied price is "unpriced", which is a removal — not zero, and not
      // "keep whatever was there".
      const optional = (field: string, value: number | undefined) => {
        if (value === undefined) remove.push(field);
        else model[field] = value;
      };
      if (description.trim()) model.description = description.trim();
      else remove.push("description");
      optional("input_price", number(inputPrice));
      optional("output_price", number(outputPrice));
      optional("cached_input_price", number(cachedInputPrice));
      optional("cache_write_price", number(cacheWritePrice));
      optional("reasoning_output_price", number(reasoningOutputPrice));
      optional("reference_input_price", number(referenceInputPrice));
      optional("reference_output_price", number(referenceOutputPrice));
      // A marker, not a price: only written when on, removed when off so a
      // plain model entry stays minimal.
      if (subscription) model.subscription = true;
      else remove.push("subscription");
      optional("context_length", number(contextLength));
      optional("max_output_tokens", number(maxOutputTokens));
      if (capabilities.length) model.capabilities = capabilities;
      else remove.push("capabilities");
      if (limitPolicy.trim()) model.limit_policy = limitPolicy.trim();
      else remove.push("limit_policy");
      if (budgetPolicy.trim()) model.budget_policy = budgetPolicy.trim();
      else remove.push("budget_policy");
      return { entry: model, remove };
    }
    const alias: ConfigItem = { name: name.trim() };
    if (description.trim()) alias.description = description.trim();
    else remove.push("description");
    // round_robin is the schema default — omit it to keep the file minimal.
    if (routing !== "round_robin") alias.routing = routing;
    else remove.push("routing");
    alias.targets = targets.map((target) =>
      routing === "weighted"
        ? { model: target.model, weight: Math.max(1, Number(target.weight) || 1) }
        : target.model,
    );
    // Only the flags this form renders. The server merges `policy` one level
    // deep, so a flag that is not here would survive an edit.
    alias.policy = {
      fallback,
      local_first: localFirst,
      allow_non_eu: allowNonEu,
      session_affinity: sessionAffinity,
    };
    if (limitPolicy.trim()) alias.limit_policy = limitPolicy.trim();
    else remove.push("limit_policy");
    if (budgetPolicy.trim()) alias.budget_policy = budgetPolicy.trim();
    else remove.push("budget_policy");
    return { entry: alias, remove };
  };

  const section = kind === "model" ? "models" : "aliases";
  const save = useMutation({
    mutationFn: async () => {
      const { entry: body, remove } = entry();
      if (editing) await api.updateConfigItem(section, name.trim(), body, remove, revision);
      else await api.createConfigItem(section, body, revision);
      // Written and applied together: a draft that is saved but not
      // published is not what the gateway serves.
      await publish(canReload);
    },
    // Also after a refused publish: the draft (and its revision) changed.
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["model-catalog"] });
      qc.invalidateQueries({ queryKey: ["config-items"] });
      qc.invalidateQueries({ queryKey: ["providers"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
    },
    onSuccess: onClose,
  });

  const valid =
    name.trim() !== "" &&
    (kind === "model"
      ? provider.trim() !== "" && upstream.trim() !== ""
      : targets.length > 0 && targets.every((target) => target.model !== ""));
  const title = editing
    ? t(kind === "model" ? "modelForms.editModel" : "modelForms.editAlias", { name })
    : t(kind === "model" ? "modelForms.addModel" : "modelForms.addAlias");

  return (
    <div className="overflow-hidden rounded-md border border-line bg-white">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-soft bg-slate-50 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
        <button
          type="button"
          className="rounded-md border border-line bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-hover"
          onClick={onClose}
        >
          {t("modelForms.close")}
        </button>
      </div>

      {/* Section 1: Identity (Required) */}
      <section className="space-y-4 border-b border-line-soft p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {t(kind === "model" ? "modelForms.sectionIdentity" : "modelForms.sectionIdentityAlias")}
            </h3>
            <Tag color="accent">{t("modelForms.required")}</Tag>
          </div>
          <span className="text-xs text-ink-60">
            {t(kind === "model" ? "modelForms.sectionIdentityHint" : "modelForms.sectionIdentityAliasHint")}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <Field label={`${t("modelForms.publicName")} *`}>
            <Input
              className="font-mono"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={kind === "model" ? "gpt-x-eu" : "eu-fast"}
              disabled={editing}
              title={editing ? t("modelForms.nameFixed") : undefined}
            />
          </Field>
          {kind === "model" ? (
            <>
              <Field label={`${t("modelForms.providerId")} *`}>
                {providerIds.length > 0 ? (
                  <Select value={provider} onChange={(e) => setProvider(e.target.value)}>
                    {providerIds.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    value={provider}
                    onChange={(e) => setProvider(e.target.value)}
                    placeholder={t("modelForms.providerPlaceholder")}
                  />
                )}
              </Field>
              <div>
                <Field label={`${t("modelForms.upstreamModel")} *`}>
                  <Input
                    className="font-mono"
                    value={upstream}
                    onChange={(e) => setUpstream(e.target.value)}
                    placeholder={t("modelForms.upstreamPlaceholder")}
                    list="upstream-models"
                  />
                  <datalist id="upstream-models">
                    {(discovered.data?.models ?? []).map((m) => (
                      <option key={m} value={m} />
                    ))}
                  </datalist>
                </Field>
                {provider.trim() !== "" && (
                  <p className="mt-1 text-xs text-ink-60">
                    {discoverFor !== provider ? (
                      <button
                        type="button"
                        className="text-accent hover:underline"
                        onClick={() => setDiscoverFor(provider)}
                      >
                        {t("modelForms.discover")}
                      </button>
                    ) : discovered.isPending ? (
                      t("modelForms.discovering")
                    ) : discovered.data?.status === "ok" ? (
                      t("modelForms.discovered", { n: discovered.data.models.length })
                    ) : (
                      t("modelForms.discoverFailed", {
                        status:
                          discovered.error instanceof ApiError
                            ? discovered.error.message
                            : (discovered.data?.status ?? "error"),
                      })
                    )}
                  </p>
                )}
              </div>
            </>
          ) : (
            <Field label={t("modelForms.routing")}>
              <Select value={routing} onChange={(e) => setRouting(e.target.value as Routing)}>
                {ROUTINGS.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </Select>
            </Field>
          )}
        </div>

        <Field label={t("modelForms.description")}>
          <Input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder={t("modelForms.descriptionPlaceholder")}
          />
        </Field>
      </section>

      {/* Section 2: Policies & token limits (cleanly separated from pricing) */}
      <section className="space-y-4 border-b border-line-soft p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {t(kind === "model" ? "modelForms.sectionPolicies" : "modelForms.sectionPoliciesAlias")}
            </h3>
            <Tag>{t("modelForms.optional")}</Tag>
          </div>
          {kind === "model" && (
            <span className="text-xs text-ink-60">{t("modelForms.sectionPoliciesHint")}</span>
          )}
        </div>

        <div
          className={
            "grid grid-cols-1 gap-3 sm:grid-cols-2 " +
            (kind === "model" ? "lg:grid-cols-4" : "max-w-2xl")
          }
        >
          <div>
            <LimitPicker
              label={t("modelForms.limitPolicy")}
              noneLabel={t("teams.policyNone")}
              value={limitPolicy}
              onChange={setLimitPolicy}
              enabled={canWrite}
            />
            <p className="mt-1 text-xs text-ink-60">{t("modelForms.limitPolicyHint")}</p>
          </div>
          <div>
            <BudgetPicker
              label={t("modelForms.budgetPolicy")}
              noneLabel={t("teams.policyNone")}
              value={budgetPolicy}
              onChange={setBudgetPolicy}
              lifetimeAllowed={false}
              enabled={canWrite}
            />
            <p className="mt-1 text-xs text-ink-60">{t("modelForms.budgetPolicyHint")}</p>
          </div>
          {kind === "model" && (
            <>
              <Field label={t("modelForms.contextLength")}>
                <Input
                  className="font-mono"
                  type="number"
                  min={1}
                  value={contextLength}
                  onChange={(e) => setContextLength(e.target.value)}
                  placeholder={t("modelForms.unset")}
                />
              </Field>
              <Field label={t("modelForms.maxOutputTokens")}>
                <Input
                  className="font-mono"
                  type="number"
                  min={1}
                  value={maxOutputTokens}
                  onChange={(e) => setMaxOutputTokens(e.target.value)}
                  placeholder={t("modelForms.unset")}
                />
              </Field>
            </>
          )}
        </div>

        {kind === "alias" && (
          <div className="space-y-2 border-t border-line-soft pt-3">
            <span className="text-xs text-ink-70">{t("modelForms.targets")}</span>
            {targets.map((tgt, i) => (
              <div key={i} className="flex items-center gap-2">
                <div className="w-64">
                  <Select
                    value={tgt.model}
                    onChange={(e) =>
                      setTargets((ts) =>
                        ts.map((x, j) => (j === i ? { ...x, model: e.target.value } : x)),
                      )
                    }
                  >
                    <option value="">{t("modelForms.pickModel")}</option>
                    {modelNames.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </Select>
                </div>
                {routing === "weighted" && (
                  <div className="w-24">
                    <Input
                      className="font-mono"
                      type="number"
                      min={1}
                      value={tgt.weight}
                      onChange={(e) =>
                        setTargets((ts) =>
                          ts.map((x, j) => (j === i ? { ...x, weight: e.target.value } : x)),
                        )
                      }
                      title={t("modelForms.weightTitle")}
                    />
                  </div>
                )}
                <button
                  type="button"
                  className="text-xs text-slate-500 hover:underline"
                  onClick={() => setTargets((ts) => ts.filter((_, j) => j !== i))}
                  disabled={targets.length === 1}
                >
                  {t("modelForms.remove")}
                </button>
              </div>
            ))}
            <button
              type="button"
              className="text-xs text-accent hover:underline"
              onClick={() => setTargets((ts) => [...ts, { model: "", weight: "1" }])}
            >
              {t("modelForms.addTarget")}
            </button>
            <div className="flex flex-wrap gap-4 pt-1">
              <Check
                label={t("modelForms.fallback")}
                checked={fallback}
                onChange={setFallback}
                hint={t("modelForms.fallbackHint")}
              />
              <Check
                label={t("modelForms.localFirst")}
                checked={localFirst}
                onChange={setLocalFirst}
                hint={t("modelForms.localFirstHint")}
              />
              <Check
                label={t("modelForms.allowNonEu")}
                checked={allowNonEu}
                onChange={setAllowNonEu}
                hint={t("modelForms.allowNonEuHint")}
              />
              <Check
                label={t("modelForms.sessionAffinity")}
                checked={sessionAffinity}
                onChange={setSessionAffinity}
                hint={t("modelForms.sessionAffinityHint")}
              />
            </div>
          </div>
        )}
      </section>

      {kind === "model" && (
        <>
          {/* Section 3: Pricing & Billing (Collapsible, grouped with Subscription toggle) */}
          <details open className="group border-b border-line-soft">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-5 py-3.5 transition hover:bg-hover-soft">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-60">
                  {t("modelForms.sectionPricing")}
                </span>
                <Tag color={subscription ? "accent" : "neutral"}>
                  {subscription ? t("modelForms.subscription") : t("modelForms.billingPayg")}
                </Tag>
              </div>
              <span
                aria-hidden="true"
                className="text-xs text-ink-60 transition-transform group-open:rotate-180"
              >
                ▾
              </span>
            </summary>

            <div className="space-y-4 px-5 pb-5 pt-1">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-line-soft bg-slate-50 px-3.5 py-2.5">
                <p className="max-w-2xl text-xs text-ink-70">{t("modelForms.priceHint")}</p>
                <div className="shrink-0">
                  <Check
                    label={t("modelForms.subscription")}
                    checked={subscription}
                    onChange={setSubscription}
                    hint={t("modelForms.subscriptionHint")}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                <Field label={t("modelForms.inputPrice")}>
                  <Input
                    className="font-mono"
                    type="number"
                    min={0}
                    step="any"
                    value={inputPrice}
                    onChange={(e) => setInputPrice(e.target.value)}
                    placeholder={t("modelForms.unpriced")}
                  />
                </Field>
                <Field label={t("modelForms.outputPrice")}>
                  <Input
                    className="font-mono"
                    type="number"
                    min={0}
                    step="any"
                    value={outputPrice}
                    onChange={(e) => setOutputPrice(e.target.value)}
                    placeholder={t("modelForms.unpriced")}
                  />
                </Field>
                <Field label={t("modelForms.cachedInputPrice")}>
                  <Input
                    className="font-mono"
                    type="number"
                    min={0}
                    step="any"
                    value={cachedInputPrice}
                    onChange={(e) => setCachedInputPrice(e.target.value)}
                    placeholder={t("modelForms.unset")}
                  />
                </Field>
                <Field label={t("modelForms.cacheWritePrice")}>
                  <Input
                    className="font-mono"
                    type="number"
                    min={0}
                    step="any"
                    value={cacheWritePrice}
                    onChange={(e) => setCacheWritePrice(e.target.value)}
                    placeholder={t("modelForms.unset")}
                  />
                </Field>
                <Field label={t("modelForms.reasoningOutputPrice")}>
                  <Input
                    className="font-mono"
                    type="number"
                    min={0}
                    step="any"
                    value={reasoningOutputPrice}
                    onChange={(e) => setReasoningOutputPrice(e.target.value)}
                    placeholder={t("modelForms.unset")}
                  />
                </Field>
              </div>

              <div className="space-y-2 border-t border-line-soft pt-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label={t("modelForms.referenceInputPrice")}>
                    <Input
                      className="font-mono"
                      type="number"
                      min={0}
                      step="any"
                      value={referenceInputPrice}
                      onChange={(e) => setReferenceInputPrice(e.target.value)}
                      placeholder={t("modelForms.unset")}
                    />
                  </Field>
                  <Field label={t("modelForms.referenceOutputPrice")}>
                    <Input
                      className="font-mono"
                      type="number"
                      min={0}
                      step="any"
                      value={referenceOutputPrice}
                      onChange={(e) => setReferenceOutputPrice(e.target.value)}
                      placeholder={t("modelForms.unset")}
                    />
                  </Field>
                </div>
                <p className="text-xs text-ink-60">{t("modelForms.referenceHint")}</p>
              </div>
            </div>
          </details>

          {/* Section 4: Capabilities (Interactive Chips) */}
          <section className="space-y-3 border-b border-line-soft p-5">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  {t("modelForms.capabilities")}
                </h3>
                <Tag>{t("modelForms.capsSelected", { n: capabilities.length })}</Tag>
              </div>
              <p className="text-xs text-ink-60">{t("modelForms.capabilitiesHint")}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              {CAPABILITIES.map((capability) => {
                const active = capabilities.includes(capability);
                return (
                  <button
                    key={capability}
                    type="button"
                    aria-pressed={active}
                    onClick={() =>
                      setCapabilities((cs) =>
                        active ? cs.filter((c) => c !== capability) : [...cs, capability],
                      )
                    }
                    className={
                      "inline-flex items-center rounded-sm border px-2.5 py-1 text-xs font-medium transition " +
                      (active
                        ? "border-slate-900 bg-slate-900 text-slate-50"
                        : "border-line bg-white text-slate-700 hover:bg-hover")
                    }
                  >
                    {capability}
                  </button>
                );
              })}
            </div>
          </section>
        </>
      )}

      {/* Footer with live summary + actions */}
      <footer className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 px-5 py-3.5">
        <div className="min-w-0 space-y-1">
          <p className="flex flex-wrap items-center gap-1.5 text-xs text-ink-70">
            <span
              aria-hidden="true"
              className={"h-2 w-2 shrink-0 rounded-full " + (valid ? "bg-accent" : "bg-slate-400")}
            />
            <strong className="font-mono font-semibold text-slate-900">
              {name.trim() || t("modelForms.unnamed")}
            </strong>
            <span>·</span>
            <span>
              {kind === "model"
                ? t("modelForms.summaryModel", {
                    provider: provider.trim() || "—",
                    n: capabilities.length,
                  })
                : t("modelForms.summaryAlias", { n: targets.length, routing })}
            </span>
          </p>
          {!canReload && <p className="text-xs text-ink-60">{t("modelForms.savedNoReload")}</p>}
          {save.isError && (
            <p role="alert" className="text-xs text-accent2">
              {writeErrorMessage(save.error, t, "modelForms.saveFailed")}
            </p>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            className="rounded-md border border-line bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-hover"
            onClick={onClose}
          >
            {t("modelForms.cancel")}
          </button>
          <Button
            className="px-4 py-1.5 text-xs"
            onClick={() => save.mutate()}
            disabled={!valid || save.isPending}
          >
            {save.isPending ? t("modelForms.validating") : t("modelForms.saveApply")}
          </Button>
        </div>
      </footer>
    </div>
  );
}
