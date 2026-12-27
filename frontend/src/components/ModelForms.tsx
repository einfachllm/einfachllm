import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, currencySymbol, type ConfigItem } from "../api";
import { Button, Checkbox, Field, FormSection, Input, Select, ToggleChip } from "./ui";
import { Form, FormActions, FormHeader, metadataSpecs, RevealOnSubmit, useUnsavedGuard } from "./form";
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

type Routing =
  | "priority"
  | "balanced"
  | "weighted"
  | "decision";

const ROUTINGS: Routing[] = [
  "priority",
  "balanced",
  "weighted",
  "decision",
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
  "speech",
  "images",
  "responses",
] as const;

interface Target {
  model: string;
  weight: string;
  when: string; // routing "decision": which requests this target is for
}

const NEW_TARGET: Target = { model: "", weight: "1", when: "" };

function str(item: ConfigItem | null, key: string): string {
  const raw = item?.[key];
  return raw == null ? "" : String(raw);
}

/** Targets are stored either as plain names or as {model, weight, when} mappings. */
function targetsFrom(item: ConfigItem | null): Target[] {
  const raw = item?.targets;
  if (!Array.isArray(raw) || raw.length === 0) return [NEW_TARGET];
  return raw.map((entry) =>
    typeof entry === "string"
      ? { ...NEW_TARGET, model: entry }
      : {
          model: String((entry as Record<string, unknown>).model ?? ""),
          weight: String((entry as Record<string, unknown>).weight ?? 1),
          when: String((entry as Record<string, unknown>).when ?? ""),
        },
  );
}

function decisionField(item: ConfigItem | null, key: string): string {
  const decision = item?.decision;
  return typeof decision === "object" && decision !== null
    ? str(decision as ConfigItem, key)
    : "";
}

function policyFlag(item: ConfigItem | null, key: string): boolean {
  const policy = item?.policy;
  return typeof policy === "object" && policy !== null
    ? Boolean((policy as Record<string, unknown>)[key])
    : false;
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
  const [nameTouched, setNameTouched] = useState(editing);
  const [description, setDescription] = useState(str(existing, "description"));
  const [discoverFilter, setDiscoverFilter] = useState("");
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const priceUnit = meta.data?.currency
    ? t("modelForms.priceUnit", { symbol: currencySymbol(meta.data.currency) })
    : undefined;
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
    (str(existing, "routing") || "priority") as Routing,
  );
  const [targets, setTargets] = useState<Target[]>(() =>
    editing ? targetsFrom(existing) : [{ ...NEW_TARGET, model: modelNames[0] ?? "" }],
  );
  const [decisionModel, setDecisionModel] = useState(decisionField(existing, "model"));
  const [minConfidence, setMinConfidence] = useState(decisionField(existing, "min_confidence"));
  const deciding = routing === "decision";
  // Priority already keeps a conversation on its first target, so session
  // affinity is offered only where its target can change between turns.
  const canPin = routing !== "priority";
  const [fallback, setFallback] = useState(editing ? policyFlag(existing, "fallback") : true);
  const [localFirst, setLocalFirst] = useState(policyFlag(existing, "local_first"));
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
    // priority is the schema default — omit it to keep the file minimal.
    if (routing !== "priority") alias.routing = routing;
    else remove.push("routing");
    alias.targets = targets.map((target) =>
      routing === "weighted"
        ? { model: target.model, weight: Math.max(1, Number(target.weight) || 1) }
        : deciding
          ? { model: target.model, when: target.when.trim() }
          : target.model,
    );
    // Merged one level deep like `policy`: a timeout or instructions set by
    // API survive an edit, and an emptied confidence is written as null.
    if (deciding) {
      alias.decision = { model: decisionModel, min_confidence: number(minConfidence) ?? null };
    } else remove.push("decision");
    // Only the flags this form renders. The server merges `policy` one level
    // deep, so a flag that is not here would survive an edit.
    alias.policy = {
      fallback,
      // The server refuses it here: the decision model picks the leader.
      local_first: localFirst && !deciding,
      session_affinity: sessionAffinity && canPin,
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

  // Everything the operator can change, for "is there unsaved input".
  const snapshot = {
    name, description, provider, upstream, inputPrice, outputPrice, cachedInputPrice,
    cacheWritePrice, reasoningOutputPrice, referenceInputPrice, referenceOutputPrice,
    subscription, limitPolicy, budgetPolicy, contextLength, maxOutputTokens, capabilities,
    routing, targets, decisionModel, minConfidence, fallback, localFirst, sessionAffinity,
  };
  const [initial] = useState(() => JSON.stringify(snapshot));
  const leave = useUnsavedGuard(JSON.stringify(snapshot) !== initial);

  const errors = {
    name: name.trim() === "" ? t("modelForms.errName") : null,
    provider: kind === "model" && provider.trim() === "" ? t("modelForms.errProvider") : null,
    upstream: kind === "model" && upstream.trim() === "" ? t("modelForms.errUpstream") : null,
    decisionModel: kind === "alias" && deciding && decisionModel === "" ? t("modelForms.errDecisionModel") : null,
  };
  const targetsValid =
    kind === "model" ||
    (targets.length >= (deciding ? 2 : 1) &&
      targets.every((target) => target.model !== "" && (!deciding || target.when.trim() !== "")));
  const valid = Object.values(errors).every((e) => e === null) && targetsValid;
  const [targetsRevealed, setTargetsRevealed] = useState(false);
  const title = editing
    ? t(kind === "model" ? "modelForms.editModel" : "modelForms.editAlias", { name })
    : t(kind === "model" ? "modelForms.addModel" : "modelForms.addAlias");
  const curl = () => {
    const { entry: body, remove } = entry();
    return metadataSpecs(section, editing ? name.trim() : null, editing ? { entry: body, remove } : { entry: body }, revision, canReload);
  };
  const prices = [
    inputPrice, outputPrice, cachedInputPrice, cacheWritePrice, reasoningOutputPrice,
    referenceInputPrice, referenceOutputPrice,
  ].filter((v) => v.trim() !== "").length;
  const policiesSet = [limitPolicy, budgetPolicy, contextLength, maxOutputTokens].filter(
    (v) => v.trim() !== "",
  ).length;
  const priceField = (
    label: string,
    value: string,
    onChange: (v: string) => void,
    placeholder = t("form.notSet"),
  ) => (
    <Field label={label}>
      <Input
        className="font-mono"
        type="number"
        min={0}
        step="any"
        inputMode="decimal"
        unit={priceUnit}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
      />
    </Field>
  );

  return (
    <Form
      valid={valid}
      onSubmit={() => save.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={title}
    >
      <FormHeader title={title} onClose={() => leave(onClose)} pending={save.isPending} />

      <FormSection
        title={t(kind === "model" ? "modelForms.sectionIdentity" : "modelForms.sectionIdentityAlias")}
        description={t(
          kind === "model" ? "modelForms.sectionIdentityHint" : "modelForms.sectionIdentityAliasHint",
        )}
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <Field
            label={t("modelForms.publicName")}
            required
            error={errors.name}
            hint={editing ? t("modelForms.nameFixed") : t("modelForms.publicNameHint")}
          >
            <Input
              className="font-mono"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setNameTouched(e.target.value !== "");
              }}
              placeholder={kind === "model" ? "e.g. gpt-x-eu" : "e.g. eu-fast"}
              disabled={editing}
            />
          </Field>
          {kind === "model" ? (
            <>
              <Field label={t("modelForms.providerId")} required error={errors.provider}>
                {providerIds.length > 0 ? (
                  <Select value={provider} onChange={(e) => { setProvider(e.target.value); setDiscoverFilter(""); }}>
                    {providerIds.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    value={provider}
                    onChange={(e) => { setProvider(e.target.value); setDiscoverFilter(""); }}
                    placeholder={t("modelForms.providerPlaceholder")}
                  />
                )}
              </Field>
              {/* Discovery sits below the field, not in its hint: a revealed
                  "required" error replaces the hint, and discovery is how
                  the operator fixes that error. */}
              <div className="min-w-0">
                <Field label={t("modelForms.upstreamModel")} required error={errors.upstream}>
                  <Input
                    className="font-mono"
                    value={upstream}
                    onChange={(e) => setUpstream(e.target.value)}
                    placeholder={t("modelForms.upstreamPlaceholder")}
                  />
                </Field>
                {provider.trim() !== "" && (
                  <p className="mt-1 text-xs text-ink-60" aria-live="polite">
                    {discoverFor !== provider ? (
                      <button
                        type="button"
                        className="text-accent hover:underline"
                        onClick={() => {
                          setDiscoverFilter("");
                          setDiscoverFor(provider);
                        }}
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
              {discoverFor === provider &&
                discovered.data?.status === "ok" &&
                discovered.data.models.length > 0 && (
                  <div className="space-y-2 rounded-md border border-line-soft bg-slate-50 p-3 md:col-span-3">
                    {(discovered.data.models.length > 12 || discoverFilter.length > 0) && (
                      <div className="max-w-xs">
                        <Input
                          value={discoverFilter}
                          onChange={(e) => setDiscoverFilter(e.target.value)}
                          placeholder={t("modelForms.discoverFilter")}
                          aria-label={t("modelForms.discoverFilter")}
                        />
                      </div>
                    )}
                    <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto">
                      {discovered.data.models
                        .filter(
                          (m) =>
                            !discoverFilter.trim() ||
                            m.toLowerCase().includes(discoverFilter.trim().toLowerCase()),
                        )
                        .map((m) => (
                          <ToggleChip
                            key={m}
                            pressed={upstream === m}
                            onToggle={() => {
                              setUpstream(m);
                              if (!editing && !nameTouched) {
                                const suggested = m
                                  .replace(/[^a-zA-Z0-9_-]+/g, "-")
                                  .replace(/^[^a-zA-Z0-9]+/, "")
                                  .slice(0, 64);
                                if (suggested) setName(suggested);
                              }
                            }}
                          >
                            <span className="font-mono">{m}</span>
                          </ToggleChip>
                        ))}
                    </div>
                  </div>
                )}
            </>
          ) : (
            <Field label={t("modelForms.routing")} hint={t(`modelForms.routingHint.${routing}`)}>
              <Select value={routing} onChange={(e) => setRouting(e.target.value as Routing)}>
                {ROUTINGS.map((value) => (
                  <option key={value} value={value}>
                    {t(`modelForms.routingLabel.${value}`)}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field className="md:col-span-3" label={t("modelForms.description")}>
            <Input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={t("modelForms.descriptionPlaceholder")}
            />
          </Field>
        </div>

        {kind === "alias" && deciding && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <Field
              label={t("modelForms.decisionModel")}
              required
              error={errors.decisionModel}
              hint={t("modelForms.decisionModelHint")}
            >
              <Select value={decisionModel} onChange={(e) => setDecisionModel(e.target.value)}>
                <option value="">{t("modelForms.pickModel")}</option>
                {modelNames.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label={t("modelForms.minConfidence")} hint={t("modelForms.minConfidenceHint")}>
              <Input
                className="font-mono"
                type="number"
                min={0}
                max={1}
                step="any"
                inputMode="decimal"
                value={minConfidence}
                onChange={(e) => setMinConfidence(e.target.value)}
                placeholder={t("form.notSet")}
              />
            </Field>
          </div>
        )}

        {kind === "alias" && (
          <div
            className="space-y-2 border-t border-line-soft pt-3"
            data-invalid={targetsValid ? undefined : ""}
          >
            <span className="text-xs text-ink-70">{t("modelForms.targets")}</span>
            {targets.map((tgt, i) => (
              <div key={i} className="flex flex-wrap items-center gap-2">
                <span className="w-5 text-right font-mono text-xs text-ink-60">{i + 1}.</span>
                <div className="w-64">
                  <Select
                    aria-label={t("modelForms.targetN", { n: i + 1 })}
                    aria-invalid={targetsRevealed && tgt.model === "" ? true : undefined}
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
                      aria-label={t("modelForms.weightTitle")}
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
                {deciding && (
                  <div className="min-w-64 flex-1">
                    <Input
                      aria-label={t("modelForms.whenN", { n: i + 1 })}
                      aria-invalid={targetsRevealed && tgt.when.trim() === "" ? true : undefined}
                      value={tgt.when}
                      onChange={(e) =>
                        setTargets((ts) =>
                          ts.map((x, j) => (j === i ? { ...x, when: e.target.value } : x)),
                        )
                      }
                      placeholder={t("modelForms.whenPlaceholder")}
                    />
                  </div>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setTargets((ts) => ts.filter((_, j) => j !== i))}
                  disabled={targets.length === 1}
                >
                  {t("modelForms.remove")}
                </Button>
              </div>
            ))}
            {targetsRevealed && !targetsValid && (
              <p className="text-xs text-danger">
                {t(deciding ? "modelForms.errDecisionTargets" : "modelForms.errTargets")}
              </p>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setTargets((ts) => [...ts, NEW_TARGET])}
            >
              {t("modelForms.addTarget")}
            </Button>
            <div className="grid gap-2 pt-1 sm:grid-cols-3">
              <Checkbox
                label={t("modelForms.fallback")}
                checked={fallback}
                onChange={setFallback}
                hint={t("modelForms.fallbackHint")}
              />
              {!deciding && (
                <Checkbox
                  label={t("modelForms.localFirst")}
                  checked={localFirst}
                  onChange={setLocalFirst}
                  hint={t("modelForms.localFirstHint")}
                />
              )}
              {canPin && (
                <Checkbox
                  label={t("modelForms.sessionAffinity")}
                  checked={sessionAffinity}
                  onChange={setSessionAffinity}
                  hint={t(deciding ? "modelForms.sessionAffinityDecisionHint" : "modelForms.sessionAffinityHint")}
                />
              )}
            </div>
          </div>
        )}
      </FormSection>

      <FormSection
        title={t(kind === "model" ? "modelForms.sectionPolicies" : "modelForms.sectionPoliciesAlias")}
        optional
        collapsible
        defaultOpen={policiesSet > 0}
        summary={policiesSet > 0 ? t("modelForms.nSet", { n: policiesSet }) : t("modelForms.noneSet")}
        description={kind === "model" ? t("modelForms.sectionPoliciesHint") : undefined}
      >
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
                  placeholder={t("form.notSet")}
                />
              </Field>
              <Field label={t("modelForms.maxOutputTokens")}>
                <Input
                  className="font-mono"
                  type="number"
                  min={1}
                  value={maxOutputTokens}
                  onChange={(e) => setMaxOutputTokens(e.target.value)}
                  placeholder={t("form.notSet")}
                />
              </Field>
            </>
          )}
        </div>
      </FormSection>

      {kind === "model" && (
        <>
          {/* Folded unless prices are set: a local model costs nothing, and
              most operators never open it. */}
          <FormSection
            title={t("modelForms.sectionPricing")}
            optional
            collapsible
            defaultOpen={prices > 0 || subscription}
            summary={
              subscription
                ? t("modelForms.subscription")
                : prices > 0
                  ? t("modelForms.nSet", { n: prices })
                  : t("modelForms.unpricedSummary")
            }
            description={t("modelForms.priceHint")}
          >
            <Checkbox
              label={t("modelForms.subscription")}
              checked={subscription}
              onChange={setSubscription}
              hint={t("modelForms.subscriptionHint")}
            />
            <div
              className={
                "grid grid-cols-1 gap-3 transition-opacity sm:grid-cols-2 lg:grid-cols-3 " +
                (subscription ? "opacity-55" : "")
              }
            >
              {priceField(t("modelForms.inputPrice"), inputPrice, setInputPrice, t("modelForms.unpriced"))}
              {priceField(t("modelForms.outputPrice"), outputPrice, setOutputPrice, t("modelForms.unpriced"))}
              {priceField(t("modelForms.cachedInputPrice"), cachedInputPrice, setCachedInputPrice)}
              {priceField(t("modelForms.cacheWritePrice"), cacheWritePrice, setCacheWritePrice)}
              {priceField(t("modelForms.reasoningOutputPrice"), reasoningOutputPrice, setReasoningOutputPrice)}
            </div>
            <div className="grid grid-cols-1 gap-3 border-t border-line-soft pt-3 sm:grid-cols-2">
              {priceField(t("modelForms.referenceInputPrice"), referenceInputPrice, setReferenceInputPrice)}
              {priceField(t("modelForms.referenceOutputPrice"), referenceOutputPrice, setReferenceOutputPrice)}
            </div>
            <p className="text-xs text-ink-60">{t("modelForms.referenceHint")}</p>
          </FormSection>

          <FormSection
            title={t("modelForms.capabilities")}
            optional
            summary={t("modelForms.capsSelected", { n: capabilities.length })}
            description={t("modelForms.capabilitiesHint")}
          >
            <div className="flex flex-wrap gap-2">
              {CAPABILITIES.map((capability) => {
                const active = capabilities.includes(capability);
                return (
                  <ToggleChip
                    key={capability}
                    pressed={active}
                    title={t(`modelForms.cap.${capability}`)}
                    onToggle={() =>
                      setCapabilities((cs) =>
                        active ? cs.filter((c) => c !== capability) : [...cs, capability],
                      )
                    }
                  >
                    {capability}
                  </ToggleChip>
                );
              })}
            </div>
          </FormSection>
        </>
      )}

      <FormActions
        submitLabel={t("modelForms.saveApply")}
        pendingLabel={t("modelForms.validating")}
        pending={save.isPending}
        onCancel={() => leave(onClose)}
        curl={curl}
        error={save.isError ? writeErrorMessage(save.error, t, "modelForms.saveFailed") : null}
        status={
          <>
            <span className="flex flex-wrap items-center gap-1.5">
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
                  : t("modelForms.summaryAlias", {
                      n: targets.length,
                      routing: t(`modelForms.routingLabel.${routing}`),
                    })}
              </span>
            </span>
            {!canReload && <span className="block">{t("modelForms.savedNoReload")}</span>}
          </>
        }
      />
      {/* Target rows are not Fields; reveal their error with the others. */}
      <RevealOnSubmit onReveal={() => setTargetsRevealed(true)} />
    </Form>
  );
}
