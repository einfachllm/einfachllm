import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api, ApiError, currencySymbol, type CreatedKey } from "../api";
import { secretStorage } from "../lib/secretStorage";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { QueryStatus } from "../components/QueryStatus";
import { UsageSets } from "../components/UsageSets";
import { Button, Card, CopyButton, Field, Input, Select, Tag, ToggleChip } from "../components/ui";
import { Form, RevealOnSubmit } from "../components/form";
import { useT, type MessageKey } from "../lib/i18n";
import { dismissSetup } from "../lib/prefs";
import { publish, writeErrorMessage } from "../lib/publish";
import { OPENABLE_REGIONS, effectiveRegions, normalizeRegion, regionLabelKey, regionOpen } from "../lib/regions";

const STEPS: MessageKey[] = ["guided.provider", "guided.model", "guided.access", "guided.test"];
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const presets = {
  ollama: { id: "ollama", url: "http://localhost:11434", region: "local" },
  vllm: { id: "vllm", url: "http://localhost:8000", region: "local" },
  custom: { id: "", url: "", region: "" },
};

const secondaryBtnCls =
  "inline-flex items-center justify-center rounded-md border border-line bg-white px-4 py-2 " +
  "text-sm font-medium text-slate-700 transition hover:bg-hover disabled:opacity-45";

// Deliberately in-memory: leaving this page forgets both provider credentials
// and application keys. A real inference uses only the application key.
const STEPS_BLOCKED = ["provider", "model", "access"] as const;

export function Setup() {
  const t = useT();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [step, setStep] = useState(0);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const permissions = session.data?.permissions ?? {};
  const canProviders = "providers:read" in permissions;
  const canConfigure = "config:write" in permissions;
  const canKeys = "keys:write" in permissions;
  const canTenancyRead = "tenancy:read" in permissions;
  const canTenancyWrite = !!session.data?.permission_reach?.["tenancy:write"]?.everything;
  const canWorkspace = canTenancyWrite && !!session.data?.permission_reach?.["keys:write"]?.everything;

  const checks = useQuery({ queryKey: ["setup-checks"], queryFn: api.setupChecks, retry: false });
  const providers = useQuery({ queryKey: ["providers"], queryFn: api.providers, retry: false, enabled: canProviders });
  const providerConfig = useQuery({ queryKey: ["config-items", "providers"], queryFn: () => api.configItems("providers"), enabled: canConfigure, retry: false });
  const modelConfig = useQuery({ queryKey: ["config-items", "models"], queryFn: () => api.configItems("models"), enabled: canConfigure, retry: false });
  const options = useQuery({ queryKey: ["key-options"], queryFn: () => api.keyOptions(), enabled: canKeys, retry: false });

  const [providerChoice, setProviderChoice] = useState("");
  const selectedProvider = providerChoice || providers.data?.providers[0]?.id || "";
  const provider = providers.data?.providers.find(p => p.id === selectedProvider);
  // The deployment's default open regions; keep unknown separate from loaded
  // defaults so we never persist fallback regions if /admin/api/meta fails.
  const metaQuery = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity, retry: false });
  const priceUnit = metaQuery.data?.currency
    ? t("modelForms.priceUnit", { symbol: currencySymbol(metaQuery.data.currency) })
    : undefined;
  const defaultRegions = metaQuery.data?.open_regions;
  const defaultsKnown = defaultRegions !== undefined;
  const providerRegion = normalizeRegion(provider?.region);
  const regionClosedByDefault = !!provider && defaultsKnown && !defaultRegions.includes(providerRegion);
  const regionName = t(regionLabelKey(providerRegion));

  const [preset, setPreset] = useState<keyof typeof presets>("ollama");
  const [providerId, setProviderId] = useState("ollama");
  const [baseUrl, setBaseUrl] = useState(presets.ollama.url);
  const [region, setRegion] = useState("local");
  const [credentialMode, setCredentialMode] = useState("local");
  const [providerKey, setProviderKey] = useState("");
  const [keyReference, setKeyReference] = useState("");
  const [savedProvider, setSavedProvider] = useState("");

  const [modelChoice, setModelChoice] = useState("");
  const existingModels = (providers.data?.models ?? []).filter(m => m.provider === selectedProvider);
  const selectedModel = modelChoice || existingModels[0]?.name || "";
  const model = existingModels.find(m => m.name === selectedModel);
  const [modelName, setModelName] = useState("");
  const [upstream, setUpstream] = useState("");
  const [discoverFilter, setDiscoverFilter] = useState("");
  const [modelRevealed, setModelRevealed] = useState(false);
  const [inputPrice, setInputPrice] = useState("");
  const [outputPrice, setOutputPrice] = useState("");
  const [priceValid, setPriceValid] = useState({ input: true, output: true });
  const [subscription, setSubscription] = useState(false);
  const [unpricedAccepted, setUnpricedAccepted] = useState(false);
  const [savedModel, setSavedModel] = useState("");

  const [teamChoice, setTeamChoice] = useState("");
  const teamId = teamChoice || options.data?.teams[0]?.id || "";
  const owners = useQuery({ queryKey: ["key-options", teamId], queryFn: () => api.keyOptions(teamId), enabled: canKeys && !!teamId, retry: false });
  // Read the selected team's organization whenever the session can read
  // tenancy, even for default-open regions: an org with its own narrower
  // allowed_regions list can still block a default-open region.
  const teamsQuery = useQuery({ queryKey: ["teams"], queryFn: api.teams, enabled: !!provider && !!teamId && canTenancyRead, retry: false });
  const orgsQuery = useQuery({ queryKey: ["orgs"], queryFn: api.orgs, enabled: !!provider && !!teamId && canTenancyRead, retry: false });
  const [ownerChoice, setOwnerChoice] = useState("");
  const ownerId = ownerChoice || owners.data?.users[0]?.id || "";
  const [keyName, setKeyName] = useState("first-app");
  // Open the provider's region on the key's organization before minting.
  const [openRegion, setOpenRegion] = useState(false);
  const [created, setCreated] = useState<CreatedKey | null>(null);
  const [useExistingKey, setUseExistingKey] = useState(false);
  const [existingKey, setExistingKey] = useState("");
  const applicationKey = created?.key ?? existingKey.trim();
  const locked = !!created;

  const [workspaceType, setWorkspaceType] = useState("personal");
  const [workspaceId, setWorkspaceId] = useState("personal");
  const [workspaceName, setWorkspaceName] = useState("");
  const [workspaceOpenRegion, setWorkspaceOpenRegion] = useState(false);
  const [workspaceProgress, setWorkspaceProgress] = useState({ org: false, team: false, user: false });
  const workspaceStarted = Object.values(workspaceProgress).some(Boolean);
  const requestController = useRef<AbortController | null>(null);
  useEffect(() => () => requestController.current?.abort(), []);

  // Reset the explicit opt-ins when switching provider or team.
  useEffect(() => {
    setOpenRegion(false);
    setWorkspaceOpenRegion(false);
  }, [selectedProvider, teamId]);

  const selectedTeamRow = teamsQuery.data?.find(tm => tm.id === teamId);
  const selectedOrg = selectedTeamRow ? orgsQuery.data?.find(o => o.id === selectedTeamRow.org_id) : undefined;
  // Unknown org (not read): assume it follows the default.
  const regionClosedForKey = !!provider && (selectedOrg
    ? (selectedOrg.allowed_regions !== null
        ? !regionOpen(providerRegion, selectedOrg.allowed_regions, defaultRegions ?? [])
        : defaultsKnown && !defaultRegions.includes(providerRegion))
    : regionClosedByDefault);
  const canOpenRegion = providerRegion !== "unassigned" && !!selectedOrg && canTenancyWrite;
  const needsKnownDefaultsForMint = !defaultsKnown && (!selectedOrg || selectedOrg.allowed_regions === null);
  const waitingForOrg = canTenancyRead && !!provider && !!teamId && (teamsQuery.isFetching || orgsQuery.isFetching);

  const healthy = !!checks.data?.db_ok && checks.data.config_ok && checks.data.schema_status === "ok" && !checks.isError;
  const writableProvider = healthy && canConfigure && canProviders && !!providers.data && !providers.isError && providerConfig.data?.writable === true && !providerConfig.isError;
  const writableModel = healthy && canConfigure && canProviders && !!providers.data && !providers.isError && modelConfig.data?.writable === true && !modelConfig.isError;
  const storage = secretStorage(checks.data);
  const useLocalSecret = storage !== null && credentialMode === "local";
  let validUrl = false;
  try { const url = new URL(baseUrl); validUrl = ["http:", "https:"].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash; } catch { /* field validation */ }
  const validReference = !keyReference.trim() || /^\$\{[^\s{}]+\}$/.test(keyReference.trim());
  const needsUnpricedConsent = provider?.region !== "local" && !subscription && (inputPrice === "" || outputPrice === "");
  const providerErrors = {
    region: !region ? t("form.fieldRequired") : null,
    id: !providerId.trim() ? t("form.fieldRequired") : !identifier.test(providerId.trim()) ? t("form.errIdentifier") : null,
    url: !baseUrl.trim() ? t("form.fieldRequired") : !validUrl ? t("form.errHttpUrl") : null,
    ref: !useLocalSecret && !validReference ? t("form.errSecretRef") : null,
  };
  const providerFormValid = Object.values(providerErrors).every(e => e === null);
  const modelErrors = {
    upstream: !upstream.trim() ? t("form.fieldRequired") : null,
    name: !modelName.trim() ? t("form.fieldRequired") : !identifier.test(modelName.trim()) ? t("form.errIdentifier") : null,
    inputPrice: !priceValid.input ? t("form.errNonNegative") : null,
    outputPrice: !priceValid.output ? t("form.errNonNegative") : null,
    unpriced: needsUnpricedConsent && !unpricedAccepted ? t("form.errUnpricedConsent") : null,
  };
  const modelFormValid = Object.values(modelErrors).every(e => e === null);
  const mintErrors = {
    team: !options.data?.teams.some(tm => tm.id === teamId) ? t("form.fieldRequired") : null,
    owner: !owners.data?.users.some(u => u.id === ownerId) ? t("form.fieldRequired") : null,
    keyName: !keyName.trim() ? t("form.fieldRequired") : null,
  };
  const mintFormValid = Object.values(mintErrors).every(e => e === null);
  const workspaceIdError = !workspaceId.trim()
    ? t("form.fieldRequired")
    : !identifier.test(workspaceId.trim())
      ? t("form.errIdentifier")
      : null;

  // Which pages the navigation shows. Applied at once, like every step here.
  const chooseSet = useMutation({
    mutationFn: async (hidden: string[]) => {
      const current = await api.configValues();
      if (!current.writable) throw new Error(t("guided.readOnly"));
      const path = "access.admin_ui.hidden_pages";
      await api.saveConfigValues(
        hidden.length ? { [path]: hidden } : {},
        hidden.length ? [] : [path],
        current.revision,
      );
      await publish("reload:write" in permissions);
    },
    // Also after a refused publish: the draft changed. The sidebar reads the
    // hidden pages from the session.
    onSettled: async () => {
      qc.invalidateQueries({ queryKey: ["config-values"] });
      qc.invalidateQueries({ queryKey: ["config-items"] });
      await qc.invalidateQueries({ queryKey: ["session"] });
    },
  });

  const saveProvider = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      let id = savedProvider;
      if (!id) {
        const current = await api.configItems("providers");
        if (!current.writable) throw new Error(t("guided.readOnly"));
        const entry = {
          id: providerId.trim(),
          type: region === "local" ? "local" : "cloud",
          region,
          base_url: baseUrl.trim().replace(/\/+$/, "").replace(/\/v1$/, ""),
          protocol: "openai",
          ...(!useLocalSecret && keyReference.trim() ? { api_key: keyReference.trim() } : {}),
        };
        const saved = await api.setupProvider(entry, useLocalSecret && providerKey ? providerKey : undefined, current.revision);
        id = saved.key;
        setSavedProvider(id);
        setProviderKey("");
      }
      await api.reload();
      const live = await providers.refetch();
      if (live.isError || !live.data?.providers.some(p => p.id === id)) throw new Error(t("guided.notLive"));
      await qc.invalidateQueries({ queryKey: ["config-items"] });
      setProviderChoice(id);
      setModelChoice("");
      setDiscoverFilter("");
      setSavedProvider("");
      setStep(1);
    },
  });

  const discovery = useQuery({ queryKey: ["provider-models", selectedProvider], queryFn: () => api.providerModels(selectedProvider), enabled: false, retry: false });

  const saveModel = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      let name = savedModel;
      if (!name) {
        const current = await api.configItems("models");
        if (!current.writable) throw new Error(t("guided.readOnly"));
        const saved = await api.createConfigItem("models", {
          name: modelName.trim(),
          provider: selectedProvider,
          upstream_model: upstream.trim(),
          ...(inputPrice !== "" ? { input_price: Number(inputPrice) } : {}),
          ...(outputPrice !== "" ? { output_price: Number(outputPrice) } : {}),
          ...(subscription ? { subscription: true } : {}),
        }, current.revision);
        name = saved.key;
        setSavedModel(name);
      }
      await api.reload();
      const live = await providers.refetch();
      if (live.isError || !live.data?.models.some(m => m.name === name && m.provider === selectedProvider)) throw new Error(t("guided.notLive"));
      await qc.invalidateQueries({ queryKey: ["config-items"] });
      await qc.invalidateQueries({ queryKey: ["model-catalog"] });
      setModelChoice(name);
      setSavedModel("");
      setSubscription(false);
      setStep(2);
    },
  });

  const createWorkspace = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      if (!defaultRegions) throw new Error(t("monitoring.loadError"));
      const id = workspaceId.trim();
      const name = workspaceName.trim() || t(workspaceType === "personal" ? "guided.personal" : "guided.team");
      const userId = `${id}-app`;
      const openForWorkspace = regionClosedByDefault && providerRegion !== "unassigned" && workspaceOpenRegion;
      const allowed_regions = openForWorkspace ? effectiveRegions([...defaultRegions, providerRegion], defaultRegions) : null;
      // Create-only endpoints enforce uniqueness without a read grant. Resume
      // only confirmed writes from this attempt; a 409 never adopts a resource.
      if (!workspaceProgress.org) { await api.createOrg({ id, name, allowed_regions }); setWorkspaceProgress(p => ({ ...p, org: true })); }
      if (!workspaceProgress.team) { await api.createTeam({ id, name, org: id }); setWorkspaceProgress(p => ({ ...p, team: true })); }
      if (!workspaceProgress.user) { await api.createUser({ id: userId, org: id, type: "service", teams: { [id]: null } }); setWorkspaceProgress(p => ({ ...p, user: true })); }
      await qc.invalidateQueries({ queryKey: ["key-options"] });
      setTeamChoice(id);
      setOwnerChoice(userId);
      await qc.invalidateQueries({ queryKey: ["teams"] });
      await qc.invalidateQueries({ queryKey: ["users"] });
      await qc.invalidateQueries({ queryKey: ["orgs"] });
    },
  });

  const mintKey = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      // Atomically merge this region into the org's ceiling on the server so
      // concurrent region changes by another administrator are preserved.
      if (openRegion && regionClosedForKey && canOpenRegion && selectedOrg) {
        await api.patchOrg(selectedOrg.id, {
          add_allowed_regions: [providerRegion],
        });
        await qc.invalidateQueries({ queryKey: ["orgs"] });
      }
      const key = await api.createKey({
        team_id: teamId,
        user_id: ownerId,
        name: keyName.trim(),
        allowed_models: [selectedModel],
      });
      // Do not retain the one-time secret in React Query's mutation cache.
      setCreated(key);
      qc.invalidateQueries({ queryKey: ["keys"] });
    },
  });

  const realTest = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      const controller = new AbortController();
      requestController.current = controller;
      const timeout = window.setTimeout(() => controller.abort(), 30_000);
      try {
        const response = await fetch("/v1/chat/completions", {
          method: "POST", credentials: "omit", signal: controller.signal,
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${applicationKey}` },
          body: JSON.stringify({ model: selectedModel, messages: [{ role: "user", content: "Say hello in one short sentence." }], max_tokens: 16, stream: false }),
        });
        const data = await response.json().catch(() => null);
        const requestId = response.headers.get("x-request-id") ?? data?.error?.request_id;
        if (!response.ok || data?.error) {
          const hint = response.status === 401 ? t("guided.hint401") : response.status === 403 ? t("guided.hint403") : response.status === 429 ? t("guided.hint429") : t("guided.hintUpstream");
          throw new Error(`${response.status}${data?.error?.code ? ` ${data.error.code}` : ""}: ${data?.error?.message ?? response.statusText}. ${hint}${requestId ? ` (${requestId})` : ""}`);
        }
        const text = data?.choices?.[0]?.message?.content;
        if (typeof text !== "string" || !text.trim()) throw new Error(t("guided.emptyResponse"));
        await qc.invalidateQueries({ queryKey: ["setup-checks"] });
        await qc.invalidateQueries({ queryKey: ["setup-status"] });
        return { text, requestId: typeof requestId === "string" ? requestId : "" };
      } catch (error) {
        if (controller.signal.aborted) throw new Error(t("guided.timeout"));
        throw error;
      } finally { window.clearTimeout(timeout); requestController.current = null; }
    },
  });

  // Metering is written behind the response. Do not offer a dashboard link
  // until its shared first-run query observes the persisted success.
  const completion = useQuery({
    queryKey: ["setup-status"], queryFn: api.setupStatus, enabled: realTest.isSuccess, retry: false,
    refetchInterval: query => realTest.isSuccess && query.state.data?.first_run !== false ? 500 : false,
  });

  const busy = chooseSet.isPending || saveProvider.isPending || saveModel.isPending || createWorkspace.isPending || mintKey.isPending || realTest.isPending;
  const canAdvance = [!!provider && !savedProvider && !providers.isError && healthy, !!model && !savedModel && !providers.isError && healthy, !!applicationKey && !!model, false];
  const maxStep = !canAdvance[0] ? 0 : !canAdvance[1] ? 1 : !canAdvance[2] ? 2 : 3;
  const connectionUrl = `${window.location.origin}/v1`;
  const curl = `curl ${connectionUrl}/chat/completions \\\n  -H "Authorization: Bearer $EINFACHLLM_API_KEY" \\\n  -H 'Content-Type: application/json' \\\n  -d '${JSON.stringify({ model: selectedModel, messages: [{ role: "user", content: "Hello" }], max_tokens: 16 }).replaceAll("'", "'\\''")}'`;

  // A step is done once it and every step before it can advance: a later
  // step that happens to be satisfied is not "done" while an earlier one is
  // still open.
  const stepDone = (i: number) => (i < 3 ? i < maxStep && i !== step : realTest.isSuccess);
  // Why Next is off, said next to it rather than left to guess.
  const nextBlocked =
    step >= 3 || busy || canAdvance[step]
      ? null
      : checks.data && !healthy
        ? t("guided.nextBlocked.env")
        : t(`guided.nextBlocked.${STEPS_BLOCKED[step]}`);

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-2xl text-sm text-ink-70">{t("guided.intro")}</p>
        <button
          type="button"
          className="shrink-0 rounded-md border border-line bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-hover hover:text-slate-900"
          title={t("guided.closeHint")}
          onClick={() => { dismissSetup(); navigate("/"); }}
        >
          {t("guided.close")}
        </button>
      </div>

      {/* Broadsheet step rail */}
      <nav
        aria-label={t("guided.steps")}
        className="grid grid-cols-2 overflow-hidden rounded-md border border-line bg-white sm:grid-cols-4"
      >
        {STEPS.map((key, i) => {
          const active = i === step;
          const done = stepDone(i);
          const reachable = !busy && i <= maxStep;
          return (
            <button
              key={key}
              type="button"
              aria-current={active ? "step" : undefined}
              disabled={!reachable}
              onClick={() => setStep(i)}
              className={
                "relative flex items-center gap-2.5 border-b border-line-soft px-3.5 py-3 text-left text-sm transition sm:border-b-0 " +
                (i > 0 ? "sm:border-l sm:border-line-soft " : "") +
                (i % 2 === 1 ? "border-l border-line-soft " : "") +
                (active
                  ? "bg-accent-100/60 font-semibold text-slate-900"
                  : reachable
                    ? "text-slate-700 hover:bg-hover-soft"
                    : "text-ink-60 opacity-50")
              }
            >
              {active && <span aria-hidden="true" className="absolute inset-x-0 top-0 h-0.5 bg-accent" />}
              <span
                aria-hidden="true"
                className={
                  "flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-xs font-semibold tabular-nums " +
                  (active
                    ? "bg-accent text-slate-50"
                    : done
                      ? "bg-accent-100 text-accent-800"
                      : "border border-line text-ink-60")
                }
              >
                {done ? "✓" : i + 1}
              </span>
              <span className="min-w-0 truncate">{t(key)}</span>
            </button>
          );
        })}
      </nav>

      {/* Compact environment status strip + active selection context */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <details className="w-full">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-md border border-line-soft bg-white px-3.5 py-2 text-xs text-ink-70 transition hover:bg-hover-soft">
            <span className="flex items-center gap-2 font-medium">
              <span
                aria-hidden="true"
                className={
                  "h-2 w-2 shrink-0 rounded-full " +
                  (checks.isError || (checks.data && !healthy) ? "bg-accent2" : healthy ? "bg-accent" : "bg-slate-400")
                }
              />
              <span>{checks.data ? (healthy ? t("guided.envReady") : t("guided.envIssue")) : t("guided.environment")}</span>
              <span className="hidden text-ink-60 sm:inline">· {t("guided.environment")}</span>
            </span>
            <span className="flex flex-wrap items-center gap-1.5">
              {step > 0 && provider && (
                <Tag color={regionClosedByDefault ? "accent2" : "accent"}>
                  {provider.id} · {regionName}
                </Tag>
              )}
              {step > 1 && model && <Tag color="neutral">{model.name}</Tag>}
            </span>
          </summary>
          <Card className="mt-2">
            <QueryStatus query={checks} />
            {checks.data && (
              <p className="mt-1 text-sm text-ink-70">
                {healthy ? t("guided.environmentOk") : t("guided.environmentFail")} {checks.data.config_error}
              </p>
            )}
          </Card>
        </details>
      </div>

      {checks.isError && (
        <div role="alert" className="rounded-md border border-accent2-200 bg-accent2-100 px-3.5 py-2.5 text-sm text-accent2-800">
          {checks.error.message}
        </div>
      )}
      {checks.data && !healthy && (
        <div role="alert" className="rounded-md border border-accent2-200 bg-accent2-100 px-3.5 py-2.5 text-sm text-accent2-800">
          {t("guided.environmentFail")}
        </div>
      )}

      {step === 0 && canConfigure && (
        <Card className="space-y-3 p-5">
          <div>
            <h2 className="text-lg font-semibold">{t("usageSet.title")}</h2>
            <p className="mt-0.5 text-sm text-ink-70">{t("usageSet.hint")}</p>
          </div>
          <UsageSets
            hidden={session.data?.hidden_pages ?? []}
            disabled={busy || !healthy || providerConfig.data?.writable !== true}
            onChoose={(hidden) => chooseSet.mutate(hidden)}
          />
          {chooseSet.isError && (
            <p role="alert" className="text-sm text-danger">
              {chooseSet.error instanceof ApiError
                ? writeErrorMessage(chooseSet.error, t, "settings.saveFailed")
                : chooseSet.error.message}
            </p>
          )}
        </Card>
      )}

      {/* Step 1: Provider */}
      {step === 0 && (
        <Card className="space-y-4 p-5">
          <div className="border-b border-line-soft pb-3">
            <p className="text-[10px] uppercase tracking-[0.1em] text-accent">
              {t("guided.stepOf", { current: 1, total: 4 })}
            </p>
            <h2 className="mt-0.5 text-lg font-semibold">{t("guided.provider")}</h2>
          </div>
          {!canProviders ? <p className="text-sm text-ink-70">{t("guided.permission")}</p> : <QueryStatus query={providers} quiet />}
          {canConfigure && (
            <>
              <ConfigWriteNotice reason={providerConfig.data?.reason} />
              {providerConfig.isError && <QueryStatus query={providerConfig} />}
            </>
          )}
          {!!providers.data?.providers.length && (
            <Field label={t("guided.providerChoice")}>
              <Select
                value={selectedProvider}
                disabled={locked || busy || !!savedProvider || !!savedModel || providers.isError}
                onChange={e => { setProviderChoice(e.target.value); setModelChoice(""); setDiscoverFilter(""); realTest.reset(); }}
              >
                <option value="">{t("common.select")}</option>
                {(providers.data?.providers ?? []).map(p => <option key={p.id} value={p.id}>{p.id}</option>)}
                {writableProvider && <option value="__new">{t("guided.addProvider")}</option>}
              </Select>
            </Field>
          )}
          {(!!savedProvider || selectedProvider === "__new" || (!selectedProvider && writableProvider)) && (
            <Form
              valid={!!savedProvider || providerFormValid}
              onSubmit={() => saveProvider.mutate()}
              className="space-y-4 rounded-md border border-line-soft bg-slate-50 p-4"
              ariaLabel={t("guided.addProvider")}
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("guided.preset")}>
                  <Select
                    value={preset}
                    disabled={busy || !!savedProvider}
                    onChange={e => {
                      const kind = e.target.value as keyof typeof presets;
                      setPreset(kind);
                      setProviderId(presets[kind].id);
                      setBaseUrl(presets[kind].url);
                      setRegion(presets[kind].region);
                      setProviderKey("");
                      setKeyReference("");
                    }}
                  >
                    <option value="ollama">Ollama</option>
                    <option value="vllm">vLLM</option>
                    <option value="custom">{t("guided.custom")}</option>
                  </Select>
                </Field>
                <Field label={t("guided.region")} required error={providerErrors.region}>
                  <Select value={region} disabled={busy || !!savedProvider} onChange={e => setRegion(e.target.value)}>
                    <option value="">{t("common.select")}</option>
                    {OPENABLE_REGIONS.map(r => <option key={r} value={r}>{t(regionLabelKey(r))}</option>)}
                  </Select>
                </Field>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("guided.providerId")} required error={providerErrors.id}>
                  <Input value={providerId} maxLength={64} disabled={busy || !!savedProvider} onChange={e => setProviderId(e.target.value)} />
                </Field>
                <Field label={t("guided.providerUrl")} required error={providerErrors.url}>
                  <Input value={baseUrl} maxLength={2048} disabled={busy || !!savedProvider} onChange={e => setBaseUrl(e.target.value)} />
                </Field>
              </div>
              <p className="text-xs text-ink-60">{t("guided.localHint")}</p>
              {storage && (
                <Field label={t("guided.credentialMode")}>
                  <Select value={credentialMode} disabled={busy || !!savedProvider} onChange={e => { setCredentialMode(e.target.value); setProviderKey(""); }}>
                    <option value="local">{storage === "encrypted" ? t("guided.encryptedSecret") : t("guided.localSecret")}</option>
                    <option value="reference">{t("guided.reference")}</option>
                  </Select>
                </Field>
              )}
              {useLocalSecret ? (
                <Field
                  label={t("guided.providerKey")}
                  hint={storage === "encrypted" ? t("guided.secretNoticeEncrypted") : t("guided.secretNotice")}
                >
                  <Input type="password" autoComplete="new-password" value={providerKey} maxLength={8192} disabled={busy || !!savedProvider} onChange={e => setProviderKey(e.target.value)} />
                </Field>
              ) : (
                <Field label={t("guided.reference")} error={providerErrors.ref} hint={t("guided.referenceHint")}>
                  <Input value={keyReference} maxLength={256} placeholder="${PROVIDER_API_KEY}" disabled={busy || !!savedProvider} onChange={e => setKeyReference(e.target.value)} />
                </Field>
              )}
              {!!region && defaultsKnown && !defaultRegions.includes(region) && (
                <p className="rounded-md border border-amber-500/40 bg-amber-100 px-3 py-2 text-xs text-amber-700">
                  {t("guided.regionNotDefault", { region: t(regionLabelKey(region)) })}
                </p>
              )}
              {!!savedProvider && <p role="status" className="text-sm text-ink-70">{t("guided.savedReload")}</p>}
              <div className="pt-1">
                <Button type="submit" disabled={busy || locked || !writableProvider}>
                  {savedProvider ? t("guided.retryReload") : t("guided.saveProvider")}
                </Button>
              </div>
              {saveProvider.isError && <p role="alert" className="text-sm text-danger">{saveProvider.error.message}</p>}
            </Form>
          )}
          {!writableProvider && !provider && !providers.isFetching && <p className="text-sm text-ink-70">{t("guided.readOnly")}</p>}
        </Card>
      )}

      {/* Step 2: Model */}
      {step === 1 && (
        <Card className="space-y-4 p-5">
          <div className="flex flex-wrap items-end justify-between gap-3 border-b border-line-soft pb-3">
            <div>
              <p className="text-[10px] uppercase tracking-[0.1em] text-accent">
                {t("guided.stepOf", { current: 2, total: 4 })}
              </p>
              <h2 className="mt-0.5 text-lg font-semibold">{t("guided.model")}</h2>
              <p className="mt-1 text-xs text-ink-60">{t("guided.provider")}: <span className="font-mono text-slate-900">{selectedProvider}</span></p>
            </div>
            <button
              type="button"
              className={secondaryBtnCls}
              disabled={discovery.isFetching || busy}
              onClick={() => discovery.refetch()}
            >
              {t("guided.discover")}
            </button>
          </div>
          {discovery.isError && <p role="alert" className="text-sm text-danger">{discovery.error.message}</p>}
          {discovery.data && (
            <p
              role="status"
              className={
                "rounded-md border px-3 py-2 text-sm " +
                (discovery.data.status === "ok"
                  ? "border-accent-200 bg-accent-100/60 text-accent-800"
                  : "border-amber-500/40 bg-amber-100 text-amber-700")
              }
            >
              {t(`providers.health.${discovery.data.status}`)}
              {discovery.data.http_status ? ` (HTTP ${discovery.data.http_status})` : ""}.{" "}
              {discovery.data.status !== "ok" ? t("guided.discoveryFailed") : !discovery.data.models.length ? t("guided.discoveryEmpty") : t("guided.discoveryOk")}
            </p>
          )}
          {(discovery.isError || (discovery.data && discovery.data.status !== "ok")) && (
            <p className="text-xs text-ink-70">
              {t("guided.repairHint")} <a className="text-accent underline" href="/admin/app/providers">{t("guided.repairProvider")}</a>
            </p>
          )}
          {canConfigure && (
            <>
              <ConfigWriteNotice reason={modelConfig.data?.reason} />
              {modelConfig.isError && <QueryStatus query={modelConfig} />}
            </>
          )}
          <Field label={t("guided.modelChoice")}>
            <Select value={selectedModel} disabled={locked || busy || !!savedModel} onChange={e => { setModelChoice(e.target.value); realTest.reset(); }}>
              <option value="">{t("common.select")}</option>
              {existingModels.map(m => <option key={m.name} value={m.name}>{m.name}</option>)}
              {writableModel && <option value="__new">{t("guided.addModel")}</option>}
            </Select>
          </Field>
          {(!!savedModel || selectedModel === "__new" || (!selectedModel && writableModel)) && (
            <Form
              valid={!!savedModel || modelFormValid}
              onSubmit={() => saveModel.mutate()}
              className="space-y-4 rounded-md border border-line-soft bg-slate-50 p-4"
              ariaLabel={t("guided.addModel")}
            >
              <RevealOnSubmit onReveal={() => setModelRevealed(true)} />
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("guided.upstream")} required error={modelErrors.upstream}>
                  <Input value={upstream} maxLength={256} disabled={busy || !!savedModel} onChange={e => setUpstream(e.target.value)} />
                </Field>
                <Field label={t("guided.modelName")} required error={modelErrors.name}>
                  <Input value={modelName} maxLength={64} disabled={busy || !!savedModel} onChange={e => setModelName(e.target.value)} />
                </Field>
              </div>
              {discovery.data?.status === "ok" && discovery.data.models.length > 0 && !savedModel && (
                <div className="space-y-2 rounded-md border border-line-soft bg-white p-3">
                  {(discovery.data.models.length > 12 || discoverFilter.length > 0) && (
                    <div className="max-w-xs">
                      <Input
                        value={discoverFilter}
                        onChange={e => setDiscoverFilter(e.target.value)}
                        placeholder={t("modelForms.discoverFilter")}
                        aria-label={t("modelForms.discoverFilter")}
                      />
                    </div>
                  )}
                  <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto">
                    {discovery.data.models
                      .filter(m => !discoverFilter.trim() || m.toLowerCase().includes(discoverFilter.trim().toLowerCase()))
                      .map(name => (
                        <ToggleChip
                          key={name}
                          pressed={upstream === name}
                          disabled={busy}
                          onToggle={() => {
                            setUpstream(name);
                            if (!modelName.trim()) {
                              const suggested = name.replace(/[^a-zA-Z0-9_-]+/g, "-").replace(/^[^a-zA-Z0-9]+/, "").slice(0, 64);
                              if (suggested) setModelName(suggested);
                            }
                          }}
                        >
                          <span className="font-mono">{name}</span>
                        </ToggleChip>
                      ))}
                  </div>
                </div>
              )}

              <label className="flex items-start gap-2.5 rounded-md border border-line-soft bg-white p-3 text-sm">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-accent"
                  checked={subscription}
                  disabled={busy || !!savedModel}
                  onChange={e => setSubscription(e.target.checked)}
                />
                <span className="space-y-0.5">
                  <span className="block font-medium text-slate-900">{t("guided.subscription")}</span>
                  <span className="block text-xs text-ink-60">{t("guided.subscriptionHint")}</span>
                </span>
              </label>

              <div className={"grid gap-3 sm:grid-cols-2 transition-opacity " + (subscription ? "opacity-55" : "")}>
                <Field label={t("guided.inputPrice")} error={modelErrors.inputPrice}>
                  <Input
                    type="number"
                    min={0}
                    step="any"
                    unit={priceUnit}
                    value={inputPrice}
                    disabled={busy || !!savedModel}
                    onChange={e => {
                      setInputPrice(e.target.value);
                      setPriceValid(p => ({ ...p, input: e.target.validity.valid && (e.target.value === "" || Number.isFinite(e.target.valueAsNumber)) }));
                    }}
                  />
                </Field>
                <Field label={t("guided.outputPrice")} error={modelErrors.outputPrice}>
                  <Input
                    type="number"
                    min={0}
                    step="any"
                    unit={priceUnit}
                    value={outputPrice}
                    disabled={busy || !!savedModel}
                    onChange={e => {
                      setOutputPrice(e.target.value);
                      setPriceValid(p => ({ ...p, output: e.target.validity.valid && (e.target.value === "" || Number.isFinite(e.target.valueAsNumber)) }));
                    }}
                  />
                </Field>
              </div>
              {needsUnpricedConsent && (
                <div data-invalid={modelErrors.unpriced ? "" : undefined}>
                  <label className="flex items-start gap-2.5 rounded-md border border-amber-500/40 bg-amber-100 p-3 text-sm text-amber-700">
                    <input
                      type="checkbox"
                      className="mt-0.5 accent-accent"
                      checked={unpricedAccepted}
                      disabled={busy || !!savedModel}
                      aria-invalid={modelRevealed && !!modelErrors.unpriced ? true : undefined}
                      aria-describedby={modelRevealed && modelErrors.unpriced ? "setup-unpriced-error" : undefined}
                      onChange={e => setUnpricedAccepted(e.target.checked)}
                    />
                    <span>{t("guided.unpriced")}</span>
                  </label>
                  {modelRevealed && modelErrors.unpriced && (
                    <p id="setup-unpriced-error" className="mt-1 text-xs text-danger">{modelErrors.unpriced}</p>
                  )}
                </div>
              )}
              {!!savedModel && <p role="status" className="text-sm text-ink-70">{t("guided.savedReload")}</p>}
              <div className="pt-1">
                <Button type="submit" disabled={busy || locked || !writableModel}>
                  {savedModel ? t("guided.retryReload") : t("guided.saveModel")}
                </Button>
              </div>
              {saveModel.isError && <p role="alert" className="text-sm text-danger">{saveModel.error.message}</p>}
            </Form>
          )}
          {!writableModel && !model && <p className="text-sm text-ink-70">{t("guided.readOnly")}</p>}
        </Card>
      )}

      {/* Step 3: Application access */}
      {step === 2 && (
        <Card className="space-y-4 p-5">
          <p className="text-[10px] uppercase tracking-[0.1em] text-accent">
            {t("guided.stepOf", { current: 3, total: 4 })}
          </p>
          <h2 className="!mt-0.5 border-b border-line-soft pb-3 text-lg font-semibold">{t("guided.access")}</h2>
          <p className="text-sm text-ink-70">{t("guided.accessHint")}</p>
          {!created && (
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="accent-accent"
                checked={useExistingKey}
                onChange={e => { setUseExistingKey(e.target.checked); setExistingKey(""); realTest.reset(); }}
              />
              {t("guided.existingKey")}
            </label>
          )}
          {useExistingKey && !created ? (
            <Field label={t("guided.applicationKey")}>
              <Input type="password" autoComplete="new-password" value={existingKey} maxLength={8192} onChange={e => { setExistingKey(e.target.value); realTest.reset(); }} />
            </Field>
          ) : (
            <>
              {canKeys ? <QueryStatus query={options} /> : <p className="text-sm text-ink-70">{t("guided.permission")}</p>}
              <QueryStatus query={metaQuery} quiet />
              {canTenancyRead && <QueryStatus query={teamsQuery} quiet />}
              {canTenancyRead && <QueryStatus query={orgsQuery} quiet />}
              {!!options.data?.teams.length && (
                <Form
                  valid={mintFormValid}
                  onSubmit={() => mintKey.mutate()}
                  className="space-y-4 rounded-md border border-line-soft bg-slate-50 p-4"
                  ariaLabel={t("guided.mintKey")}
                >
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field label={t("common.team")} required error={mintErrors.team}>
                      <Select value={teamId} disabled={locked || busy || options.isError} onChange={e => { setTeamChoice(e.target.value); setOwnerChoice(""); }}>
                        <option value="">{t("common.select")}</option>
                        {options.data.teams.map(tm => <option key={tm.id} value={tm.id}>{tm.name}</option>)}
                      </Select>
                    </Field>
                    <Field label={t("guided.keyOwner")} required error={mintErrors.owner}>
                      <Select value={ownerId} disabled={locked || busy || owners.isError || owners.isFetching} onChange={e => setOwnerChoice(e.target.value)}>
                        <option value="">{t("common.select")}</option>
                        {(owners.data?.users ?? []).map(u => <option key={u.id} value={u.id}>{u.id}</option>)}
                      </Select>
                    </Field>
                    <Field label={t("guided.keyName")} required error={mintErrors.keyName}>
                      <Input value={keyName} maxLength={128} disabled={locked || busy} onChange={e => setKeyName(e.target.value)} />
                    </Field>
                  </div>

                  {regionClosedForKey && !created && (
                    <div className="space-y-2 rounded-md border border-amber-500/40 bg-amber-100 p-3 text-sm text-amber-700">
                      <div className="flex items-center gap-2 font-medium">
                        <Tag color="accent2">{t("guided.regionTitle", { region: regionName })}</Tag>
                      </div>
                      <p className="text-xs">{t("guided.regionHint")}</p>
                      {providerRegion === "unassigned" ? (
                        <p className="text-xs font-medium">{t("guided.regionUnassigned")}</p>
                      ) : !canOpenRegion ? (
                        <p className="text-xs font-medium">
                          {t("guided.regionOrgBlocked", { org: selectedOrg?.name ?? selectedOrg?.id ?? t("guided.regionTheOrg"), region: regionName })}
                        </p>
                      ) : (
                        <label className="flex items-start gap-2 pt-0.5 text-sm font-medium text-slate-900">
                          <input
                            type="checkbox"
                            className="mt-0.5 accent-accent"
                            checked={openRegion}
                            disabled={locked || busy}
                            onChange={e => setOpenRegion(e.target.checked)}
                          />
                          <span>{t("guided.regionOpenForOrg", { org: selectedOrg?.name ?? "", region: regionName })}</span>
                        </label>
                      )}
                    </div>
                  )}

                  {!created && (
                    <div>
                      <Button
                        type="submit"
                        disabled={busy || !canKeys || options.isError || owners.isError || owners.isFetching || needsKnownDefaultsForMint || waitingForOrg || !model}
                      >
                        {t("guided.mintKey")}
                      </Button>
                    </div>
                  )}
                </Form>
              )}
              {!!teamId && owners.isError && <QueryStatus query={owners} />}
              {canKeys && !options.isFetching && !options.isError && (options.data?.teams.length === 0 || (workspaceStarted && !workspaceProgress.user)) && (
                <div className="space-y-3 rounded-md border border-line-soft bg-slate-50 p-4">
                  {canWorkspace ? (
                    <Form
                      valid={workspaceIdError === null}
                      onSubmit={() => createWorkspace.mutate()}
                      className="space-y-3"
                      ariaLabel={t("guided.createWorkspace")}
                    >
                      <p className="text-sm text-ink-70">{t("guided.workspaceHint")}</p>
                      <div className="grid gap-3 sm:grid-cols-3">
                        <Field label={t("guided.workspaceType")}>
                          <Select value={workspaceType} disabled={busy || workspaceStarted} onChange={e => { setWorkspaceType(e.target.value); setWorkspaceId(e.target.value === "personal" ? "personal" : "my-team"); }}>
                            <option value="personal">{t("guided.personal")}</option>
                            <option value="team">{t("guided.team")}</option>
                          </Select>
                        </Field>
                        <Field label={t("guided.workspaceId")} required error={workspaceIdError}>
                          <Input value={workspaceId} maxLength={60} disabled={busy || workspaceStarted} onChange={e => setWorkspaceId(e.target.value)} />
                        </Field>
                        <Field label={t("guided.workspaceName")}>
                          <Input value={workspaceName} maxLength={128} disabled={busy || workspaceStarted} onChange={e => setWorkspaceName(e.target.value)} />
                        </Field>
                      </div>
                      {regionClosedByDefault && providerRegion !== "unassigned" && (
                        <label className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-100 p-3 text-sm text-slate-900">
                          <input
                            type="checkbox"
                            className="mt-0.5 accent-accent"
                            checked={workspaceOpenRegion}
                            disabled={busy || workspaceStarted}
                            onChange={e => setWorkspaceOpenRegion(e.target.checked)}
                          />
                          <span>{t("guided.regionOpenForWorkspace", { region: regionName })}</span>
                        </label>
                      )}
                      <div>
                        <Button type="submit" disabled={busy || !defaultsKnown}>
                          {t("guided.createWorkspace")}
                        </Button>
                      </div>
                      {createWorkspace.isError && <p role="alert" className="text-sm text-danger">{createWorkspace.error.message}</p>}
                    </Form>
                  ) : (
                    <p className="text-sm text-ink-70">{t("guided.noWorkspace")}</p>
                  )}
                </div>
              )}
              {mintKey.isError && <p role="alert" className="text-sm text-danger">{mintKey.error.message}</p>}
              {created && (
                <p role="status" className="rounded-md border border-accent-200 bg-accent-100/60 px-3 py-2 text-sm text-accent-800">
                  {t("guided.keyCreated")}
                </p>
              )}
            </>
          )}
          <p className="text-xs text-ink-60">{t("guided.keyMemory")}</p>
        </Card>
      )}

      {/* Step 4: Test connection & connect application */}
      {step === 3 && (
        <div className="space-y-4">
          <Card className="space-y-4 p-5">
            <div className="border-b border-line-soft pb-3">
              <p className="text-[10px] uppercase tracking-[0.1em] text-accent">
                {t("guided.stepOf", { current: 4, total: 4 })}
              </p>
              <h2 className="mt-0.5 text-lg font-semibold">{t("guided.test")}</h2>
            </div>
            <p className="text-sm text-ink-70">{t("guided.testHint")}</p>
            <div>
              <Button disabled={busy || !applicationKey || !model} onClick={() => realTest.mutate()}>
                {realTest.isPending ? t("common.loading") : t("guided.runTest")}
              </Button>
            </div>
            {realTest.isError && (
              <div role="alert" className="rounded-md border border-accent2-200 bg-accent2-100 p-3.5 text-sm break-words text-accent2-800">
                {realTest.error.message}
              </div>
            )}
            {realTest.isSuccess && (
              <div role="status" className="space-y-2 rounded-md border border-accent-200 bg-accent-100/60 p-3.5 text-sm">
                <p className="font-semibold text-accent-800">{t("guided.testSuccess")}</p>
                <p className="text-slate-900">{realTest.data.text}</p>
                {realTest.data.requestId && <p className="break-all font-mono text-xs text-ink-60">{realTest.data.requestId}</p>}
              </div>
            )}
          </Card>

          <Card className="space-y-4 p-5">
            <h2 className="border-b border-line-soft pb-3 text-lg font-semibold">{t("guided.connection")}</h2>
            <div className="divide-y divide-line-soft rounded-md border border-line-soft bg-slate-50 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
                <div className="min-w-0">
                  <span className="block text-[11px] uppercase tracking-[0.06em] text-ink-60">{t("guided.baseUrl")}</span>
                  <code className="break-all font-mono text-xs text-slate-900">{connectionUrl}</code>
                </div>
                <CopyButton text={connectionUrl} />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
                <div className="min-w-0">
                  <span className="block text-[11px] uppercase tracking-[0.06em] text-ink-60">{t("guided.model")}</span>
                  <code className="break-all font-mono text-xs text-slate-900">{selectedModel}</code>
                </div>
                <CopyButton text={selectedModel} />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
                <div className="min-w-0">
                  <span className="block text-[11px] uppercase tracking-[0.06em] text-ink-60">{t("guided.applicationKey")}</span>
                  <code className="break-all font-mono text-xs text-slate-900">{applicationKey}</code>
                </div>
                <CopyButton text={applicationKey} />
              </div>
            </div>
            <p className="text-xs text-ink-60">{t("guided.keyMemory")}</p>
            <div className="overflow-hidden rounded-md border border-line-soft bg-slate-50">
              <div className="flex items-center justify-between border-b border-line-soft px-3.5 py-1.5">
                <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-ink-60">curl</span>
                <CopyButton text={curl} label={t("guided.copyCurl")} />
              </div>
              <pre className="overflow-x-auto p-3.5 font-mono text-xs text-slate-800">{curl}</pre>
            </div>
            <p className="text-xs text-ink-60">{t("guided.curlHint")}</p>
            {realTest.isSuccess && (
              completion.data?.first_run === false && !completion.isError ? (
                <div className="border-t border-line-soft pt-3">
                  <a
                    className="btn inline-flex items-center justify-center rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-50 transition hover:bg-accent-600"
                    href="/admin/app/"
                  >
                    {t("guided.dashboard")}
                  </a>
                </div>
              ) : (
                <div className="border-t border-line-soft pt-3 text-sm text-ink-70">
                  <p role="status">{t("guided.waitingMetering")}</p>
                  {completion.isError && <QueryStatus query={completion} />}
                </div>
              )
            )}
          </Card>
        </div>
      )}

      <div className="flex items-center justify-between border-t border-line-soft pt-3">
        <button type="button" className={secondaryBtnCls} disabled={step === 0 || busy} onClick={() => setStep(s => s - 1)}>
          {t("setup.back")}
        </button>
        <div className="flex items-center gap-3">
          {nextBlocked && (
            <p id="setup-next-reason" className="text-xs text-ink-60">
              {nextBlocked}
            </p>
          )}
          <Button
            disabled={busy || !canAdvance[step]}
            aria-describedby={nextBlocked ? "setup-next-reason" : undefined}
            onClick={() => setStep(s => s + 1)}
          >
            {t("setup.next")}
          </Button>
        </div>
      </div>
    </div>
  );
}
