import { Fragment, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, ApiError, canWriteKey, type ApiKeyRow, type CreatedKey, type CreateKeyInput } from "../api";
import { ConnectClient } from "../components/ConnectClient";
import { QueryStatus } from "../components/QueryStatus";
import { Button, Card, copyText, Empty, Field, FormSection, Input, Kpi, rowCls, rowStaticCls, Seg, Select, Th, THead } from "../components/ui";
import { Form, FormActions, FormHeader, RevealOnSubmit, useUnsavedGuard } from "../components/form";
import { ScopePicker, scopeInvalid, scopeValue, type ScopeMode } from "../components/ScopePicker";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { useUrlText } from "../lib/urlState";
import { useConfirm } from "../components/confirm";

const EMPTY = {
  team_id: "",
  user_id: "",
  name: "",
  models: [] as string[],
  mcpServers: [] as string[],
  a2aAgents: [] as string[],
  expires: "",
  audit_content: false,
  risk_class: "",
  use_case: "",
  ips: "",
  credential: "secret" as "secret" | "workload",
  workloadIssuer: "",
  workloadSubject: "",
  delegationIssuer: "",
  delegationClient: "",
};

// Split a free-text IP allowlist field (comma / whitespace / newline separated)
// into normalized entries. The backend validates each against ipaddress.
const parseIps = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

function CreateKeyForm({
  onCreated,
  onCancel,
}: {
  onCreated: (k: CreatedKey) => void;
  /** Absent while the form is the page's only way forward (no key yet). */
  onCancel?: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const reach = session.data?.permission_reach?.["keys:write"];
  const catalog = useQuery({ queryKey: ["model-catalog"], queryFn: api.modelCatalog });
  const mcpCatalog = useQuery({ queryKey: ["mcp-catalog"], queryFn: api.mcpCatalog });
  const a2aCatalog = useQuery({ queryKey: ["a2a-catalog"], queryFn: api.a2aCatalog });
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta });
  const maxLifetimeDays = meta.data?.max_key_lifetime_days ?? null;
  // Workload identity is offered only when an issuer is configured.
  const workloadIssuers = meta.data?.workload_issuers ?? [];
  // Stage B: binding the key to the agent's client id at a delegation issuer.
  const delegationIssuers = meta.data?.delegation_issuers ?? [];
  const [form, setForm] = useState({ ...EMPTY });
  const options = useQuery({
    queryKey: ["key-options", form.team_id],
    queryFn: () => api.keyOptions(form.team_id),
    retry: false,
  });

  const selfUser = session.data?.user_id ?? "";
  const teamInReach = !!reach && (reach.everything || reach.teams.includes(form.team_id));
  const ownIn = reach?.own_in ?? [];
  // Before a team is picked, a caller whose only key rights are per-team
  // `own` grants is still self-service: every team they can pick is one of those.
  const ownInOnly = !!reach && !reach.everything && reach.teams.length === 0 && ownIn.length > 0;
  const selfService =
    !!reach &&
    (reach.own || ownIn.includes(form.team_id) || (!form.team_id && ownInOnly)) &&
    !teamInReach;
  const availableTeams = options.data?.teams ?? [];
  const eligibleUsers = options.data?.users ?? [];
  // A choice of one is no choice: pre-fill it, so a small install (one team,
  // one user) asks only for the key's name. Never overwrites a pick.
  const onlyTeam = availableTeams.length === 1 ? availableTeams[0].id : "";
  const onlyUser = eligibleUsers.length === 1 ? eligibleUsers[0].id : "";
  useEffect(() => {
    if (options.isFetching) return;
    if (!form.team_id && onlyTeam) setForm((f) => (f.team_id ? f : { ...f, team_id: onlyTeam }));
    else if (form.team_id && !selfService && !form.user_id && onlyUser)
      setForm((f) => (f.user_id ? f : { ...f, user_id: onlyUser }));
  }, [options.isFetching, onlyTeam, onlyUser, form.team_id, form.user_id, selfService]);
  // Model + alias names from the catalog (catalog:read — every minting role has it).
  const allModels = (catalog.data ?? []).map((m) => m.name);
  // MCP servers the key may reach via /mcp; empty = all. Hidden entirely
  // when no servers are configured (the gateway is off).
  const allMcpServers = (mcpCatalog.data ?? []).map((s) => s.id);
  // A2A agents the key may reach via /a2a; empty = all. Hidden entirely when no
  // agents are configured (the gateway is off). There is no skill-level picker:
  // A2A carries no skill selector, so it could not be enforced.
  const allA2aAgents = (a2aCatalog.data ?? []).map((a) => a.id);

  const isWorkload = !selfService && form.credential === "workload" && workloadIssuers.length > 0;
  // "All" is a choice of its own, not an empty chip row (ScopePicker).
  const [modelsMode, setModelsMode] = useState<ScopeMode>("all");
  const [mcpMode, setMcpMode] = useState<ScopeMode>("all");
  const [a2aMode, setA2aMode] = useState<ScopeMode>("all");
  const [expiryPreset, setExpiryPreset] = useState("none");
  // Team and user are pre-filled when there is only one choice, so a value
  // there counts as the operator's input only once they picked it by hand.
  // Every other field counts: credential, workload and delegation input too.
  const [whoPicked, setWhoPicked] = useState(false);
  const dirty =
    whoPicked ||
    JSON.stringify({ ...form, team_id: "", user_id: "" }) !== JSON.stringify({ ...EMPTY, team_id: "", user_id: "" }) ||
    modelsMode !== "all" ||
    mcpMode !== "all" ||
    a2aMode !== "all";
  const leave = useUnsavedGuard(dirty);
  const request = (): CreateKeyInput => ({
        team_id: form.team_id,
        user_id: selfService ? selfUser : form.user_id,
        name: form.name.trim(),
        allowed_models: scopeValue(modelsMode, form.models),
        allowed_mcp_servers: scopeValue(mcpMode, form.mcpServers),
        allowed_a2a_agents: scopeValue(a2aMode, form.a2aAgents),
        audit_content: form.audit_content,
        risk_class: selfService ? null : (form.risk_class || null),
        use_case: selfService ? null : (form.use_case.trim() || null),
        ip_allowlist: parseIps(form.ips),
        // A date input gives YYYY-MM-DD; treat it as end-of-day UTC.
        expires_at: form.expires ? `${form.expires}T23:59:59Z` : null,
        ...(isWorkload
          ? { workload: { issuer: form.workloadIssuer, subject: form.workloadSubject.trim() } }
          : {}),
        ...(!selfService && form.delegationIssuer && form.delegationClient.trim()
          ? {
              delegation_client: {
                issuer: form.delegationIssuer,
                client_id: form.delegationClient.trim(),
              },
            }
          : {}),
  });
  const create = useMutation({
    // Do not retain the one-time secret in React Query's mutation cache.
    gcTime: 0,
    mutationFn: () => api.createKey(request()),
    onSuccess: (k) => {
      onCreated(k);
      setForm({ ...EMPTY });
      setModelsMode("all");
      setMcpMode("all");
      setA2aMode("all");
      setExpiryPreset("none");
      setWhoPicked(false);
      qc.invalidateQueries({ queryKey: ["keys"] });
    },
  });

  const ready =
    !options.isFetching &&
    !options.isError &&
    availableTeams.some((team) => team.id === form.team_id) &&
    eligibleUsers.some((user) => user.id === (selfService ? selfUser : form.user_id)) &&
    !!form.name.trim() &&
    (!isWorkload || (!!form.workloadIssuer && !!form.workloadSubject.trim())) &&
    // A delegation binding is both fields or neither.
    (selfService || !form.delegationIssuer === !form.delegationClient.trim()) &&
    !scopeInvalid(modelsMode, form.models) &&
    !scopeInvalid(mcpMode, form.mcpServers) &&
    !scopeInvalid(a2aMode, form.a2aAgents);
  // The server caps a key at now + max days, and the key is sent as expiring
  // at 23:59:59Z of the chosen date: the last allowed date is the one whose
  // end of day still falls inside the cap.
  const lastAllowedDate = (() => {
    if (maxLifetimeDays === null) return null;
    const limit = Date.now() + maxLifetimeDays * 86_400_000;
    const d = new Date(limit);
    const endOfDay = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 23, 59, 59);
    const day = endOfDay <= limit ? d : new Date(limit - 86_400_000);
    return day.toISOString().slice(0, 10);
  })();
  const today = new Date();
  const presetDate = (days: number) => {
    const d = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() + days));
    return d.toISOString().slice(0, 10);
  };
  const errors = {
    team: form.team_id ? null : t("keys.errTeam"),
    user: selfService || form.user_id ? null : t("keys.errUser"),
    name: form.name.trim() ? null : t("keys.errName"),
    workloadIssuer: isWorkload && !form.workloadIssuer ? t("form.fieldRequired") : null,
    workloadSubject: isWorkload && !form.workloadSubject.trim() ? t("form.fieldRequired") : null,
    delegationClient:
      !selfService && form.delegationIssuer && !form.delegationClient.trim()
        ? t("form.fieldRequired")
        : null,
    // One check for the message and for Save/Copy: the shared form turns
    // native validation off, so the date input's min/max decide nothing.
    expires:
      // The key is sent as expiring at 23:59:59Z of the date, so today is
      // still a future expiry.
      expiryPreset === "custom" && (!form.expires || form.expires < presetDate(0))
        ? t("keys.errExpiry")
        : lastAllowedDate !== null && form.expires > lastAllowedDate
          ? t("keys.errExpiryMax", { date: lastAllowedDate })
          : null,
  };
  const valid = ready && errors.expires === null;
  const [revealed, setRevealed] = useState(false);
  const restrictions =
    (modelsMode === "only" ? 1 : 0) +
    (mcpMode === "only" ? 1 : 0) +
    (a2aMode === "only" ? 1 : 0) +
    (form.ips.trim() ? 1 : 0) +
    (form.expires ? 1 : 0);
  const PRESETS = [30, 90, 365].filter((days) => lastAllowedDate === null || presetDate(days) <= lastAllowedDate);
  const pickPreset = (preset: string) => {
    setExpiryPreset(preset);
    if (preset === "none") setForm((f) => ({ ...f, expires: "" }));
    else if (preset !== "custom") setForm((f) => ({ ...f, expires: presetDate(Number(preset)) }));
  };

  return (
    <Form
      valid={valid}
      onSubmit={() => create.mutate()}
      className="max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("keys.createTitle")}
    >
      <FormHeader
        title={t("keys.createTitle")}
        onClose={onCancel ? () => leave(onCancel) : undefined}
        pending={create.isPending}
      />
      <RevealOnSubmit onReveal={() => setRevealed(true)} />
      {options.isError && (
        <div className="px-4 pt-3">
          <QueryStatus query={options} quiet />
        </div>
      )}

      <FormSection title={t("keys.sectionWho")} description={t("keys.sectionWhoHint")}>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label={t("common.team")} required error={errors.team}>
            <Select
              value={form.team_id}
              onChange={(e) => {
                setWhoPicked(true);
                setForm({ ...form, team_id: e.target.value, user_id: "" });
              }}
            >
              <option value="">{t("keys.selectTeam")}</option>
              {availableTeams.map((team) => (
                <option key={team.id} value={team.id}>
                  {team.name === team.id ? team.id : `${team.name} (${team.id})`}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t("common.user")} required error={errors.user}>
            {selfService ? (
              <Input value={selfUser} disabled />
            ) : (
              <Select
                value={form.user_id}
                onChange={(e) => {
                  setWhoPicked(true);
                  setForm({ ...form, user_id: e.target.value });
                }}
                disabled={!form.team_id || options.isFetching || options.isError}
              >
                <option value="">{t("keys.selectUser")}</option>
                {eligibleUsers.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.id}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("keys.keyName")} required error={errors.name} hint={t("keys.keyNameHint")}>
            <Input
              placeholder={t("keys.keyNamePlaceholder")}
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          {!selfService && workloadIssuers.length > 0 && (
            <Field label={t("keys.credential")}>
              <Select
                value={form.credential}
                onChange={(e) =>
                  setForm({ ...form, credential: e.target.value as "secret" | "workload" })
                }
              >
                <option value="secret">{t("keys.credentialSecret")}</option>
                <option value="workload">{t("keys.credentialWorkload")}</option>
              </Select>
            </Field>
          )}
          {isWorkload && (
            <>
              <Field label={t("keys.workloadIssuer")} required error={errors.workloadIssuer}>
                <Select
                  value={form.workloadIssuer}
                  onChange={(e) => setForm({ ...form, workloadIssuer: e.target.value })}
                >
                  <option value="">{t("keys.selectWorkloadIssuer")}</option>
                  {workloadIssuers.map((id) => (
                    <option key={id}>{id}</option>
                  ))}
                </Select>
              </Field>
              <Field
                label={t("keys.workloadSubject")}
                required
                error={errors.workloadSubject}
                hint={t("keys.workloadHint")}
              >
                <Input
                  placeholder="e.g. system:serviceaccount:agents:support-bot"
                  value={form.workloadSubject}
                  onChange={(e) => setForm({ ...form, workloadSubject: e.target.value })}
                />
              </Field>
            </>
          )}
          {!selfService && delegationIssuers.length > 0 && (
            <>
              <Field label={t("keys.delegationIssuer")}>
                <Select
                  value={form.delegationIssuer}
                  onChange={(e) => setForm({ ...form, delegationIssuer: e.target.value })}
                >
                  <option value="">{t("keys.noDelegation")}</option>
                  {delegationIssuers.map((id) => (
                    <option key={id}>{id}</option>
                  ))}
                </Select>
              </Field>
              <Field
                label={t("keys.delegationClient")}
                required={!!form.delegationIssuer}
                error={errors.delegationClient}
              >
                <Input
                  value={form.delegationClient}
                  onChange={(e) => setForm({ ...form, delegationClient: e.target.value })}
                  disabled={!form.delegationIssuer}
                />
              </Field>
            </>
          )}
        </div>
      </FormSection>

      <FormSection
        title={t("keys.sectionRestrictions")}
        optional
        summary={restrictions > 0 ? t("keys.restrictionsSet", { n: restrictions }) : t("keys.restrictionsNone")}
      >
        <div className="space-y-1.5" data-invalid={errors.expires ? "" : undefined}>
          <div className="flex flex-wrap items-end gap-3">
            <Seg
              label={maxLifetimeDays !== null ? t("keys.expiryMax", { days: maxLifetimeDays }) : t("keys.expiry")}
              options={[
                {
                  id: "none",
                  label: maxLifetimeDays !== null ? t("keys.expiryDefault", { days: maxLifetimeDays }) : t("keys.expiryNever"),
                },
                ...PRESETS.map((days) => ({ id: String(days), label: t("keys.expiryDays", { n: days }) })),
                { id: "custom", label: t("keys.expiryCustom") },
              ]}
              value={expiryPreset}
              onChange={pickPreset}
            />
            {expiryPreset === "custom" && (
              <div className="w-44">
                <Input
                  type="date"
                  aria-label={t("keys.expiryDate")}
                  aria-invalid={revealed && !!errors.expires ? true : undefined}
                  min={presetDate(0)}
                  max={lastAllowedDate ?? undefined}
                  value={form.expires}
                  onChange={(e) => setForm({ ...form, expires: e.target.value })}
                />
              </div>
            )}
          </div>
          {form.expires && expiryPreset !== "custom" && (
            <p className="text-xs text-ink-60">{t("keys.expiresOn", { date: form.expires })}</p>
          )}
          {revealed && errors.expires && <p className="text-xs text-danger">{errors.expires}</p>}
        </div>

        <ScopePicker
          label={t("keys.allowedModels")}
          allLabel={t("keys.allModels")}
          options={allModels}
          mode={modelsMode}
          selected={form.models}
          onMode={setModelsMode}
          onChange={(models) => setForm((f) => ({ ...f, models }))}
          revealError={revealed}
        />
        {/* Kept while "Only these" is chosen even if the catalog emptied
            meanwhile: the choice blocks Save and must stay changeable. */}
        {(allMcpServers.length > 0 || mcpMode === "only") && (
          <ScopePicker
            label={t("keys.allowedMcp")}
            allLabel={t("keys.allServers")}
            options={allMcpServers}
            mode={mcpMode}
            selected={form.mcpServers}
            onMode={setMcpMode}
            onChange={(mcpServers) => setForm((f) => ({ ...f, mcpServers }))}
            revealError={revealed}
          />
        )}
        {(allA2aAgents.length > 0 || a2aMode === "only") && (
          <ScopePicker
            label={t("keys.allowedA2a")}
            allLabel={t("keys.allAgents")}
            options={allA2aAgents}
            mode={a2aMode}
            selected={form.a2aAgents}
            onMode={setA2aMode}
            onChange={(a2aAgents) => setForm((f) => ({ ...f, a2aAgents }))}
            revealError={revealed}
          />
        )}

        <Field label={t("keys.ipAllowlist")} hint={t("keys.ipHint")}>
          <Input
            placeholder={t("keys.ipPlaceholder")}
            value={form.ips}
            onChange={(e) => setForm({ ...form, ips: e.target.value })}
          />
        </Field>
      </FormSection>

      <FormSection
        title={t("keys.sectionCompliance")}
        optional
        collapsible
        defaultOpen={false}
        summary={form.audit_content ? t("teams.fieldAuditContent") : undefined}
      >
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="accent-accent"
            checked={form.audit_content}
            onChange={(e) => setForm({ ...form, audit_content: e.target.checked })}
          />
          {t("teams.fieldAuditContent")}
        </label>
        {!selfService && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("keys.riskClass")}>
              <Select
                value={form.risk_class}
                onChange={(e) => setForm({ ...form, risk_class: e.target.value })}
              >
                <option value="">{t("keys.riskInherit")}</option>
                <option value="high">{t("keys.riskHigh")}</option>
                <option value="limited">{t("keys.riskLimited")}</option>
                <option value="minimal">{t("keys.riskMinimal")}</option>
              </Select>
            </Field>
            <Field label={t("keys.useCase")}>
              <Input
                placeholder={t("keys.useCasePlaceholder")}
                value={form.use_case}
                onChange={(e) => setForm({ ...form, use_case: e.target.value })}
              />
            </Field>
          </div>
        )}
      </FormSection>

      {[catalog.error, mcpCatalog.error, a2aCatalog.error].filter(Boolean).map((error, index) => (
        <p key={index} role="alert" className="px-4 pt-2 text-sm text-danger">
          {error?.message}
        </p>
      ))}
      <FormActions
        submitLabel={t("keys.create")}
        pendingLabel={t("keys.creating")}
        pending={create.isPending}
        onCancel={onCancel ? () => leave(onCancel) : undefined}
        // The response holds the one-time key: saved to a private file, not printed.
        curl={() => [{ method: "POST", path: "/admin/keys", body: request(), saveAs: "einfachllm-key.json" }]}
        status={
          <span className="flex flex-wrap items-center gap-1.5">
            <strong className="font-mono font-semibold text-slate-900">
              {form.name.trim() || t("modelForms.unnamed")}
            </strong>
            {form.team_id && (
              <>
                <span>·</span>
                <span className="font-mono">{form.team_id}</span>
              </>
            )}
            <span>·</span>
            <span>
              {form.expires
                ? t("keys.expiresOn", { date: form.expires })
                : maxLifetimeDays !== null
                  ? t("keys.expiryDefault", { days: maxLifetimeDays })
                  : t("keys.expiryNever")}
            </span>
            <span>·</span>
            <span>
              {modelsMode === "all"
                ? t("keys.allModels")
                : t("scope.selected", { n: form.models.length, total: allModels.length })}
            </span>
          </span>
        }
        error={
          create.isError
            ? create.error instanceof ApiError
              ? create.error.message
              : t("common.failed")
            : null
        }
      />
    </Form>
  );
}

/** Inline rotate form (expanding row, like the limits editor): asks for the
 * overlap window during which the OLD secret keeps working. */
function RotateKeyForm({
  name,
  pending,
  error,
  onRotate,
  onCancel,
}: {
  name: string;
  pending: boolean;
  error: string | null;
  onRotate: (graceSeconds: number) => void;
  onCancel: () => void;
}) {
  const t = useT();
  const [hours, setHours] = useState("0");
  const parsed = Number(hours.trim());
  const valid = Number.isFinite(parsed) && parsed >= 0 && parsed <= 168;
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid) onRotate(Math.round(parsed * 3600));
      }}
    >
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-72">
          <Field label={t("keys.rotateLabel", { name })}>
            <Input
              type="number"
              min="0"
              max="168"
              step="1"
              unit={t("unit.hours")}
              value={hours}
              onChange={(e) => setHours(e.target.value)}
            />
          </Field>
        </div>
        <Button type="submit" size="sm" disabled={!valid || pending}>
          {pending ? t("keys.rotating") : t("keys.rotateKey")}
        </Button>
        <button
          type="button"
          className="py-1.5 text-xs text-slate-500 hover:underline"
          onClick={onCancel}
        >
          {t("common.cancel")}
        </button>
        {error && <span className="py-1.5 text-xs text-danger">{error}</span>}
      </div>
      <p className="text-xs text-slate-500">{t("keys.rotateHint")}</p>
    </form>
  );
}

function CreatedKeyBanner({ created, onDismiss }: { created: CreatedKey; onDismiss: () => void }) {
  const t = useT();
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    if (created.key && (await copyText(created.key))) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  };
  return (
    <Card className="border-green-300 bg-green-50">
      {!created.key ? (
        <div className="text-sm font-medium">
          {t("keys.createdWorkload", {
            name: created.name,
            subject: created.workload?.subject ?? "",
          })}
        </div>
      ) : (
      <>
      <div className="text-sm font-medium">
        {t("keys.created", { name: created.name })}
      </div>
      <div className="mt-2 flex gap-2">
        <code className="flex-1 break-all rounded bg-white px-3 py-2 text-sm">
          {created.key}
        </code>
        <Button size="sm" onClick={copy}>
          {copied ? t("common.copied") : t("common.copy")}
        </Button>
      </div>
      <div className="mt-4">
        <ConnectClient secret={created.key} />
      </div>
      </>
      )}
      <button className="mt-3 text-xs text-slate-500 hover:underline" onClick={onDismiss}>
        {t("keys.dismiss")}
      </button>
    </Card>
  );
}

const fmtDate = (iso: string | null, never: string) =>
  iso ? new Date(iso).toLocaleDateString() : never;

const DAY_MS = 24 * 60 * 60 * 1000;
/** Same window the governance overview counts as "expiring soon". */
const EXPIRY_WINDOW_DAYS = 30;

/** A key's lifecycle state. Revoked wins over expired: a revoked key is dead
 *  whatever its date says. */
function keyState(k: ApiKeyRow, now: number): "active" | "expired" | "revoked" {
  if (k.revoked) return "revoked";
  if (k.expires_at && new Date(k.expires_at).getTime() <= now) return "expired";
  return "active";
}

function expiringSoon(k: ApiKeyRow, now: number): boolean {
  if (keyState(k, now) !== "active" || !k.expires_at) return false;
  return new Date(k.expires_at).getTime() - now <= EXPIRY_WINDOW_DAYS * DAY_MS;
}

// Quick filters. "Expired" is the actionable set: past its date but not
// revoked, so it still shows up as an active-looking row elsewhere.
function keyFilters(now: number) {
  return {
    all: () => true,
    active: (k: ApiKeyRow) => keyState(k, now) === "active",
    expiring: (k: ApiKeyRow) => expiringSoon(k, now),
    expired: (k: ApiKeyRow) => keyState(k, now) === "expired",
    revoked: (k: ApiKeyRow) => k.revoked,
    audit: (k: ApiKeyRow) => k.audit_content,
  };
}

const STATE_PILL = {
  active: "bg-green-100 text-green-800",
  expired: "bg-amber-100 text-amber-800",
  revoked: "bg-red-100 text-red-700",
} as const;

export function Keys() {
  const t = useT();
  const confirm = useConfirm();
  const tn = useTn();
  const qc = useQueryClient();
  const money = useMoney();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const writeReach = session.data?.permission_reach?.["keys:write"];
  const hasWriteReach = !!writeReach && (writeReach.everything || writeReach.own || (writeReach.own_in ?? []).length > 0 || writeReach.teams.length > 0);
  const canWrite = (key: { user_id: string; team_id: string }) =>
    canWriteKey(session.data, key);
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys });
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [secret, setSecret] = useState<CreatedKey | null>(null);
  const [rotating, setRotating] = useState<string | null>(null);
  // The mint form opens on demand, like every other "+ new" on the console;
  // with no key at all it is the page's next step and stays open.
  const [creating, setCreating] = useState(false);
  const now = Date.now();
  const filters = keyFilters(now);
  const [view, setView] = useQuickFilter(filters);
  const allKeys = keys.data ?? [];
  const q = filter.toLowerCase();
  const matching = allKeys.filter(
    (k) =>
      k.name.toLowerCase().includes(q) ||
      k.team_name.toLowerCase().includes(q) ||
      k.user_label.toLowerCase().includes(q),
  );
  const shown = matching.filter(filters[view]);
  const showCreate = hasWriteReach && (creating || (keys.isSuccess && allKeys.length === 0));
  const activeCount = allKeys.filter(filters.active).length;
  const expiringCount = allKeys.filter(filters.expiring).length;
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeKey(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["keys"] }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteKey(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["keys"] }),
  });
  // Rotation returns the replacement secret, shown in the same one-time banner
  // a fresh mint uses — it is the only chance to copy it.
  const rotate = useMutation({
    // Rotation returns the only copy of the replacement secret.
    gcTime: 0,
    mutationFn: ({ id, grace }: { id: string; grace: number }) => api.rotateKey(id, grace),
    onSuccess: (created) => {
      setSecret(created);
      setRotating(null);
      qc.invalidateQueries({ queryKey: ["keys"] });
    },
  });

  return (
    <div className="space-y-6">
      {showCreate && (
        <CreateKeyForm
          onCreated={(k) => {
            setSecret(k);
            setCreating(false);
          }}
          onCancel={allKeys.length > 0 ? () => setCreating(false) : undefined}
        />
      )}
      {secret && <CreatedKeyBanner created={secret} onDismiss={() => setSecret(null)} />}

      {keys.isSuccess && allKeys.length > 0 && (
        <div className="grid gap-4 sm:grid-cols-3">
          <Kpi label={t("keys.kpi.active")} value={num.format(activeCount)} />
          <Kpi
            label={t("keys.kpi.expiring")}
            value={
              expiringCount > 0
                ? tn("keys.kpi.expiringValue", expiringCount)
                : t("keys.kpi.noneExpiring")
            }
          />
          <Kpi label={t("keys.kpi.spend")} value={money(allKeys.reduce((sum, k) => sum + k.spend, 0))} />
        </div>
      )}

      <Card>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-semibold">{t("keys.listTitle")}</h2>
            {keys.isSuccess && (
              <span className="text-xs text-slate-500">
                {t("table.count", { shown: shown.length, total: allKeys.length })}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            {hasWriteReach && !showCreate && (
              <Button size="sm" onClick={() => setCreating(true)}>
                {t("keys.newKeyBtn")}
              </Button>
            )}
            <div className="w-56">
              <Input
                placeholder={t("keys.filterPlaceholder")}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
          </div>
        </div>
        <QuickFilters
          label={t("keys.quickFilter")}
          filters={filters}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`keys.quick.${key}`, { n })}
        />
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("keys.th.name")}</Th>
              <Th>{t("keys.th.prefix")}</Th>
              <Th>{t("keys.th.team")}</Th>
              <Th>{t("keys.th.user")}</Th>
              <Th right className="pr-6">{t("keys.th.spend")}</Th>
              <Th>{t("keys.th.expires")}</Th>
              <Th>{t("keys.th.status")}</Th>
              <Th>{t("keys.th.audit")}</Th>
              {hasWriteReach && <Th />}
            </THead>
            <tbody>
              {shown.map((k) => (
                <Fragment key={k.id}>
                <tr className={rowCls}>
                  <td className="py-1.5 font-medium">
                    <Link
                      to={`/keys/${k.id}`}
                      className="text-slate-900 hover:underline"
                    >
                      {k.name}
                    </Link>
                  </td>
                  <td className="py-1.5 font-mono text-xs text-slate-500">
                    {k.credential === "workload" ? (
                      <span title={k.workload?.issuer ?? ""}>
                        {t("keys.workloadPrefix", { subject: k.workload?.subject ?? "" })}
                      </span>
                    ) : (
                      `${k.prefix}…`
                    )}
                  </td>
                  <td className="py-1.5">{k.team_name}</td>
                  <td className="py-1.5">{k.user_label}</td>
                  <td className="py-1.5 pr-6 text-right tabular-nums">{money(k.spend)}</td>
                  <td
                    className={
                      "py-1.5 " + (expiringSoon(k, now) ? "font-medium text-amber-700" : "text-slate-500")
                    }
                    title={expiringSoon(k, now) ? t("keys.expiringTitle") : undefined}
                  >
                    {fmtDate(k.expires_at, t("common.never"))}
                  </td>
                  <td className="py-1.5">
                    <span
                      className={
                        "whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium " +
                        STATE_PILL[keyState(k, now)]
                      }
                    >
                      {keyState(k, now) === "revoked"
                        ? t("common.revoked")
                        : keyState(k, now) === "expired"
                          ? t("keys.expired")
                          : t("common.active")}
                    </span>
                  </td>
                  <td className="py-1.5">
                    {k.audit_content ? (
                      <span
                        className="rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-700"
                        title={t("keys.auditBadgeTitle")}
                      >
                        {t("keys.auditBadge")}
                      </span>
                    ) : (
                      <span className="text-slate-400">{t("keys.auditOff")}</span>
                    )}
                  </td>
                  {hasWriteReach && <td className="py-1.5 text-right whitespace-nowrap">
                    {canWrite(k) && keyState(k, now) === "active" && k.credential !== "workload" && (
                      <button
                        className="mr-3 text-xs text-accent hover:underline"
                        title={t("keys.rotateTitle")}
                        onClick={() => setRotating(rotating === k.id ? null : k.id)}
                      >
                        {t("keys.rotateBtn")}
                      </button>
                    )}
                    {canWrite(k) && (k.revoked ? (
                      <button
                        className="text-xs text-danger hover:underline disabled:opacity-50"
                        disabled={remove.isPending}
                        onClick={async () => {
                          if ((await confirm({ title: t("keys.deleteConfirm", { name: k.name }), confirmLabel: t("confirm.delete"), danger: true })))
                            remove.mutate(k.id);
                        }}
                      >
                        {t("keys.deleteBtn")}
                      </button>
                    ) : (
                      <button
                        className="text-xs text-danger hover:underline disabled:opacity-50"
                        disabled={revoke.isPending}
                        onClick={async () => {
                          if ((await confirm({ title: t("keys.revokeConfirm", { name: k.name }), confirmLabel: t("confirm.revoke"), danger: true })))
                            revoke.mutate(k.id);
                        }}
                      >
                        {t("keys.revokeBtn")}
                      </button>
                    ))}
                  </td>}
                </tr>
                {canWrite(k) && rotating === k.id && (
                  <tr className={rowStaticCls + " bg-slate-50"}>
                    <td colSpan={9} className="px-2 py-3">
                      <RotateKeyForm
                        name={k.name}
                        pending={rotate.isPending}
                        error={
                          rotate.isError
                            ? rotate.error instanceof ApiError
                              ? rotate.error.message
                              : t("keys.rotateFailed")
                            : null
                        }
                        onRotate={(grace) => rotate.mutate({ id: k.id, grace })}
                        onCancel={() => setRotating(null)}
                      />
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        {[keys.error, revoke.error, remove.error].filter(Boolean).map((error, index) => (
          <p key={index} role="alert" className="text-sm text-danger">{error?.message}</p>
        ))}
        {!keys.isError && shown.length === 0 &&
          (keys.isLoading ? (
            <p className="text-sm text-slate-500">{t("common.loading")}</p>
          ) : (
            keys.data?.length ? (
              <Empty title={t("keys.noMatch")} />
            ) : (
              // No Add button: with no key at all the form above is open already.
              <Empty title={t("keys.none")} hint={t("keys.noneHint")} />
            )
          ))}
      </Card>
    </div>
  );
}
