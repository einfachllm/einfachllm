import { useId, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, currencySymbol, type ApiKeyRow, type Team, type User } from "../api";
import { StoppedBadge } from "../components/AccessStop";
import { DataTable, type Column } from "../components/DataTable";
import { BudgetPicker, GuardrailPicker, LimitPicker } from "../components/PolicyPickers";
import { ToolPolicyPicker, useToolPolicyNoneLabel } from "../components/ToolPolicySelect";
import { Button, Card, Empty, Field, FormSection, Input, Kpi, Select } from "../components/ui";
import { Form, FormActions, FormHeader, RevealOnSubmit, useUnsavedGuard, type RequestSpec } from "../components/form";
import { ScopePicker, scopeInvalid, scopeValue } from "../components/ScopePicker";
import { num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { useUrlText } from "../lib/urlState";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { useConfirm } from "../components/confirm";

// Sentinel option in the org select that reveals the new-org input — the only
// way to start a brand-new organization from the team form.
const NEW_ORG = "__new__";

// A team IS the AI Act use case: purpose and risk tier live on the team
// row, there is no separate use-case entity. The server types risk_class as the
// RiskClass enum, so the UI offers exactly its values plus "unclassified".
const RISK_CLASSES = ["high", "limited", "minimal"] as const;

/** The AI Act use-case fields, shared by the create form and the edit panel. */
interface UseCaseFields {
  use_case: string;
  risk_class: string; // "" = unclassified
  annex_iii: boolean;
  owner: string;
  contact: string;
  audit_content: boolean;
  allow_content_export_langfuse: boolean;
}

const EMPTY_USE_CASE: UseCaseFields = {
  use_case: "",
  risk_class: "",
  annex_iii: false,
  owner: "",
  contact: "",
  audit_content: false,
  allow_content_export_langfuse: false,
};

/** One IdP group mapping as the form edits it; `role: ""` = default role. */
interface SsoGroupFields {
  group: string;
  role: string;
}

/** SSO group mappings do nothing without an `sso` block, so their fields show
 * only with one. Unknown (still loading, or the read failed) counts as set up:
 * a field that shows needlessly is better than one that is missing. */
export function useSsoConfigured(): boolean {
  const setup = useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus });
  return setup.data?.sso_enabled !== false;
}

/** The API shape: blank rows dropped, "" role becomes null. */
function ssoGroupsBody(groups: SsoGroupFields[]) {
  return groups
    .filter((entry) => entry.group.trim())
    .map((entry) => ({
      group: entry.group.trim(),
      role: entry.role || null,
    }));
}

/** Editor for a team's SSO group mappings. Roles come from the access matrix,
 *  the same source the membership editor uses; the server rejects a role that
 *  is not team-relative. */
function SsoGroupsInputs({
  value,
  onChange,
}: {
  value: SsoGroupFields[];
  onChange: (next: SsoGroupFields[]) => void;
}) {
  const t = useT();
  const policiesQ = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false });
  const roles = Object.keys(policiesQ.data?.roles ?? {}).sort();
  return (
    <div className="md:col-span-4 space-y-2">
      <p className="text-xs text-slate-500">{t("teams.ssoIntro")}</p>
      {value.length === 0 && <p className="text-sm text-slate-400">{t("teams.ssoEmpty")}</p>}
      {value.map((entry, index) => (
        <div key={index} className="flex items-center gap-2">
          <Input
            placeholder={t("teams.ssoGroupPlaceholder")}
            value={entry.group}
            onChange={(e) =>
              onChange(value.map((v, i) => (i === index ? { ...v, group: e.target.value } : v)))
            }
          />
          <Select
            className="max-w-56"
            value={entry.role}
            onChange={(e) =>
              onChange(value.map((v, i) => (i === index ? { ...v, role: e.target.value } : v)))
            }
          >
            <option value="">{t("teams.ssoDefaultRole")}</option>
            {roles.map((role) => (
              <option key={role} value={role}>
                {role}
              </option>
            ))}
          </Select>
          <Button variant="ghost" size="sm" onClick={() => onChange(value.filter((_, i) => i !== index))}>
            {t("teams.ssoRemove")}
          </Button>
        </div>
      ))}
      <Button variant="secondary" size="sm" onClick={() => onChange([...value, { group: "", role: "" }])}>
        {t("teams.ssoAddGroup")}
      </Button>
    </div>
  );
}

/** Inputs for the AI Act fields. Layout is the caller's business. */
function UseCaseInputs({
  value,
  onChange,
}: {
  value: UseCaseFields;
  onChange: (patch: Partial<UseCaseFields>) => void;
}) {
  const t = useT();
  return (
    <>
      <Field label={t("teams.fieldUseCase")}>
        <Input
          placeholder={t("teams.useCasePlaceholder")}
          value={value.use_case}
          onChange={(e) => onChange({ use_case: e.target.value })}
        />
      </Field>
      <Field label={t("teams.fieldRisk")}>
        <Select
          value={value.risk_class}
          onChange={(e) => onChange({ risk_class: e.target.value })}
        >
          <option value="">{t("teams.riskUnclassified")}</option>
          {RISK_CLASSES.map((r) => (
            <option key={r} value={r}>
              {t(`teams.risk.${r}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Field label={t("teams.fieldOwner")}>
        <Input
          placeholder={t("teams.ownerPlaceholder")}
          value={value.owner}
          onChange={(e) => onChange({ owner: e.target.value })}
        />
      </Field>
      <Field label={t("teams.fieldContact")}>
        <Input
          placeholder={t("teams.contactPlaceholder")}
          value={value.contact}
          onChange={(e) => onChange({ contact: e.target.value })}
        />
      </Field>
      <div className="grid gap-3 md:col-span-4 md:grid-cols-3">
        <FlagCard
          label={t("teams.fieldAnnexIii")}
          hint={t("teams.annexIiiHint")}
          title={t("teams.annexIiiTitle")}
          checked={value.annex_iii}
          onChange={(on) => onChange({ annex_iii: on })}
        />
        <FlagCard
          label={t("teams.fieldAuditContent")}
          hint={t("teams.auditContentHint")}
          title={t("teams.auditContentTitle")}
          checked={value.audit_content}
          onChange={(on) => onChange({ audit_content: on })}
        />
        <FlagCard
          label={t("teams.fieldContentExport")}
          hint={t("teams.contentExportHint")}
          title={t("teams.contentExportTitle")}
          checked={value.allow_content_export_langfuse}
          onChange={(on) => onChange({ allow_content_export_langfuse: on })}
        />
      </div>
    </>
  );
}

/** One compliance switch as a small card: the label is the checkbox's name,
 *  the one-line hint its description; the full explanation stays a tooltip. */
function FlagCard({
  label,
  hint,
  title,
  checked,
  onChange,
}: {
  label: string;
  hint: string;
  title: string;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  const hintId = useId();
  return (
    <div
      title={title}
      className={
        "rounded border p-3 transition " +
        (checked ? "border-slate-500 bg-slate-50" : "border-line-soft hover:border-line-strong")
      }
    >
      <label className="flex cursor-pointer items-start gap-2 text-sm font-medium text-slate-800">
        <input
          type="checkbox"
          className="mt-0.5"
          aria-describedby={hintId}
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span>{label}</span>
      </label>
      <p id={hintId} className="mt-1 pl-6 text-xs text-slate-500">
        {hint}
      </p>
    </div>
  );
}

// The four text fields are nullable; the flags are plain booleans.
const CLEARABLE = ["use_case", "risk_class", "owner", "contact"] as const;

function textValues(f: UseCaseFields): Record<(typeof CLEARABLE)[number], string> {
  return {
    use_case: f.use_case.trim(),
    risk_class: f.risk_class,
    owner: f.owner.trim(),
    contact: f.contact.trim(),
  };
}

/** POST body: a null simply leaves the field unset. */
function useCaseCreateBody(f: UseCaseFields): Record<string, unknown> {
  const text = textValues(f);
  return {
    ...Object.fromEntries(CLEARABLE.map((k) => [k, text[k] || null])),
    annex_iii: f.annex_iii,
    audit_content: f.audit_content,
    allow_content_export_langfuse: f.allow_content_export_langfuse,
  };
}

/** PATCH body: a JSON null is indistinguishable from absent, so emptying a
 *  field goes through the API's explicit `clear` list. */
function useCasePatchBody(f: UseCaseFields): Record<string, unknown> {
  const text = textValues(f);
  const body: Record<string, unknown> = {
    annex_iii: f.annex_iii,
    audit_content: f.audit_content,
    allow_content_export_langfuse: f.allow_content_export_langfuse,
    clear: CLEARABLE.filter((k) => !text[k]),
  };
  for (const k of CLEARABLE) if (text[k]) body[k] = text[k];
  return body;
}

function toFields(tm: Team): UseCaseFields {
  return {
    use_case: tm.use_case ?? "",
    risk_class: tm.risk_class ?? "",
    annex_iii: tm.annex_iii,
    owner: tm.owner ?? "",
    contact: tm.contact ?? "",
    audit_content: tm.audit_content,
    allow_content_export_langfuse: tm.allow_content_export_langfuse,
  };
}

// Team-level budgets and policies. Every ceiling is a policy reference now:
// the per-minute ones are rate policies, the money ones are `budget`
// policies, both picked by name.

interface LimitFields {
  // The money ceilings are `budget` policy references now; the inline
  // columns they replaced are retired and refused by the API.
  budget_policy: string;
  member_budget_policy: string;
  limit_policy: string; // "" = none, "unlimited", or a defined policy name
  member_limit_policy: string;
  guardrail_policy: string;
  allowed_models: string[]; // the picks; stored only when models_only
  /** "Only these models" rather than every model. Kept apart from the list
   *  so un-ticking the last model is an error, not a silent widening. */
  models_only: boolean;
}

const EMPTY_LIMITS: LimitFields = {
  budget_policy: "",
  member_budget_policy: "",
  limit_policy: "",
  member_limit_policy: "",
  guardrail_policy: "",
  allowed_models: [],
  models_only: false,
};

function toLimitFields(tm: Team): LimitFields {
  return {
    budget_policy: tm.budget_policy ?? "",
    member_budget_policy: tm.member_budget_policy ?? "",
    limit_policy: tm.limit_policy ?? "",
    member_limit_policy: tm.member_limit_policy ?? "",
    guardrail_policy: tm.guardrail_policy ?? "",
    allowed_models: tm.allowed_models ?? [],
    models_only: (tm.allowed_models ?? []).length > 0,
  };
}

/** Every ceiling is a policy reference; what is left to check is the model
 *  scope: "only these" with nothing picked. */
function limitsValid(f: LimitFields): boolean {
  return !scopeInvalid(f.models_only ? "only" : "all", f.allowed_models);
}

function allowedModels(f: LimitFields): string[] {
  return scopeValue(f.models_only ? "only" : "all", f.allowed_models);
}

/** Create body: an unset (null) field is simply left off the row. */
function limitCreateBody(f: LimitFields): Record<string, unknown> {
  return {
    budget_policy: f.budget_policy || null,
    member_budget_policy: f.member_budget_policy || null,
    limit_policy: f.limit_policy || null,
    member_limit_policy: f.member_limit_policy || null,
    guardrail_policy: f.guardrail_policy.trim() || null,
    allowed_models: allowedModels(f),
  };
}

/** PATCH body: emptied fields go through the API's explicit `clear` list
 *  (a JSON null is indistinguishable from absent there). `allowed_models` is
 *  always sent — an empty list is the unrestricted state, not a clear. */
function limitPatchBody(f: LimitFields): Record<string, unknown> {
  const body: Record<string, unknown> = {
    allowed_models: allowedModels(f),
    clear: [] as string[],
  };
  const clear = body.clear as string[];
  const textual: [string, string][] = [
    ["budget_policy", f.budget_policy],
    ["member_budget_policy", f.member_budget_policy],
    ["limit_policy", f.limit_policy],
    ["member_limit_policy", f.member_limit_policy],
    ["guardrail_policy", f.guardrail_policy.trim()],
  ];
  for (const [key, value] of textual) {
    if (value) body[key] = value;
    else clear.push(key);
  }
  return body;
}

/** The limits/policies inputs, shared by the create form and the edit panel. */
function LimitsInputs({
  value,
  onChange,
  modelNames,
  symbol,
  toolPolicy,
  revealError = true,
}: {
  value: LimitFields;
  onChange: (patch: Partial<LimitFields>) => void;
  modelNames: string[];
  symbol: string;
  /** The tool-access ceiling, beside the guardrail; only the edit panel has
   *  it (it is attached through its own route once the team exists). */
  toolPolicy?: ReactNode;
  /** Whether a missing model pick shows yet (the create form reveals on submit). */
  revealError?: boolean;
}) {
  const t = useT();
  // The member scope's defaults, shown in its pickers as what an empty
  // value inherits. The pickers read the same cached policies list.
  const enabled = true;
  const defaults = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false }).data
    ?.limit_policy_defaults;
  return (
    <div className="space-y-5 md:col-span-4">
      {/* The resolved values show inline under each picker, including what
          the member scope inherits from the defaults; the budget pickers
          offer "Custom amount…". Team-wide ceilings on the left, what each
          member gets on the right. */}
      <section>
        <SectionHeading>{t("teams.section.limits")}</SectionHeading>
        <div className="grid gap-x-6 gap-y-3 md:grid-cols-2">
          <div className="hidden text-xs font-semibold text-slate-600 md:block">{t("teams.scope.team")}</div>
          <div className="hidden text-xs font-semibold text-slate-600 md:block">{t("teams.scope.member")}</div>
          <BudgetPicker
            label={t("teams.fieldBudgetPolicy", { symbol })}
            noneLabel={t("teams.policyNone")}
            value={value.budget_policy}
            onChange={(v) => onChange({ budget_policy: v })}
            enabled={enabled}
          />
          <BudgetPicker
            label={t("teams.fieldMemberBudgetPolicy", { symbol })}
            noneLabel={t("teams.policyNone")}
            value={value.member_budget_policy}
            onChange={(v) => onChange({ member_budget_policy: v })}
            defaultName={defaults?.member_budget ?? null}
            allowUnlimited
            enabled={enabled}
          />
          <LimitPicker
            label={t("teams.fieldLimitPolicy")}
            noneLabel={t("teams.policyNone")}
            value={value.limit_policy}
            onChange={(v) => onChange({ limit_policy: v })}
            enabled={enabled}
          />
          <LimitPicker
            label={t("teams.fieldMemberLimitPolicy")}
            noneLabel={t("teams.policyNone")}
            value={value.member_limit_policy}
            onChange={(v) => onChange({ member_limit_policy: v })}
            defaultName={defaults?.member ?? null}
            enabled={enabled}
          />
        </div>
      </section>
      <section>
        <SectionHeading>{t("teams.section.safety")}</SectionHeading>
        <div className="grid gap-x-6 gap-y-3 md:grid-cols-2">
          <GuardrailPicker
            label={t("teams.fieldGuardrailPolicy")}
            noneLabel={t("teams.policyNone")}
            value={value.guardrail_policy}
            onChange={(v) => onChange({ guardrail_policy: v })}
            enabled={enabled}
          />
          {toolPolicy}
        </div>
      </section>
      <section>
        <SectionHeading>{t("teams.fieldAllowedModels")}</SectionHeading>
        <ScopePicker
          label={t("teams.modelsScopeLabel")}
          allLabel={t("teams.allModelsChip")}
          options={modelNames}
          mode={value.models_only ? "only" : "all"}
          selected={value.allowed_models}
          onMode={(mode) => onChange({ models_only: mode === "only" })}
          onChange={(allowed_models) => onChange({ allowed_models })}
          revealError={revealError}
        />
      </section>
    </div>
  );
}

function SectionHeading({ children }: { children: ReactNode }) {
  return (
    <h4 className="mb-2 border-b border-line-soft pb-1 text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-600">
      {children}
    </h4>
  );
}

/** Create-team form: tenancy is DB-owned, teams are created here. */
function CreateTeam({
  orgs,
  modelNames,
  onDone,
  onCancel,
}: {
  orgs: string[];
  modelNames: string[];
  onDone: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const tn = useTn();
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [org, setOrg] = useState(orgs.length === 0 ? NEW_ORG : "");
  const [newOrg, setNewOrg] = useState("");
  const [limits, setLimits] = useState<LimitFields>(EMPTY_LIMITS);
  const [useCase, setUseCase] = useState<UseCaseFields>(EMPTY_USE_CASE);
  const [ssoGroups, setSsoGroups] = useState<SsoGroupFields[]>([]);
  const ssoConfigured = useSsoConfigured();
  const [revealed, setRevealed] = useState(false);
  const [limitsOpen, setLimitsOpen] = useState(false);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const effectiveOrg = org === NEW_ORG ? newOrg.trim() : org || orgs[0] || "";
  const errors = {
    id: !id.trim() ? t("form.fieldRequired") : null,
    newOrg: org === NEW_ORG && !newOrg.trim() ? t("form.fieldRequired") : null,
    models: !limitsValid(limits),
  };
  const valid = !errors.id && !errors.newOrg && !errors.models;
  const leave = useUnsavedGuard(
    !!(id || name || newOrg || ssoGroups.length) ||
      JSON.stringify([limits, useCase]) !== JSON.stringify([EMPTY_LIMITS, EMPTY_USE_CASE]),
  );
  const body = () => ({
    id: id.trim(),
    org: effectiveOrg,
    name: name.trim() || id.trim(),
    ...useCaseCreateBody(useCase),
    ...limitCreateBody(limits),
    sso_groups: ssoGroupsBody(ssoGroups),
  });
  const create = useMutation({
    mutationFn: async () => {
      if (org === NEW_ORG) {
        try {
          await api.createOrg({ id: newOrg.trim(), name: newOrg.trim() });
        } catch (e) {
          // 409 = the org already exists (e.g. a retry after the team create
          // failed) — proceed and let the team create against it.
          if (!(e instanceof ApiError && e.status === 409)) throw e;
        }
      }
      return api.createTeam(body());
    },
    onSuccess: onDone,
  });
  const shownName = name.trim() || id.trim();
  const riskSummary = t("teams.summaryRisk", {
    risk: useCase.risk_class
      ? t(`teams.risk.${useCase.risk_class as (typeof RISK_CLASSES)[number]}`)
      : t("teams.riskUnclassified"),
  });
  const modelsSummary = !limits.models_only
    ? t("teams.summaryAllModels")
    : tn("teams.summaryModels", limits.allowed_models.length);
  const policiesSet = [
    limits.budget_policy,
    limits.member_budget_policy,
    limits.limit_policy,
    limits.member_limit_policy,
    limits.guardrail_policy,
  ].filter(Boolean).length;
  const ssoCount = ssoGroups.filter((g) => g.group.trim()).length;
  const summary = [riskSummary, modelsSummary];
  if (ssoCount > 0) summary.push(tn("teams.summarySso", ssoCount));
  return (
    <Form
      valid={valid}
      onInvalid={() => {
        if (errors.models) setLimitsOpen(true);
      }}
      onSubmit={() => create.mutate()}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("teams.createTitle")}
    >
      <FormHeader title={t("teams.createTitle")} onClose={() => leave(onCancel)} pending={create.isPending} />
      <RevealOnSubmit onReveal={() => setRevealed(true)} />
      <FormSection title={t("teams.section.identity")} description={t("teams.identityIntro")}>
        <div className="grid gap-3 md:grid-cols-3">
          <Field label={t("teams.fieldId")} required hint={t("teams.idHint")} error={errors.id}>
            <Input
              autoComplete="off"
              placeholder={t("teams.idPlaceholder")}
              value={id}
              onChange={(e) => setId(e.target.value)}
            />
          </Field>
          <Field label={t("teams.fieldName")} hint={t("teams.nameHint")}>
            <Input
              placeholder={id.trim() || t("teams.namePlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <Field label={t("teams.fieldOrg")} required>
            <Select value={org || orgs[0] || NEW_ORG} onChange={(e) => setOrg(e.target.value)}>
              {orgs.map((o) => (
                <option key={o}>{o}</option>
              ))}
              <option value={NEW_ORG}>{t("teams.newOrgOption")}</option>
            </Select>
          </Field>
          {org === NEW_ORG && (
            <Field label={t("teams.fieldNewOrgId")} required error={errors.newOrg}>
              <Input
                placeholder={t("teams.newOrgPlaceholder")}
                value={newOrg}
                onChange={(e) => setNewOrg(e.target.value)}
              />
            </Field>
          )}
        </div>
      </FormSection>
      <FormSection
        title={t("teams.section.useCase")}
        optional
        collapsible
        defaultOpen={false}
        description={t("teams.useCaseIntro")}
        summary={riskSummary}
      >
        <div className="grid gap-3 md:grid-cols-4">
          <UseCaseInputs value={useCase} onChange={(patch) => setUseCase((v) => ({ ...v, ...patch }))} />
        </div>
      </FormSection>
      <FormSection
        title={t("teams.section.limitsAndModels")}
        optional
        collapsible
        open={limitsOpen}
        onOpenChange={setLimitsOpen}
        description={t("teams.limitsIntro")}
        summary={[
          policiesSet > 0 ? tn("teams.summaryPolicies", policiesSet) : t("teams.summaryNoPolicies"),
          modelsSummary,
        ].join(" · ")}
      >
        <LimitsInputs
          value={limits}
          onChange={(patch) => setLimits((v) => ({ ...v, ...patch }))}
          modelNames={modelNames}
          symbol={symbol}
          revealError={revealed}
        />
      </FormSection>
      {ssoConfigured && (
        <FormSection
          title={t("teams.section.sso")}
          optional
          collapsible
          defaultOpen={false}
          summary={ssoCount > 0 ? tn("teams.summarySso", ssoCount) : t("teams.ssoEmpty")}
        >
          <SsoGroupsInputs value={ssoGroups} onChange={setSsoGroups} />
        </FormSection>
      )}
      <FormActions
        submitLabel={t("teams.createBtn")}
        pendingLabel={t("teams.creating")}
        pending={create.isPending}
        onCancel={() => leave(onCancel)}
        curl={() => {
          const specs: RequestSpec[] = [];
          if (org === NEW_ORG) specs.push({ method: "POST", path: "/admin/api/orgs", body: { id: newOrg.trim(), name: newOrg.trim() } });
          specs.push({ method: "POST", path: "/admin/api/teams", body: body() });
          return specs;
        }}
        status={
          id.trim() ? (
            <p>
              {t("teams.summaryReady")} <span className="font-medium text-slate-800">{shownName}</span>
              {" · "}
              {summary.join(" · ")}
            </p>
          ) : (
            <p>{t("teams.summaryNeedsId")}</p>
          )
        }
        error={create.isError ? (create.error instanceof ApiError ? create.error.message : String(create.error)) : null}
      />
    </Form>
  );
}

/** Edit panel for one team's AI Act use case — the fields were readable
 *  in this table but settable only through the API until now. */
export function EditUseCase({ team, onDone }: { team: Team; onDone: () => void }) {
  const t = useT();
  const [initial] = useState<UseCaseFields>(() => toFields(team));
  const [fields, setFields] = useState<UseCaseFields>(initial);
  const [error, setError] = useState<string | null>(null);
  const leave = useUnsavedGuard(JSON.stringify(fields) !== JSON.stringify(initial));
  const save = useMutation({
    mutationFn: () => api.patchTeam(team.id, useCasePatchBody(fields)),
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <Form
      onSubmit={() => {
        setError(null);
        save.mutate();
      }}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("teams.editUseCaseIntro", { team: team.name })}
    >
      <FormHeader title={team.name} onClose={() => leave(onDone)} pending={save.isPending} />
      <div className="space-y-3 p-4">
        <p className="text-xs text-ink-60">{t("teams.editUseCaseIntro", { team: team.name })}</p>
        <div className="grid gap-3 md:grid-cols-4">
          <UseCaseInputs value={fields} onChange={(patch) => setFields((v) => ({ ...v, ...patch }))} />
        </div>
      </div>
      <FormActions
        submitLabel={t("teams.saveUseCaseBtn")}
        pending={save.isPending}
        onCancel={() => leave(onDone)}
        error={error}
      />
    </Form>
  );
}

export function EditLimits({
  team,
  modelNames,
  symbol,
  canAttachTool,
  onDone,
}: {
  team: Team;
  modelNames: string[];
  symbol: string;
  /** The tool-access ceiling is global policies:write, not the team's own
   *  tenancy grant: without it the picker shows the value read-only. */
  canAttachTool: boolean;
  onDone: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [fields, setFields] = useState<LimitFields>(() => toLimitFields(team));
  const [toolPolicy, setToolPolicy] = useState(team.tool_policy ?? "");
  const toolNoneLabel = useToolPolicyNoneLabel("teams");
  const [error, setError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState(false);
  // Save is offered only once something differs from the stored team.
  const [initial] = useState(() => JSON.stringify(limitPatchBody(toLimitFields(team))));
  const toolChanged = toolPolicy !== (team.tool_policy ?? "");
  const dirty = toolChanged || JSON.stringify(limitPatchBody(fields)) !== initial;
  const leave = useUnsavedGuard(dirty);
  const save = useMutation({
    // Two routes, two permissions: the team PATCH carries the limits, the
    // ceiling goes through PUT …/tool-policy, and only when it changed —
    // a holder of tenancy:write alone must still be able to save limits.
    mutationFn: async () => {
      await api.patchTeam(team.id, limitPatchBody(fields));
      if (canAttachTool && toolChanged) {
        await api.attachToolPolicy("teams", team.id, toolPolicy || null);
        await qc.invalidateQueries({ queryKey: ["policies"] });
      }
    },
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <Form
      valid={limitsValid(fields)}
      onSubmit={() => {
        if (!dirty) return;
        setError(null);
        save.mutate();
      }}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("teams.editLimitsIntro", { team: team.name })}
    >
      <FormHeader title={team.name} onClose={() => leave(onDone)} pending={save.isPending} />
      <RevealOnSubmit onReveal={() => setRevealed(true)} />
      <div className="space-y-3 p-4">
        <p className="text-xs text-ink-60">{t("teams.editLimitsIntro", { team: team.name })}</p>
        <LimitsInputs
          value={fields}
          onChange={(patch) => setFields((v) => ({ ...v, ...patch }))}
          modelNames={modelNames}
          symbol={symbol}
          revealError={revealed}
          toolPolicy={
            <ToolPolicyPicker
              value={toolPolicy}
              onChange={setToolPolicy}
              noneLabel={toolNoneLabel}
              disabled={!canAttachTool}
              title={canAttachTool ? undefined : t("toolPolicy.ceilingNeedsPermission")}
            />
          }
        />
      </div>
      <FormActions
        submitLabel={t("teams.saveLimitsBtn")}
        pending={save.isPending}
        pendingLabel={t("common.loading")}
        onCancel={() => leave(onDone)}
        status={dirty && !save.isPending ? <span className="text-amber-700">{t("teams.unsaved")}</span> : undefined}
        error={error}
      />
    </Form>
  );
}

/** Edit panel for one team's SSO group mappings. A save replaces the list and
 *  takes effect at the next login / SCIM sync — no reload. */
export function EditSsoGroups({ team, onDone }: { team: Team; onDone: () => void }) {
  const t = useT();
  const [initial] = useState<SsoGroupFields[]>(() =>
    (team.sso_groups ?? []).map((entry) => ({ group: entry.group, role: entry.role ?? "" })),
  );
  const [groups, setGroups] = useState<SsoGroupFields[]>(initial);
  const [error, setError] = useState<string | null>(null);
  const leave = useUnsavedGuard(JSON.stringify(groups) !== JSON.stringify(initial));
  const save = useMutation({
    mutationFn: () => api.patchTeam(team.id, { sso_groups: ssoGroupsBody(groups) }),
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <Form
      onSubmit={() => {
        setError(null);
        save.mutate();
      }}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("teams.editSsoIntro", { team: team.name })}
    >
      <FormHeader title={team.name} onClose={() => leave(onDone)} pending={save.isPending} />
      <div className="space-y-3 p-4">
        <p className="text-xs text-ink-60">{t("teams.editSsoIntro", { team: team.name })}</p>
        <SsoGroupsInputs value={groups} onChange={setGroups} />
      </div>
      <FormActions
        submitLabel={t("teams.saveSsoBtn")}
        pending={save.isPending}
        onCancel={() => leave(onDone)}
        error={error}
      />
    </Form>
  );
}

// EU AI Act risk classification badge. Annex III high-risk use is flagged
// alongside the class so the compliance overview reads at a glance.
export function RiskBadge({ risk, annexIii }: { risk: string | null; annexIii: boolean }) {
  const t = useT();
  // The AI Act inventory reads a missing class as a gap, not a blank.
  if (!risk)
    return (
      <span className="whitespace-nowrap rounded border border-line-soft px-1.5 py-0.5 text-xs text-slate-500">
        {t("teams.riskUnclassified")}
      </span>
    );
  const color =
    risk === "high"
      ? "bg-red-100 text-red-700"
      : risk === "limited"
        ? "bg-amber-100 text-amber-700"
        : "bg-slate-100 text-slate-600";
  return (
    <span className="inline-flex items-center gap-1">
      <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${color}`}>{risk}</span>
      {annexIii && (
        <span
          className="rounded bg-red-600 px-1 py-0.5 text-[10px] font-semibold text-white"
          title={t("teams.annexIiiTitle")}
        >
          {t("teams.annexIii")}
        </span>
      )}
    </span>
  );
}


/** Option sources for the limits panel, shared by the list and the detail
 *  view. Both are optional reads: a policy or model list that fails to load
 *  leaves the selector empty rather than blocking the form. */
export function useLimitOptions(canWrite: boolean): {
  modelNames: string[];
} {
  // The policy pickers read the policies themselves; the allowlist needs the
  // model catalog.
  const catalogQ = useQuery({
    queryKey: ["model-catalog"],
    queryFn: api.modelCatalog,
    retry: false,
    enabled: canWrite,
  });
  return {
    modelNames: (catalogQ.data ?? []).map((model) => model.name).sort(),
  };
}

/** Members of a team, from each user's team list. */
export function teamMembers(users: User[] | undefined, teamId: string): User[] {
  return (users ?? []).filter((u) => u.teams.includes(teamId));
}

/** Keys of a team that still authenticate: not revoked, not expired. */
export function activeTeamKeys(keys: ApiKeyRow[] | undefined, teamId: string): ApiKeyRow[] {
  const now = Date.now();
  return (keys ?? []).filter(
    (k) =>
      k.team_id === teamId &&
      !k.revoked &&
      !(k.expires_at && new Date(k.expires_at).getTime() <= now),
  );
}

/** Spend against the budget as a meter. No budget = spend alone; the bar
 *  turns amber at 80 % and red once the budget is exhausted. */
/** Lifetime spend next to the budget policy the entity names. The windows
 *  and their share live on the Policies page's Budgets tab, which reads them;
 *  a list row only knows the reference. */
export function SpendBar({
  spend,
  policy,
  warnUnlimited = false,
}: {
  spend: number;
  policy: string | null;
  /** Mark money spent under no budget at all — the row a reviewer looks for. */
  warnUnlimited?: boolean;
}) {
  const t = useT();
  const money = useMoney();
  if (warnUnlimited && !policy && spend > 0) {
    return (
      <span className="tabular-nums">
        {money(spend)}{" "}
        <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-700">
          {t("common.noLimit")}
        </span>
      </span>
    );
  }
  return (
    <span className="tabular-nums">
      {money(spend)}{" "}
      <span className="text-xs text-slate-400">
        · {policy ?? t("common.noLimit")}
      </span>
    </span>
  );
}

// A list row: the team plus the counts derived from the user and key lists
// (null while those are loading or unreadable).
interface TeamRow {
  tm: Team;
  members: number | null;
  keys: number | null;
}

// The list's columns. Which show is the viewer's choice, stored per browser;
// `name` is the row's handle and cannot be hidden.
function teamColumns(
  t: ReturnType<typeof useT>,
  canReadKeys: boolean,
): Column<TeamRow>[] {
  const columns: (Column<TeamRow> | false)[] = [
    {
      id: "name",
      label: "teams.th.team",
      value: ({ tm }) => tm.name.toLowerCase(),
      cell: ({ tm }) => (
        <>
          {tm.name}
          {(tm.suspended || tm.org_suspended) && <StoppedBadge />}
        </>
      ),
      sub: ({ tm }) =>
        tm.name !== tm.id && <div className="font-mono text-[11px] text-slate-500">{tm.id}</div>,
      csvHead: ["id", t("teams.th.team")],
      csv: ({ tm }) => [tm.id, tm.name],
    },
    { id: "org", label: "teams.th.org", value: ({ tm }) => tm.org_name },
    {
      id: "use_case",
      label: "teams.th.useCase",
      value: ({ tm }) => tm.use_case,
      cell: ({ tm }) =>
        tm.use_case ? (
          <span className="text-slate-600">{tm.use_case}</span>
        ) : (
          <span className="text-slate-400">{t("teams.useCaseMissing")}</span>
        ),
    },
    {
      id: "risk",
      label: "teams.th.risk",
      // high > limited > minimal > unclassified, so a descending sort leads with high risk.
      value: ({ tm }) => ({ high: 3, limited: 2, minimal: 1 })[tm.risk_class ?? ""] ?? null,
      cell: ({ tm }) => <RiskBadge risk={tm.risk_class} annexIii={tm.annex_iii} />,
      csv: ({ tm }) => [tm.risk_class ?? ""],
    },
    { id: "owner", label: "teams.th.owner", value: ({ tm }) => tm.owner },
    { id: "contact", label: "teams.th.contact", value: ({ tm }) => tm.contact },
    { id: "members", label: "teams.th.members", right: true, value: (r) => r.members },
    canReadKeys && { id: "keys", label: "teams.th.keys", right: true, value: (r) => r.keys },
    {
      id: "models",
      label: "teams.th.models",
      right: true,
      value: ({ tm }) => (tm.allowed_models ?? []).length || null,
      cell: ({ tm }) => {
        const models = tm.allowed_models ?? [];
        return models.length ? num.format(models.length) : t("teams.allModels");
      },
      csv: ({ tm }) => [(tm.allowed_models ?? []).join(" ")],
    },
    {
      id: "spend_budget",
      label: "teams.th.spendBudget",
      className: "pl-4",
      value: ({ tm }) => tm.spend,
      cell: ({ tm }) => <SpendBar spend={tm.spend} policy={tm.budget_policy} warnUnlimited />,
      csvHead: [t("teams.th.spend"), t("teams.th.budget")],
      csv: ({ tm }) => [String(tm.spend), tm.budget_policy ?? ""],
    },
    {
      id: "member_budget",
      label: "teams.th.memberBudget",
      value: ({ tm }) => tm.member_budget_policy ?? null,
      cell: ({ tm }) => tm.member_budget_policy ?? "—",
    },
    {
      id: "limit_policy",
      label: "teams.th.limitPolicy",
      value: ({ tm }) => tm.limit_policy ?? null,
    },
    {
      id: "guardrail_policy",
      label: "teams.th.guardrailPolicy",
      value: ({ tm }) => tm.guardrail_policy ?? null,
    },
    {
      id: "audit_content",
      label: "teams.th.contentAudit",
      value: ({ tm }) => (tm.audit_content ? 1 : 0),
      cell: ({ tm }) => (tm.audit_content ? t("teams.on") : t("teams.off")),
      csv: ({ tm }) => [tm.audit_content ? t("teams.on") : t("teams.off")],
    },
    {
      id: "allow_content_export_langfuse",
      label: "teams.th.contentExport",
      value: ({ tm }) => (tm.allow_content_export_langfuse ? 1 : 0),
      cell: ({ tm }) =>
        tm.allow_content_export_langfuse ? t("teams.on") : t("teams.off"),
      csv: ({ tm }) => [
        tm.allow_content_export_langfuse ? t("teams.on") : t("teams.off"),
      ],
    },
  ];
  return columns.filter((c): c is Column<TeamRow> => c !== false);
}

const DEFAULT_COLUMNS = ["name", "org", "use_case", "risk", "members", "keys", "spend_budget"];

// Quick filters over the list. `high_risk` is what a conformity review starts
// from: the high class or an Annex III flag, whichever is set.
const QUICK_FILTERS = {
  all: () => true,
  unclassified: (tm: Team) => !tm.risk_class,
  high_risk: (tm: Team) => tm.risk_class === "high" || tm.annex_iii,
  no_budget: (tm: Team) => !tm.budget_policy,
} as const;

export function Teams() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canWrite = "tenancy:write" in perms;
  const canReadKeys = "keys:read" in perms;
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  // Key counts are a convenience column: a failed or forbidden read shows "—".
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys, enabled: canReadKeys, retry: false });
  const [showCreate, setShowCreate] = useState(false);
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [view, setView] = useQuickFilter(QUICK_FILTERS);
  const money = useMoney();
  const [actionError, setActionError] = useState<string | null>(null);
  const orgsQ = useQuery({ queryKey: ["orgs"], queryFn: api.orgs, enabled: canWrite });
  const orgs = (orgsQ.data ?? []).map((org) => org.id);
  const { modelNames } = useLimitOptions(canWrite);

  const q = filter.toLowerCase();
  const allTeams = teams.data ?? [];
  const matching = allTeams.filter(
    (tm) =>
      tm.id.toLowerCase().includes(q) ||
      tm.name.toLowerCase().includes(q) ||
      tm.org_name.toLowerCase().includes(q) ||
      (tm.use_case ?? "").toLowerCase().includes(q),
  );
  const rows: TeamRow[] = matching
    .filter(QUICK_FILTERS[view])
    .map((tm) => ({
      tm,
      members: users.isSuccess ? teamMembers(users.data, tm.id).length : null,
      keys: keys.isSuccess ? activeTeamKeys(keys.data, tm.id).length : null,
    }));

  const deleteTeam = useMutation({
    mutationFn: (id: string) => api.deleteTeam(id, true),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["keys"] });
      qc.invalidateQueries({ queryKey: ["session"] });
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });

  const totalSpend = allTeams.reduce((sum, tm) => sum + tm.spend, 0);
  const unclassified = allTeams.filter(QUICK_FILTERS.unclassified).length;

  const noTeams = teams.isSuccess && allTeams.length === 0;
  const addTeam = canWrite && !showCreate && (
    <Button size="sm" disabled={orgsQ.isPending || orgsQ.isError} onClick={() => setShowCreate(true)}>
      {t("teams.newTeamBtn")}
    </Button>
  );

  return (
    <>
      {teams.isSuccess && allTeams.length > 0 && (
        <div className="mb-4 grid gap-4 sm:grid-cols-3">
          <Kpi label={t("teams.kpi.teams")} value={num.format(allTeams.length)} />
          <Kpi label={t("teams.kpi.spend")} value={money(totalSpend)} />
          <Kpi
            label={t("teams.kpi.aiAct")}
            value={
              unclassified > 0
                ? t("teams.kpi.unclassified", { n: unclassified })
                : t("teams.kpi.allClassified")
            }
          />
        </div>
      )}
      <Card>
        {showCreate && (
          <CreateTeam
            onCancel={() => setShowCreate(false)}
            orgs={orgs}
            modelNames={modelNames}
            onDone={() => {
              setShowCreate(false);
              qc.invalidateQueries({ queryKey: ["teams"] });
              qc.invalidateQueries({ queryKey: ["orgs"] });
            }}
          />
        )}
        <QuickFilters
          label={t("teams.quickFilter")}
          filters={QUICK_FILTERS}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`teams.quick.${key}`, { n })}
        />
        <DataTable
          table="teams"
          columns={teamColumns(t, canReadKeys)}
          defaultColumns={DEFAULT_COLUMNS}
          rows={rows}
          rowKey={({ tm }) => tm.id}
          href={({ tm }) => `/teams/${encodeURIComponent(tm.id)}`}
          rowTitle={({ tm }) => t("teams.openTitle", { team: tm.name })}
          total={teams.data?.length}
          title={
            <>
              <h2 className="text-sm font-semibold">{t("teams.title")}</h2>
              {actionError && <span className="text-xs text-danger">{actionError}</span>}
            </>
          }
          toolbar={
            <>
              {!noTeams && addTeam}
              <div className="w-56">
                <Input
                  placeholder={t("teams.filterPlaceholder")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
            </>
          }
          actions={
            canWrite
              ? ({ tm }) => (
                  <button
                    className="text-xs text-danger hover:underline"
                    disabled={deleteTeam.isPending}
                    title={t("teams.deleteTitle")}
                    onClick={async () => {
                      if ((await confirm({ title: t("teams.deleteConfirm", { id: tm.id }), confirmLabel: t("confirm.delete"), danger: true, typeToConfirm: tm.id }))) deleteTeam.mutate(tm.id);
                    }}
                  >
                    {t("teams.deleteBtn")}
                  </button>
                )
              : undefined
          }
        />
        {[teams.error, users.error, orgsQ.error].filter(Boolean).map((error, index) => (
          <p key={index} role="alert" className="text-sm text-danger">{error?.message}</p>
        ))}
        {!teams.isError && rows.length === 0 &&
          (teams.isLoading ? (
            <p className="text-sm text-slate-500">{t("common.loading")}</p>
          ) : (
            noTeams ? (
              <Empty title={t("teams.none")} hint={t("teams.noneHint")} action={addTeam} />
            ) : (
              <Empty title={t("teams.noMatch")} />
            )
          ))}
      </Card>
    </>
  );
}
