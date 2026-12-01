import { useEffect, useState } from "react";
import { DeletePolicyButton } from "../components/DeletePolicyButton";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import {
  api,
  type GuardrailPolicy,
  type GuardrailStepView,
  type LimitPolicy,
  type LimitPolicyBody,
  type LimitPolicyDefaults,
  type PolicyImpact,
  type ToolAccessBody,
  type ToolAccessPolicy,
} from "../api";
import { BudgetsTab } from "../components/BudgetsTab";
import { ToolAccessEditor } from "../components/ToolAccessEditor";
import { Button, Card, Input, rowCls, Select, Th, THead } from "../components/ui";
import { num } from "../lib/format";
import { caseTwin } from "../lib/policyNames";
import { useT, type MessageKey } from "../lib/i18n";
import { diffRows, emptyRateDims, RATE_DIM_ROWS } from "../lib/policyDimRows";

function AttachmentBadge({ scope, id }: { scope: string; id: string }) {
  return (
    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs">
      <span className="text-slate-400">{scope}:</span> <span className="font-medium">{id}</span>
    </span>
  );
}

// One step of a guardrail pipeline, rendered as a compact line:
// `type · mode · what it matches on`. The regex itself stays in the title
// tooltip — this table is for scanning; definitions are edited on the
// Config page.
function GuardrailStepLine({ s }: { s: GuardrailStepView }) {
  const t = useT();
  const parts: string[] = [];
  if (s.entities.length > 0) parts.push(s.entities.join(", "));
  if (s.terms.length > 0) parts.push(s.terms.join(", "));
  if (s.type === "presidio") {
    if (s.language) parts.push(s.language);
    if (s.score_threshold != null) parts.push(`≥ ${s.score_threshold}`);
  }
  if (s.endpoint) parts.push(s.endpoint);
  if (s.has_api_key) parts.push(t("policies.guardrailHasKey"));
  const patterns = Object.keys(s.patterns);
  const modeCls =
    s.mode === "block"
      ? "bg-red-100 text-red-700"
      : s.mode === "redact"
        ? "bg-amber-100 text-amber-700"
        : "bg-slate-100 text-slate-600";
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-xs">
      <span className="font-mono">{s.type}</span>
      <span className={"rounded px-1.5 py-0.5 text-[10px] font-medium " + modeCls}>{s.mode}</span>
      {parts.map((p, i) => (
        <span key={i} className="text-slate-500">{p}</span>
      ))}
      {patterns.map((name) => (
        <span key={name} className="text-slate-500" title={s.patterns[name]}>{name}</span>
      ))}
    </div>
  );
}

function GuardrailPolicies() {
  const t = useT();
  const q = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const policies = q.data?.guardrail_policies ?? [];
  return (
    <Card>
      <p className="mb-3 text-xs text-slate-500">{t("policies.guardrailIntro")}</p>
      {policies.length === 0 ? (
        <p className="text-sm text-slate-500">{t("policies.noGuardrails")}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("policies.th.policy")}</Th>
              <Th>{t("policies.th.steps")}</Th>
              <Th>{t("policies.th.attachedTo")}</Th>
            </THead>
            <tbody>
              {policies.map((p: GuardrailPolicy) => (
                <tr key={p.name} className={rowCls + " align-top"}>
                  <td className="py-2 font-mono text-xs">
                    {p.name}
                    {p.is_default && (
                      <span className="ml-1.5 rounded bg-accent-100 px-1.5 py-0.5 text-[10px] font-medium text-accent-800">
                        {t("policies.guardrailDefault")}
                      </span>
                    )}
                  </td>
                  <td className="py-2">
                    {p.steps.length === 0 ? (
                      <span className="text-xs text-slate-400">{t("policies.guardrailEmpty")}</span>
                    ) : (
                      <div className="space-y-1">
                        {p.steps.map((s, i) => (
                          <GuardrailStepLine key={i} s={s} />
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="py-2">
                    {p.attachments.length === 0 ? (
                      <span className="text-xs text-slate-400">{t("policies.unused")}</span>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {p.attachments.map((a) => (
                          <AttachmentBadge key={`${a.scope}:${a.id}`} scope={a.scope} id={a.id} />
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

// All permissions in matrix column order; scopes render as compact cells.
// Scope values → message keys, translated at render.
const SCOPE_KEYS: Record<string, MessageKey> = {
  all: "policies.scope.all",
  team: "policies.scope.team",
  own: "policies.scope.own",
};

function AccessMatrix() {
  const t = useT();
  const q = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const roles = q.data?.roles ?? {};
  const names = Object.keys(roles).sort();
  const permissions = Array.from(new Set(names.flatMap((r) => Object.keys(roles[r])))).sort();
  if (q.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  if (names.length === 0) return <p className="text-sm text-slate-500">{t("policies.noData")}</p>;
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("policies.accessTitle")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("policies.accessIntro")}</p>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
            <tr className="border-b border-line">
              <th className="py-1.5 pr-2 font-normal">{t("policies.th.permission")}</th>
              {names.map((r) => (
                <th key={r} className="px-2 py-1.5 text-center font-normal">
                  {r}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {permissions.map((p) => (
              <tr key={p} className="border-b border-line-soft hover:bg-hover-soft">
                <td className="py-1.5 pr-2 font-mono">{p}</td>
                {names.map((r) => {
                  const scope = roles[r][p];
                  return (
                    <td key={r} className="px-2 py-1.5 text-center">
                      {scope ? (
                        <span
                          className={
                            "inline-block rounded-sm px-2 py-0.5 " +
                            (scope === "all"
                              ? "bg-accent-100 text-accent-800"
                              : "bg-slate-100 text-slate-700")
                          }
                        >
                          {SCOPE_KEYS[scope] ? t(SCOPE_KEYS[scope]) : scope}
                        </span>
                      ) : (
                        <span className="text-slate-300">—</span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}


// ---------------------------------------------------------------------------
// Limit policies: versioned database records, attached by name from the
// entity (key, team, member, model, provider, MCP server, A2A agent).
// ---------------------------------------------------------------------------

/** A blank body: every rate dimension null. */
const EMPTY_BODY: LimitPolicyBody = { ...emptyRateDims() };

/** A version timestamp in the viewer's locale; the raw value if unparsable. */
function formatTs(raw: string): string {
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString();
}

function CaseTwinWarning({ name }: { name: string }) {
  const t = useT();
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const all = [
    ...(list.data?.limit_policies ?? []),
    ...(list.data?.budget_policies ?? []),
    ...(list.data?.tool_access_policies ?? []),
  ].map((p) => p.name);
  const twin = caseTwin(name, all);
  if (!twin) return null;
  return (
    <p className="text-xs text-amber-700" role="note">
      {t("policies.caseTwin", { name: twin })}
    </p>
  );
}

function PolicyDims({ p }: { p: Pick<LimitPolicyBody, "rpm" | "tpm" | "successful_rpm"> }) {
  const t = useT();
  const parts: string[] = [];
  if (p.rpm != null) parts.push(t("policies.dimRpm", { n: num.format(p.rpm) }));
  if (p.tpm != null) parts.push(t("policies.dimTpm", { n: num.format(p.tpm) }));
  if (p.successful_rpm != null)
    parts.push(t("policies.dimSuccessfulRpm", { n: num.format(p.successful_rpm) }));
  return <span className="tabular-nums">{parts.join(" · ") || "—"}</span>;
}

function StatusBadge({ status }: { status: string }) {
  const t = useT();
  const cls =
    status === "active"
      ? "bg-emerald-100 text-emerald-700"
      : status === "draft"
        ? "bg-amber-100 text-amber-700"
        : "bg-slate-100 text-slate-600";
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${cls}`}>
      {t(`policies.status.${status}` as MessageKey)}
    </span>
  );
}

function BodyForm({
  body,
  onChange,
  disabled,
}: {
  body: LimitPolicyBody;
  onChange: (body: LimitPolicyBody) => void;
  disabled: boolean;
}) {
  const t = useT();
  const toNumber = (value: string) => (value === "" ? null : Number(value));
  return (
    <div className="flex flex-wrap gap-3">
      {RATE_DIM_ROWS.map((row) => (
        <label key={row.key} className="text-xs text-slate-500">
          {t(row.label)}
          <Input
            type="number"
            min={0}
            disabled={disabled}
            value={body[row.key] ?? ""}
            placeholder={t("policies.emptyNoLimit")}
            onChange={(e) => onChange({ ...body, [row.key]: toNumber(e.target.value) })}
            className="mt-1 w-36"
          />
        </label>
      ))}
    </div>
  );
}

function ImpactPanel({ impact }: { impact: PolicyImpact }) {
  const t = useT();
  return (
    <div className="mt-3 rounded border border-line">
      <p className="border-b border-line-soft px-2 py-1 text-xs text-slate-500">
        {t("policies.impactTitle")}
        {impact.default_for.length > 0 &&
          ` · ${t("policies.defaultFor", {
            scopes: impact.default_for
              .map((scope) => t(`policies.defaults.${scope}` as MessageKey))
              .join(", "),
          })}`}
        {impact.keys_total > 0 && ` · ${t("policies.keysTotal", { n: impact.keys_total })}`}
      </p>
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
          <tr>
            <th className="px-2 py-1 font-normal">{t("policies.attachScope")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.attachId")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.impactCurrent")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.impactLastMinute")}</th>
          </tr>
        </thead>
        <tbody>
          {impact.attachments.map((row, i) => (
            <tr key={`${row.scope}:${row.id}:${i}`} className="border-t border-line-soft">
              <td className="px-2 py-1">{t(`policies.scope.${row.scope}` as MessageKey)}</td>
              <td className="px-2 py-1 font-mono">{row.id}</td>
              <td className="px-2 py-1 text-slate-500">
                {Object.entries(row.current)
                  .filter(([, value]) => value != null)
                  .map(([key, value]) => `${key}: ${value}`)
                  .join(" · ") || "—"}
              </td>
              <td className="px-2 py-1 tabular-nums">{row.requests_last_minute ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DiffTable({
  active,
  draft,
}: {
  active: LimitPolicyBody | undefined;
  draft: LimitPolicyBody | undefined;
}) {
  const t = useT();
  const rows: { key: keyof LimitPolicyBody; label: MessageKey }[] = diffRows();
  return (
    <div className="mt-3">
      <p className="mb-1 text-xs font-medium text-slate-500">{t("policies.diffTitle")}</p>
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
          <tr>
            <th className="py-1 pr-3 font-normal"> </th>
            <th className="py-1 pr-3 font-normal">{t("policies.diffActive")}</th>
            <th className="py-1 font-normal">{t("policies.diffDraft")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key} className="border-t border-line-soft">
              <td className="py-1 pr-3 text-slate-500">{t(row.label)}</td>
              <td className="py-1 pr-3 tabular-nums">{active ? String(active[row.key] ?? "—") : "—"}</td>
              <td className="py-1 tabular-nums">{draft ? String(draft[row.key] ?? "—") : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PolicyDefaults({
  names,
  defaults,
  canWrite,
}: {
  names: string[];
  defaults: LimitPolicyDefaults;
  canWrite: boolean;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [value, setValue] = useState<LimitPolicyDefaults>(defaults);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setValue(defaults), [defaults.member]);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.setPolicyDefaults({ member: value.member });
      await qc.invalidateQueries({ queryKey: ["policies"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("policies.defaultsTitle")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("policies.defaultsIntro")}</p>
      <div className="flex flex-wrap items-end gap-3">
        {(["member"] as const).map((scope) => (
          <label key={scope} className="text-xs text-slate-500">
            {t(`policies.defaults.${scope}` as MessageKey)}
            <Select
              value={value[scope] ?? ""}
              disabled={busy || !canWrite}
              onChange={(e) => setValue({ ...value, [scope]: e.target.value || null })}
              className="mt-1 w-56"
            >
              <option value="">{t("policies.defaults.none")}</option>
              {names.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </Select>
          </label>
        ))}
        {canWrite && (
          <Button type="button" disabled={busy} onClick={() => void save()}>
            {t("policies.saveDefaults")}
          </Button>
        )}
      </div>
      {error && <p className="mt-2 text-sm text-red-600">{error}</p>}
    </Card>
  );
}

function LimitPolicies() {
  const t = useT();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canWrite = "policies:write" in (session.data?.permissions ?? {});
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const policies = list.data?.limit_policies ?? [];
  // Version records come with the list for all-scope readers only; without
  // them the per-policy reads would be refused, so the editor stays closed.
  const canManage = policies.some((p) => p.active !== undefined);

  const [selected, setSelected] = useState<string | null>(null);
  const detail = useQuery({
    queryKey: ["policy", selected],
    queryFn: () => api.policy(selected as string),
    enabled: !!selected && canManage,
  });
  const [body, setBody] = useState<LimitPolicyBody>(EMPTY_BODY);
  const [impact, setImpact] = useState<PolicyImpact | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newBody, setNewBody] = useState<LimitPolicyBody>(EMPTY_BODY);

  const draftKey = detail.data?.policy.draft
    ? `${detail.data.policy.draft.version}:${detail.data.policy.draft.hash}`
    : "";
  const activeKey = detail.data?.policy.active ? `${detail.data.policy.active.version}` : "";
  useEffect(() => {
    const data = detail.data;
    if (!data) return;
    const source = data.policy.draft ?? data.policy.active;
    setBody(source ? { ...source.body } : { ...EMPTY_BODY });
    setImpact(null);
    setError(null);
    // Re-seed when the selected policy or its draft identity changes, not on
    // every background refetch (that would discard an editor in progress).
  }, [selected, draftKey, activeKey]);

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      await qc.invalidateQueries({ queryKey: ["policies"] });
      if (selected) await qc.invalidateQueries({ queryKey: ["policy", selected] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  // The body goes out as edited: rate dimensions only.
  const wire = (b: LimitPolicyBody): LimitPolicyBody => b;

  const create = () =>
    run(async () => {
      if (!newName.trim()) {
        setError("name is required");
        return;
      }
      const created = await api.createPolicy({
        name: newName.trim(),
        description: newDescription.trim() || null,
        ...wire(newBody),
      });
      setCreating(false);
      setNewName("");
      setNewDescription("");
      setNewBody({ ...EMPTY_BODY });
      setSelected(created.id);
    });

  const saveDraft = () => run(() => api.savePolicyDraft(selected as string, wire(body)));
  const activate = () => run(() => api.activatePolicy(selected as string));
  const deactivate = () => run(() => api.deactivatePolicy(selected as string));
  const activateVersion = (version: number) =>
    run(() => api.activatePolicy(selected as string, version));
  const showImpact = (version?: number) =>
    run(async () => {
      const data = await api.policyImpact(selected as string, version);
      setImpact(data);
    });

  const policy = detail.data?.policy;
  const versions = detail.data?.versions ?? [];
  const defaults = list.data?.limit_policy_defaults ?? { member: null };

  return (
    <div className="space-y-3">
      <Card>
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div className="max-w-3xl text-xs text-slate-500">
            <p>{t("policies.limitsIntroShort")}</p>
            <details className="mt-1">
              <summary className="cursor-pointer text-accent">{t("policies.more")}</summary>
              <p className="mt-1">{t("policies.limitsIntro")}</p>
            </details>
          </div>
          {canWrite && (
            <Button type="button" onClick={() => setCreating((v) => !v)}>
              {creating ? t("policies.cancel") : t("policies.newPolicy")}
            </Button>
          )}
        </div>
        {creating && (
          <div className="mb-4 space-y-3 rounded border border-line bg-slate-50 p-3">
            <div className="flex flex-wrap gap-3">
              <label className="text-xs text-slate-500">
                {t("policies.name")}
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  className="mt-1 w-64"
                />
              </label>
              <div className="w-full">
                <CaseTwinWarning name={newName} />
              </div>
              <label className="text-xs text-slate-500">
                {t("policies.description")}
                <Input
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  className="mt-1 w-80"
                />
              </label>
            </div>
            <BodyForm body={newBody} onChange={setNewBody} disabled={busy} />
            <Button type="button" disabled={busy || !canWrite} onClick={() => void create()}>
              {t("policies.create")}
            </Button>
          </div>
        )}

        <div className="grid gap-4 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1.2fr)]">
          <div className="min-w-0">
            {policies.length === 0 ? (
              <p className="text-sm text-slate-500">{t("policies.noLimits")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <THead>
                    <Th>{t("policies.th.policy")}</Th>
                    <Th>{t("policies.th.limits")}</Th>
                    <Th>{t("policies.th.attachedTo")}</Th>
                  </THead>
                  <tbody>
                    {policies.map((p: LimitPolicy) => (
                      <tr
                        key={p.id}
                        className={
                          rowCls +
                          " align-top" +
                          (canManage ? " cursor-pointer" : "") +
                          (selected === p.id ? " bg-accent-100 hover:bg-accent-100" : "")
                        }
                        aria-selected={selected === p.id}
                        onClick={() => canManage && setSelected(p.id)}
                      >
                        <td className="py-2">
                          <div
                            className={
                              "font-mono text-xs " + (selected === p.id ? "font-semibold" : "")
                            }
                          >
                            {p.name}
                          </div>
                          {p.description && (
                            <div className="text-xs text-slate-500">{p.description}</div>
                          )}
                          <div className="mt-1 flex gap-1">
                            {p.active === undefined ? null : p.active ? (
                              <StatusBadge status="active" />
                            ) : (
                              <StatusBadge status="inactive" />
                            )}
                            {p.draft ? <StatusBadge status="draft" /> : null}
                          </div>
                        </td>
                        <td className="py-2">
                          {p.active !== undefined && !p.active ? (
                            <span className="whitespace-nowrap text-xs text-slate-400">
                              {t("policies.enforcesNothing")}
                            </span>
                          ) : (
                            <PolicyDims p={p} />
                          )}
                          {p.draft && (
                            <div className="mt-1 text-xs text-amber-700">
                              {t("policies.draftValues")} <PolicyDims p={p.draft.body} />
                            </div>
                          )}
                        </td>
                        <td className="py-2">
                          {p.attachments.length === 0 ? (
                            <span className="text-xs text-slate-400">{t("policies.unused")}</span>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {p.active === null && (
                                <p className="w-full text-xs text-amber-700" role="note">
                                  {t("policies.inertWarning")}
                                </p>
                              )}
                              {p.attachments.map((a) => (
                                <AttachmentBadge
                                  key={`${a.scope}:${a.id}`}
                                  scope={a.scope}
                                  id={a.id}
                                />
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {canManage && (
            <div className="min-w-0">
              {!selected ? (
                <div className="rounded border border-dashed border-line px-4 py-10 text-center">
                  <p className="text-sm font-medium">{t("policies.selectPolicy")}</p>
                  <p className="mt-1 text-xs text-slate-500">{t("policies.selectPolicyHint")}</p>
                </div>
              ) : detail.isError ? (
                <p className="text-sm text-red-600">{(detail.error as Error).message}</p>
              ) : !policy ? (
                <p className="text-sm text-slate-500">{t("common.loading")}</p>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold">{policy.name}</h3>
                    {policy.active ? <StatusBadge status="active" /> : null}
                    {policy.draft ? <StatusBadge status="draft" /> : null}
                    <span className="text-xs text-slate-500">
                      {t("policies.createdBy")} {policy.created_by}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500">{t("policies.editorHint")}</p>
                  <BodyForm body={body} onChange={setBody} disabled={busy || !canWrite} />
                  <div className="flex flex-wrap gap-2">
                    {canWrite && (
                      <>
                        <Button type="button" disabled={busy} onClick={() => void saveDraft()}>
                          {t("policies.saveDraft")}
                        </Button>
                        <Button
                          type="button"
                          disabled={busy || !policy.draft}
                          title={policy.draft ? undefined : t("policies.activateNeedsDraft")}
                          onClick={() => void activate()}
                        >
                          {t("policies.activate")}
                        </Button>
                        <Button
                          type="button"
                          disabled={busy || !policy.active}
                          title={policy.active ? undefined : t("policies.deactivateNeedsActive")}
                          onClick={() => void deactivate()}
                        >
                          {t("policies.deactivate")}
                        </Button>
                        <DeletePolicyButton
                          id={policy.id}
                          name={policy.name}
                          inUse={(policies.find((p) => p.id === policy.id)?.attachments.length ?? 0) > 0}
                          disabled={busy}
                          onDeleted={() => setSelected(null)}
                        />
                      </>
                    )}
                    <Button type="button" disabled={busy} onClick={() => void showImpact()}>
                      {t("policies.impact")}
                    </Button>
                  </div>
                  {error && <p className="text-sm text-red-600">{error}</p>}
                  {impact && <ImpactPanel impact={impact} />}
                  <DiffTable active={policy.active?.body} draft={policy.draft?.body} />
                  {versions.length > 0 && (
                    <div>
                      <p className="mb-1 text-xs font-medium text-slate-500">
                        {t("policies.versions")}
                      </p>
                      <table className="w-full text-xs">
                        <tbody>
                          {[...versions].reverse().map((v) => (
                            <tr key={v.version} className="border-t border-line-soft">
                              <td className="py-1 pr-2 tabular-nums">v{v.version}</td>
                              <td className="py-1 pr-2">
                                <StatusBadge status={v.status} />
                              </td>
                              <td className="py-1 pr-2 text-slate-500">
                                {formatTs(v.activated_at ?? v.created_at)}
                              </td>
                              <td className="py-1 text-right">
                                {canWrite && v.status !== "active" && (
                                  <button
                                    type="button"
                                    className="text-xs text-slate-600 underline"
                                    disabled={busy}
                                    onClick={() => void activateVersion(v.version)}
                                  >
                                    {t("policies.activateVersion")}
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </Card>
      <PolicyDefaults
        names={policies.map((p) => p.name)}
        defaults={defaults}
        canWrite={canWrite}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Tool access policies: the same versioned records, a pattern body instead of
// ceilings. The tab is the kind selector — rate policies on "limits", who may
// call which approved MCP tools here.
// ---------------------------------------------------------------------------

// One section of a tool body as the diff shows it: absent restricts nothing,
// present-with-empty-allow permits nothing — the two must not read alike.
function sectionText(section: { allow: string[]; deny: string[] } | null | undefined): string {
  if (section == null) return "—";
  const list = (patterns: string[]) => (patterns.length ? patterns.join(", ") : "(empty)");
  return `allow: ${list(section.allow)} · deny: ${list(section.deny)}`;
}

function ToolDiffTable({
  active,
  draft,
}: {
  active: ToolAccessBody | undefined;
  draft: ToolAccessBody | undefined;
}) {
  const t = useT();
  const rows: { key: keyof ToolAccessBody; label: string }[] = [
    { key: "servers", label: t("toolEditor.serversTitle") },
    { key: "tools", label: t("toolEditor.toolsTitle") },
  ];
  return (
    <div className="mt-3">
      <p className="mb-1 text-xs font-medium text-slate-500">{t("policies.diffTitle")}</p>
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
          <tr>
            <th className="py-1 pr-3 font-normal"> </th>
            <th className="py-1 pr-3 font-normal">{t("policies.diffActive")}</th>
            <th className="py-1 font-normal">{t("policies.diffDraft")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key} className="border-t border-line-soft">
              <td className="py-1 pr-3 text-slate-500">{row.label}</td>
              <td className="py-1 pr-3 font-mono">{sectionText(active?.[row.key])}</td>
              <td className="py-1 font-mono">{sectionText(draft?.[row.key])}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// The active body as the list shows it: the sections' pattern counts, with
// the deny lists called out — they are the point of the kind.
function ToolDims({ body }: { body: ToolAccessBody | null }) {
  const t = useT();
  if (!body) return <span className="text-xs text-slate-400">{t("policies.enforcesNothing")}</span>;
  const parts: string[] = [];
  for (const [name, section] of [
    [t("toolEditor.serversTitle"), body.servers],
    [t("toolEditor.toolsTitle"), body.tools],
  ] as const) {
    if (section == null) continue;
    parts.push(
      `${name}: ${section.allow.length} ${t("toolEditor.allow").toLowerCase()}` +
        (section.deny.length ? ` / ${section.deny.length} ${t("toolEditor.deny").toLowerCase()}` : ""),
    );
  }
  return <span className="text-xs">{parts.join(" · ") || t("toolEditor.unrestricted")}</span>;
}

function ToolAccessDefault({
  names,
  value,
  canWrite,
}: {
  names: string[];
  value: string | null;
  canWrite: boolean;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [selected, setSelected] = useState<string>(value ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setSelected(value ?? ""), [value]);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.setToolAccessDefault(selected || null);
      await qc.invalidateQueries({ queryKey: ["policies"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("policies.toolDefaultTitle")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("policies.toolDefaultIntro")}</p>
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-500">
          {t("policies.defaults.tool_access")}
          <Select
            value={selected}
            disabled={busy || !canWrite}
            onChange={(e) => setSelected(e.target.value)}
            className="mt-1 w-56"
          >
            <option value="">{t("policies.defaults.none")}</option>
            {names.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </Select>
        </label>
        {canWrite && (
          <Button type="button" disabled={busy} onClick={() => void save()}>
            {t("policies.saveDefaults")}
          </Button>
        )}
      </div>
      {error && <p className="mt-2 text-sm text-red-600">{error}</p>}
    </Card>
  );
}

function ToolAccessPolicies() {
  const t = useT();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canWrite = "policies:write" in (session.data?.permissions ?? {});
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const policies = list.data?.tool_access_policies ?? [];
  // Version records come with the list for all-scope readers only, like the
  // rate ones; without them the editor stays closed.
  const canManage = policies.some((p) => p.active !== undefined);

  const [selected, setSelected] = useState<string | null>(null);
  const detail = useQuery({
    queryKey: ["policy", selected],
    queryFn: () => api.toolAccessPolicy(selected as string),
    enabled: !!selected && canManage,
  });
  const [body, setBody] = useState<ToolAccessBody>({});
  const [impact, setImpact] = useState<PolicyImpact | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newBody, setNewBody] = useState<ToolAccessBody>({});

  const draftKey = detail.data?.policy.draft
    ? `${detail.data.policy.draft.version}:${detail.data.policy.draft.hash}`
    : "";
  const activeKey = detail.data?.policy.active ? `${detail.data.policy.active.version}` : "";
  useEffect(() => {
    const data = detail.data;
    if (!data) return;
    const source = data.policy.draft ?? data.policy.active;
    setBody(source ? { ...source.body } : {});
    setImpact(null);
    setError(null);
    setWarnings([]);
    // Re-seed when the selected policy or its draft identity changes, not on
    // every background refetch (that would discard an editor in progress).
  }, [selected, draftKey, activeKey]);

  const run = async (action: () => Promise<{ warnings?: string[] } | unknown>) => {
    setBusy(true);
    setError(null);
    try {
      const out = await action();
      setWarnings((out as { warnings?: string[] })?.warnings ?? []);
      await qc.invalidateQueries({ queryKey: ["policies"] });
      if (selected) await qc.invalidateQueries({ queryKey: ["policy", selected] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const create = () =>
    run(async () => {
      if (!newName.trim()) {
        setError("name is required");
        return;
      }
      const created = await api.createPolicy({
        name: newName.trim(),
        description: newDescription.trim() || null,
        kind: "tool_access",
        ...newBody,
      });
      setCreating(false);
      setNewName("");
      setNewDescription("");
      setNewBody({});
      setSelected(created.id);
      return created;
    });

  const saveDraft = () =>
    run(() => api.savePolicyDraft(selected as string, { kind: "tool_access", ...body }));
  const activate = () => run(() => api.activatePolicy(selected as string));
  const deactivate = () => run(() => api.deactivatePolicy(selected as string));
  const activateVersion = (version: number) =>
    run(() => api.activatePolicy(selected as string, version));
  const showImpact = (version?: number) =>
    run(async () => {
      const data = await api.policyImpact(selected as string, version);
      setImpact(data);
      return data;
    });

  const policy = detail.data?.policy;
  const versions = detail.data?.versions ?? [];

  return (
    <div className="space-y-3">
      <Card>
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <p className="max-w-3xl text-xs text-slate-500">{t("policies.toolIntro")}</p>
          {canWrite && (
            <Button type="button" onClick={() => setCreating((v) => !v)}>
              {creating ? t("policies.cancel") : t("policies.newPolicy")}
            </Button>
          )}
        </div>
        {creating && (
          <div className="mb-4 space-y-3 rounded border border-line bg-slate-50 p-3">
            <div className="flex flex-wrap gap-3">
              <label className="text-xs text-slate-500">
                {t("policies.name")}
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  className="mt-1 w-64"
                />
              </label>
              <div className="w-full">
                <CaseTwinWarning name={newName} />
              </div>
              <label className="text-xs text-slate-500">
                {t("policies.description")}
                <Input
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  className="mt-1 w-80"
                />
              </label>
            </div>
            <ToolAccessEditor body={newBody} onChange={setNewBody} disabled={busy} />
            <Button type="button" disabled={busy || !canWrite} onClick={() => void create()}>
              {t("policies.create")}
            </Button>
          </div>
        )}

        <div className="grid gap-4 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1.2fr)]">
          <div className="min-w-0">
            {policies.length === 0 ? (
              <p className="text-sm text-slate-500">{t("policies.noToolPolicies")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <THead>
                    <Th>{t("policies.th.policy")}</Th>
                    <Th>{t("policies.th.rules")}</Th>
                    <Th>{t("policies.th.attachedTo")}</Th>
                  </THead>
                  <tbody>
                    {policies.map((p: ToolAccessPolicy) => (
                      <tr
                        key={p.id}
                        className={
                          rowCls +
                          " align-top" +
                          (canManage ? " cursor-pointer" : "") +
                          (selected === p.id ? " bg-accent-100 hover:bg-accent-100" : "")
                        }
                        aria-selected={selected === p.id}
                        onClick={() => canManage && setSelected(p.id)}
                      >
                        <td className="py-2">
                          <div
                            className={
                              "font-mono text-xs " + (selected === p.id ? "font-semibold" : "")
                            }
                          >
                            {p.name}
                          </div>
                          {p.description && (
                            <div className="text-xs text-slate-500">{p.description}</div>
                          )}
                          <div className="mt-1 flex gap-1">
                            {p.active === undefined ? null : p.active ? (
                              <StatusBadge status="active" />
                            ) : (
                              <StatusBadge status="inactive" />
                            )}
                            {p.draft ? <StatusBadge status="draft" /> : null}
                          </div>
                        </td>
                        <td className="py-2">
                          <ToolDims body={p.body} />
                        </td>
                        <td className="py-2">
                          {p.attachments.length === 0 ? (
                            <span className="text-xs text-slate-400">{t("policies.unused")}</span>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {p.active === null && (
                                <p className="w-full text-xs text-amber-700" role="note">
                                  {t("policies.inertWarning")}
                                </p>
                              )}
                              {p.attachments.map((a) => (
                                <AttachmentBadge
                                  key={`${a.scope}:${a.id}`}
                                  scope={a.scope}
                                  id={a.id}
                                />
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {canManage && (
            <div className="min-w-0">
              {!selected ? (
                <div className="rounded border border-dashed border-line px-4 py-10 text-center">
                  <p className="text-sm font-medium">{t("policies.selectPolicy")}</p>
                  <p className="mt-1 text-xs text-slate-500">{t("policies.selectPolicyHint")}</p>
                </div>
              ) : detail.isError ? (
                <p className="text-sm text-red-600">{(detail.error as Error).message}</p>
              ) : !policy ? (
                <p className="text-sm text-slate-500">{t("common.loading")}</p>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold">{policy.name}</h3>
                    {policy.active ? <StatusBadge status="active" /> : null}
                    {policy.draft ? <StatusBadge status="draft" /> : null}
                    <span className="text-xs text-slate-500">
                      {t("policies.createdBy")} {policy.created_by}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500">{t("policies.editorHint")}</p>
                  <ToolAccessEditor body={body} onChange={setBody} disabled={busy || !canWrite} />
                  <div className="flex flex-wrap gap-2">
                    {canWrite && (
                      <>
                        <Button type="button" disabled={busy} onClick={() => void saveDraft()}>
                          {t("policies.saveDraft")}
                        </Button>
                        <Button
                          type="button"
                          disabled={busy || !policy.draft}
                          title={policy.draft ? undefined : t("policies.activateNeedsDraft")}
                          onClick={() => void activate()}
                        >
                          {t("policies.activate")}
                        </Button>
                        <Button
                          type="button"
                          disabled={busy || !policy.active}
                          title={policy.active ? undefined : t("policies.deactivateNeedsActive")}
                          onClick={() => void deactivate()}
                        >
                          {t("policies.deactivate")}
                        </Button>
                        <DeletePolicyButton
                          id={policy.id}
                          name={policy.name}
                          inUse={(policies.find((p) => p.id === policy.id)?.attachments.length ?? 0) > 0}
                          disabled={busy}
                          onDeleted={() => setSelected(null)}
                        />
                      </>
                    )}
                    <Button type="button" disabled={busy} onClick={() => void showImpact()}>
                      {t("policies.impact")}
                    </Button>
                  </div>
                  {error && <p className="text-sm text-red-600">{error}</p>}
                  {warnings.length > 0 && (
                    <div className="rounded border border-amber-200 bg-amber-50 p-2">
                      <p className="text-xs font-medium text-amber-800">
                        {t("policies.patternWarnings")}
                      </p>
                      <ul className="mt-1 list-inside list-disc text-xs text-amber-700">
                        {warnings.map((w) => (
                          <li key={w}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {impact && <ImpactPanel impact={impact} />}
                  <ToolDiffTable active={policy.active?.body} draft={policy.draft?.body} />
                  {versions.length > 0 && (
                    <div>
                      <p className="mb-1 text-xs font-medium text-slate-500">
                        {t("policies.versions")}
                      </p>
                      <table className="w-full text-xs">
                        <tbody>
                          {[...versions].reverse().map((v) => (
                            <tr key={v.version} className="border-t border-line-soft">
                              <td className="py-1 pr-2 tabular-nums">v{v.version}</td>
                              <td className="py-1 pr-2">
                                <StatusBadge status={v.status} />
                              </td>
                              <td className="py-1 pr-2 text-slate-500">
                                {formatTs(v.activated_at ?? v.created_at)}
                              </td>
                              <td className="py-1 text-right">
                                {canWrite && v.status !== "active" && (
                                  <button
                                    type="button"
                                    className="text-xs text-slate-600 underline"
                                    disabled={busy}
                                    onClick={() => void activateVersion(v.version)}
                                  >
                                    {t("policies.activateVersion")}
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </Card>
      <ToolAccessDefault
        names={policies.map((p) => p.name)}
        value={list.data?.tool_access_default ?? null}
        canWrite={canWrite}
      />
    </div>
  );
}

const TABS = ["limits", "toolAccess", "budget", "guardrails", "access"] as const;
type Tab = (typeof TABS)[number];

export function Policies() {
  const t = useT();
  // Tab lives in the URL (?tab=…) so refresh, back button and deep links work.
  const [params, setParams] = useSearchParams();
  const raw = params.get("tab");
  // The two former policy tabs are one now; their old links still land
  // there, and the rate tab went the same way: per-model ceilings are limit
  // policies since their import, shown on the limits tab.
  const legacy =
    raw === "named" || raw === "ratePolicies" || raw === "rate" ? "limits" : raw;
  const tab: Tab = TABS.includes(legacy as Tab) ? (legacy as Tab) : "limits";
  const setTab = (t: Tab) => setParams({ tab: t });
  const tabCls = (active: boolean) =>
    "border-b-2 px-1 pb-2 text-sm font-medium " +
    (active
      ? "border-slate-900 text-slate-900"
      : "border-transparent text-slate-500");
  return (
    <div className="space-y-4">
      <div className="flex gap-6 border-b border-slate-200">
        <button className={tabCls(tab === "limits")} onClick={() => setTab("limits")}>
          {t("policies.tab.limits")}
        </button>
        <button className={tabCls(tab === "toolAccess")} onClick={() => setTab("toolAccess")}>
          {t("policies.tab.toolAccess")}
        </button>
        <button className={tabCls(tab === "budget")} onClick={() => setTab("budget")}>
          {t("policies.tab.budget")}
        </button>
        <button className={tabCls(tab === "guardrails")} onClick={() => setTab("guardrails")}>
          {t("policies.tab.guardrails")}
        </button>
        <button className={tabCls(tab === "access")} onClick={() => setTab("access")}>
          {t("policies.tab.access")}
        </button>
      </div>
      {tab === "limits" ? (
        <LimitPolicies />
      ) : tab === "toolAccess" ? (
        <ToolAccessPolicies />
      ) : tab === "budget" ? (
        <BudgetsTab />
      ) : tab === "guardrails" ? (
        <GuardrailPolicies />
      ) : (
        <AccessMatrix />
      )}
    </div>
  );
}
