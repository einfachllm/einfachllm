import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import {
  api,
  type CacheBody,
  type CachePolicy,
  type BudgetWindow,
  type GuardrailPolicy,
  type GuardrailStepView,
  type LimitPolicy,
  type LimitPolicyBody,
  type ToolAccessBody,
  type ToolAccessPolicy,
} from "../api";
import {
  BudgetBodyForm,
  budgetWindows,
  emptyBudgetBody,
  type BudgetFormBody,
} from "../components/BudgetBodyForm";
import { BudgetsTab } from "../components/BudgetsTab";
import { ttlText, useCacheSummary } from "../components/CachePolicySelect";
import { ToolAccessEditor } from "../components/ToolAccessEditor";
import { PolicyFallbacks } from "../components/PolicyFallbacks";
import { QueryStatus } from "../components/QueryStatus";
import {
  AttachmentBadge,
  kindSpec,
  VersionedPolicyPanel,
  type AnyKindSpec,
  type PanelOps,
  type PanelRow,
} from "../components/VersionedPolicyPanel";
import { Card, Field, Input, rowCls, Select, Th, THead } from "../components/ui";
import { windowsText } from "../lib/budget";
import { num, useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { diffRows, emptyRateDims, RATE_DIM_ROWS } from "../lib/policyDimRows";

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

export function PolicyDims({ p }: { p: Pick<LimitPolicyBody, "rpm" | "tpm" | "successful_rpm"> }) {
  const t = useT();
  const parts: string[] = [];
  if (p.rpm != null) parts.push(t("policies.dimRpm", { n: num.format(p.rpm) }));
  if (p.tpm != null) parts.push(t("policies.dimTpm", { n: num.format(p.tpm) }));
  if (p.successful_rpm != null)
    parts.push(t("policies.dimSuccessfulRpm", { n: num.format(p.successful_rpm) }));
  return <span className="tabular-nums">{parts.join(" · ") || "—"}</span>;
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
export function ToolDims({ body }: { body: ToolAccessBody | null }) {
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


// The cache body editor: TTL in seconds, the per-scope entry cap, and who
// shares the stored answers. The server enforces the bounds and says which.
function CacheBodyForm({
  body,
  onChange,
  disabled,
}: {
  body: CacheBody;
  onChange: (body: CacheBody) => void;
  disabled: boolean;
}) {
  const t = useT();
  const int = (v: string) => (v === "" ? 0 : Math.trunc(Number(v)));
  const float = (v: string, fallback: number) => {
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  };
  const sem = body.semantic ?? null;
  const setSemantic = (enabled: boolean) => {
    if (!enabled) {
      const next: CacheBody = {
        ttl_seconds: body.ttl_seconds,
        max_entries: body.max_entries,
        share: body.share,
      };
      onChange(next);
      return;
    }
    onChange({
      ...body,
      semantic: sem ?? {
        embedding_model: "",
        similarity_threshold: 0.95,
        max_embed_chars: 4000,
        max_temperature: 0.3,
      },
    });
  };
  return (
    <div className="space-y-4">
      <div className="grid max-w-xl grid-cols-1 gap-3 sm:grid-cols-3">
        <Field label={t("cache.ttl")}>
          <Input
            type="number"
            min={60}
            value={body.ttl_seconds}
            disabled={disabled}
            onChange={(e) => onChange({ ...body, ttl_seconds: int(e.target.value) })}
          />
        </Field>
        <Field label={t("cache.maxEntries")}>
          <Input
            type="number"
            min={1}
            value={body.max_entries}
            disabled={disabled}
            onChange={(e) => onChange({ ...body, max_entries: int(e.target.value) })}
          />
        </Field>
        <Field label={t("cache.share")}>
          <Select
            value={body.share}
            disabled={disabled}
            onChange={(e) =>
              onChange({ ...body, share: e.target.value === "team" ? "team" : "key" })
            }
          >
            <option value="key">{t("cache.shareKey")}</option>
            <option value="team">{t("cache.shareTeam")}</option>
          </Select>
        </Field>
      </div>
      <div className="max-w-xl rounded-lg border border-line-soft p-3">
        <label className="flex items-center gap-2 text-xs font-medium text-ink">
          <input
            type="checkbox"
            checked={sem !== null}
            disabled={disabled}
            onChange={(e) => setSemantic(e.target.checked)}
          />
          {t("cache.semantic")}
        </label>
        <p className="mt-1 text-xs text-slate-500">{t("cache.semanticHint")}</p>
        {sem && (
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={t("cache.embeddingModel")}>
              <Input
                type="text"
                value={sem.embedding_model}
                placeholder={t("cache.embeddingModelPlaceholder")}
                disabled={disabled}
                onChange={(e) =>
                  onChange({ ...body, semantic: { ...sem, embedding_model: e.target.value } })
                }
              />
            </Field>
            <Field label={t("cache.similarityThreshold")}>
              <Input
                type="number"
                step="0.01"
                min={0.7}
                max={0.999}
                value={sem.similarity_threshold}
                disabled={disabled}
                onChange={(e) =>
                  onChange({
                    ...body,
                    semantic: { ...sem, similarity_threshold: float(e.target.value, 0.95) },
                  })
                }
              />
            </Field>
            <Field label={t("cache.maxEmbedChars")}>
              <Input
                type="number"
                min={16}
                max={32768}
                value={sem.max_embed_chars}
                disabled={disabled}
                onChange={(e) =>
                  onChange({ ...body, semantic: { ...sem, max_embed_chars: int(e.target.value) } })
                }
              />
            </Field>
            <Field label={t("cache.maxTemperature")}>
              <Input
                type="number"
                step="0.05"
                min={0}
                max={2}
                value={sem.max_temperature}
                disabled={disabled}
                onChange={(e) =>
                  onChange({
                    ...body,
                    semantic: { ...sem, max_temperature: float(e.target.value, 0.3) },
                  })
                }
              />
            </Field>
          </div>
        )}
      </div>
    </div>
  );
}

function CacheDiffTable({
  active,
  draft,
}: {
  active: CacheBody | undefined;
  draft: CacheBody | undefined;
}) {
  const t = useT();
  const semanticText = (b: CacheBody | undefined) => {
    if (!b) return "—";
    if (!b.semantic) return t("cache.semanticOff");
    return `${b.semantic.embedding_model} (>= ${b.semantic.similarity_threshold})`;
  };
  const rows: { label: string; text: (b: CacheBody | undefined) => string }[] = [
    { label: t("cache.ttl"), text: (b) => (b ? ttlText(b.ttl_seconds) : "—") },
    { label: t("cache.maxEntries"), text: (b) => (b ? num.format(b.max_entries) : "—") },
    {
      label: t("cache.share"),
      text: (b) => (b ? (b.share === "team" ? t("cache.shareTeam") : t("cache.shareKey")) : "—"),
    },
    { label: t("cache.semantic"), text: semanticText },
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
            <tr key={row.label} className="border-t border-line-soft">
              <td className="py-1 pr-3 text-slate-500">{row.label}</td>
              <td className="py-1 pr-3 font-mono">{row.text(active)}</td>
              <td className="py-1 font-mono">{row.text(draft)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Every policy kind in one list. Everything the lifecycle needs — the table,
// the type filter, creation, selection, re-seed, draft/activate/deactivate/
// rollback, impact, version list — lives in VersionedPolicyPanel; a kind
// only brings its body editor, its rules cell and its diff rows.
// ---------------------------------------------------------------------------

/** The wire kinds in list order; a former tab name maps onto its kind so old
 * links (`?tab=toolAccess`) still land on the right filter. */
const KINDS = ["rate", "budget", "tool_access", "cache"] as const;
const LEGACY_TAB_KIND: Record<string, string> = {
  limits: "rate",
  named: "rate",
  rate: "rate",
  ratePolicies: "rate",
  toolAccess: "tool_access",
  cache: "cache",
};

function Badge({ children }: { children: ReactNode }) {
  return (
    <span className="whitespace-nowrap rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
      {children}
    </span>
  );
}

function BudgetDims({ windows }: { windows: BudgetWindow[] | null | undefined }) {
  const t = useT();
  const money = useMoney();
  return <span className="text-xs">{windowsText(windows, money, t)}</span>;
}

function BudgetDiffTable({
  active,
  draft,
}: {
  active: BudgetFormBody | undefined;
  draft: BudgetFormBody | undefined;
}) {
  const t = useT();
  const money = useMoney();
  const text = (b: BudgetFormBody | undefined) =>
    b ? windowsText(budgetWindows(b), money, t) || "—" : "—";
  return (
    <div className="mt-3">
      <p className="mb-1 text-xs font-medium text-slate-500">{t("policies.diffTitle")}</p>
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
          <tr>
            <th className="py-1 pr-3 font-normal">{t("policies.diffActive")}</th>
            <th className="py-1 font-normal">{t("policies.diffDraft")}</th>
          </tr>
        </thead>
        <tbody>
          <tr className="border-t border-line-soft">
            <td className="py-1 pr-3">{text(active)}</td>
            <td className="py-1">{text(draft)}</td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}

function AllPolicies({ filter, onFilter }: { filter: string; onFilter: (kind: string) => void }) {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canWrite = "policies:write" in (session.data?.permissions ?? {});
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const cacheSummary = useCacheSummary();
  const data = list.data;
  const limits = data?.limit_policies ?? [];
  // Named budgets first; the content-addressed ones (upgrade import, a
  // picker's "Custom amount…") after them, marked as such.
  const budgets = [...(data?.budget_policies ?? [])].sort(
    (a, b) => Number(a.origin != null) - Number(b.origin != null),
  );
  const tools = data?.tool_access_policies ?? [];
  const caches = data?.cache_policies ?? [];
  const memberDefault = data?.limit_policy_defaults?.member ?? null;
  const toolDefault = data?.tool_access_default ?? null;
  // Version records come with the list for all-scope readers only; without
  // them the per-policy reads would be refused, so the editor stays closed.
  const canManage = [...limits, ...budgets, ...tools, ...caches].some(
    (p) => p.active !== undefined,
  );

  const kinds: AnyKindSpec[] = [
    kindSpec<LimitPolicyBody, LimitPolicy>({
      kind: "rate",
      label: t("policies.kind.rate"),
      rows: limits,
      ops: {
        fetchDetail: api.policy,
        create: (name, description, body) => api.createPolicy({ name, description, ...body }),
        saveDraft: api.savePolicyDraft,
        activate: api.activatePolicy,
        deactivate: api.deactivatePolicy,
        impact: (id) => api.policyImpact(id),
      },
      dims: (row) => <PolicyDims p={row} />,
      bodyDims: (body) => <PolicyDims p={body} />,
      badges: (row) =>
        row.name === memberDefault ? <Badge>{t("policies.budgetIsDefault")}</Badge> : null,
      emptyBody: () => ({ ...EMPTY_BODY }),
      renderEditor: (body, onChange, disabled) => (
        <BodyForm body={body} onChange={onChange} disabled={disabled} />
      ),
      renderDiff: (active, draft) => <DiffTable active={active} draft={draft} />,
    }),
    kindSpec<BudgetFormBody, PanelRow<BudgetFormBody> & BudgetRowFields>({
      kind: "budget",
      label: t("policies.kind.budget"),
      rows: budgets as unknown as (PanelRow<BudgetFormBody> & BudgetRowFields)[],
      ops: {
        fetchDetail: api.policy as unknown as PanelOps<BudgetFormBody>["fetchDetail"],
        create: (name, description, body) =>
          api.createPolicy({ name, description, kind: "budget", windows: budgetWindows(body) }),
        saveDraft: (id, body) =>
          api.savePolicyDraft(id, { kind: "budget", windows: budgetWindows(body) }),
        activate: api.activatePolicy,
        deactivate: api.deactivatePolicy,
        impact: (id) => api.policyImpact(id),
      },
      dims: (row) => <BudgetDims windows={row.windows} />,
      bodyDims: (body) => <BudgetDims windows={budgetWindows(body)} />,
      badges: (row) => (
        <>
          {row.is_default && <Badge>{t("policies.budgetIsDefault")}</Badge>}
          {row.origin != null && <Badge>{t("policies.budgetCustomBadge")}</Badge>}
        </>
      ),
      emptyBody: emptyBudgetBody,
      renderEditor: (body, onChange, disabled) => (
        <BudgetBodyForm body={body} onChange={onChange} disabled={disabled} />
      ),
      renderDiff: (active, draft) => <BudgetDiffTable active={active} draft={draft} />,
    }),
    kindSpec<ToolAccessBody, ToolAccessPolicy>({
      kind: "tool_access",
      label: t("policies.kind.tool_access"),
      rows: tools,
      ops: {
        fetchDetail: api.toolAccessPolicy,
        create: (name, description, body) =>
          api.createPolicy({ name, description, kind: "tool_access", ...body }),
        saveDraft: (id, body) => api.savePolicyDraft(id, { kind: "tool_access", ...body }),
        activate: api.activatePolicy,
        deactivate: api.deactivatePolicy,
        impact: (id) => api.policyImpact(id),
      },
      dims: (row) => <ToolDims body={row.body} />,
      bodyDims: (body) => <ToolDims body={body} />,
      badges: (row) =>
        row.name === toolDefault ? <Badge>{t("policies.toolDefaultBadge")}</Badge> : null,
      emptyBody: () => ({}),
      renderEditor: (body, onChange, disabled) => (
        <ToolAccessEditor body={body} onChange={onChange} disabled={disabled} />
      ),
      renderDiff: (active, draft) => <ToolDiffTable active={active} draft={draft} />,
      renderWarnings: (warnings) => (
        <div className="rounded border border-amber-200 bg-amber-50 p-2">
          <p className="text-xs font-medium text-amber-800">{t("policies.patternWarnings")}</p>
          <ul className="mt-1 list-inside list-disc text-xs text-amber-700">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      ),
    }),
    kindSpec<CacheBody, CachePolicy>({
      kind: "cache",
      label: t("policies.kind.cache"),
      rows: caches,
      ops: {
        fetchDetail: api.cachePolicy,
        create: (name, description, body) =>
          api.createPolicy({ name, description, kind: "cache", ...body }),
        saveDraft: (id, body) => api.savePolicyDraft(id, { kind: "cache", ...body }),
        activate: api.activatePolicy,
        deactivate: api.deactivatePolicy,
        impact: (id) => api.policyImpact(id),
      },
      dims: (row) => <span className="text-xs">{cacheSummary(row.body)}</span>,
      bodyDims: (body) => <span className="text-xs">{cacheSummary(body)}</span>,
      emptyBody: () => ({ ttl_seconds: 3600, max_entries: 1000, share: "key" }),
      renderEditor: (body, onChange, disabled) => (
        <CacheBodyForm body={body} onChange={onChange} disabled={disabled} />
      ),
      renderDiff: (active, draft) => <CacheDiffTable active={active} draft={draft} />,
    }),
  ];

  return (
    <>
      <QueryStatus query={list} />
      <VersionedPolicyPanel
        kinds={kinds}
        filter={filter}
        onFilter={onFilter}
        canManage={canManage}
        canWrite={canWrite}
        intro={
          <>
            <p>{t("policies.introShort")}</p>
            <details className="mt-1">
              <summary className="cursor-pointer text-accent">{t("policies.more")}</summary>
              <p className="mt-1">
                <strong>{t("policies.kind.rate")}:</strong> {t("policies.limitsIntro")}
              </p>
              <p className="mt-1">
                <strong>{t("policies.kind.budget")}:</strong> {t("policies.budgetPoliciesIntro")}
              </p>
              <p className="mt-1">
                <strong>{t("policies.kind.tool_access")}:</strong> {t("policies.toolIntro")}
              </p>
              <p className="mt-1">
                <strong>{t("policies.kind.cache")}:</strong> {t("policies.cacheIntroShort")}{" "}
                {t("policies.cacheIntro")}
              </p>
            </details>
          </>
        }
      />
    </>
  );
}

/** The budget row fields the list reads besides the shared ones. */
interface BudgetRowFields {
  windows: BudgetWindow[] | null;
  is_default: boolean;
  origin: string | null;
}

const TABS = ["policies", "budget", "guardrails", "access"] as const;
type Tab = (typeof TABS)[number];

export function Policies() {
  const t = useT();
  // Tab and type filter live in the URL (?tab=…&kind=…) so refresh, back
  // button and deep links work.
  const [params, setParams] = useSearchParams();
  const raw = params.get("tab") ?? "";
  // The former per-kind tabs are one list now; their old links land on it
  // with the kind filtered.
  const legacyKind = LEGACY_TAB_KIND[raw];
  const tab: Tab = legacyKind ? "policies" : TABS.includes(raw as Tab) ? (raw as Tab) : "policies";
  const rawKind = params.get("kind") ?? legacyKind ?? "";
  const kind = (KINDS as readonly string[]).includes(rawKind) ? rawKind : "";
  const setTab = (t: Tab) => setParams({ tab: t });
  const setKind = (k: string) => setParams(k ? { tab: "policies", kind: k } : { tab: "policies" });
  const tabCls = (active: boolean) =>
    "border-b-2 px-1 pb-2 text-sm font-medium " +
    (active ? "border-slate-900 text-slate-900" : "border-transparent text-slate-500");
  // The fallbacks card is page-level: the three scope defaults belong to no
  // single kind and apply deployment-wide, like the policies themselves.
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canWrite = "policies:write" in (session.data?.permissions ?? {});
  const list = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  return (
    <div className="space-y-4">
      <div className="flex gap-6 border-b border-slate-200">
        <button className={tabCls(tab === "policies")} onClick={() => setTab("policies")}>
          {t("policies.tab.policies")}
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
      {tab === "policies" ? (
        <AllPolicies filter={kind} onFilter={setKind} />
      ) : tab === "budget" ? (
        <BudgetsTab />
      ) : tab === "guardrails" ? (
        <GuardrailPolicies />
      ) : (
        <AccessMatrix />
      )}
      {/* The fallbacks belong to the policies; the budget overview shows what
          they resolve to, the guardrail and access tabs have none. Each
          picker offers only policies with an active version — an inactive
          one as a fallback would enforce nothing. (`active` is undefined for
          a team-scoped reader, who cannot write here anyway, so they still
          see the list.) */}
      {tab === "policies" && (
        <PolicyFallbacks
          limitNames={(list.data?.limit_policies ?? []).filter((p) => p.active !== null).map((p) => p.name)}
          budgetNames={(list.data?.budget_policies ?? []).filter((p) => p.windows != null).map((p) => p.name)}
          toolNames={(list.data?.tool_access_policies ?? []).filter((p) => p.active !== null).map((p) => p.name)}
          defaults={list.data?.limit_policy_defaults ?? {}}
          toolDefault={list.data?.tool_access_default ?? null}
          canWrite={canWrite}
        />
      )}
    </div>
  );
}
