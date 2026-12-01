// The Policies page's Budgets tab: the overview of every budgeted entity at
// the top, the budget policies below (list, window editor, the member
// budget default), with the content-addressed ones — imported or made by a
// picker's "Custom amount…" — collapsed under "Custom amounts".
import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type BudgetPeriod,
  type BudgetPolicy,
  type BudgetRow,
  type BudgetWindow,
  type BudgetWindowStatus,
} from "../api";
import {
  BUDGET_PERIODS,
  fullestShare,
  resetText,
  spendText,
  windowsText,
} from "../lib/budget";
import { useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { DeletePolicyButton } from "./DeletePolicyButton";
import { QueryStatus } from "./QueryStatus";
import { Button, Card, Empty, Field, Input, Select } from "./ui";

function ScopeBadge({ scope }: { scope: string }) {
  const t = useT();
  return (
    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600">
      {t(`policies.scope.${scope}` as MessageKey)}
    </span>
  );
}

export function BudgetBar({ window }: { window: BudgetWindowStatus }) {
  if (window.spent_share == null) {
    return <div className="h-1.5 w-32 rounded bg-slate-100" />;
  }
  const pct = Math.min(100, window.spent_share * 100);
  const over = window.spent_share >= 1;
  return (
    <div className="h-1.5 w-32 rounded bg-slate-200">
      <div
        className={"h-full rounded " + (over ? "bg-red-500" : "bg-slate-900")}
        style={{ width: `${pct}%` }}
      />
    </div>
  );
}

/** One budgeted entity's windows: share, spend, bar, reset. */
export function WindowTable({ windows }: { windows: BudgetWindowStatus[] }) {
  const t = useT();
  const money = useMoney();
  return (
    <table className="w-full text-sm">
      <tbody>
        {windows.map((window) => (
          <tr key={window.period} className="border-t border-line-soft">
            <td className="py-1.5 pr-4 text-xs text-slate-500">
              {t(`policies.period.${window.period}` as MessageKey)}
            </td>
            <td className="py-1.5 pr-4 text-right tabular-nums">{spendText(window, money, t)}</td>
            <td className="py-1.5 pr-4">
              <BudgetBar window={window} />
            </td>
            <td className="py-1.5 text-xs text-slate-500">{resetText(window, t)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Overview({ rows }: { rows: BudgetRow[] }) {
  const t = useT();
  const [level, setLevel] = useState<string>("");
  const levels = Array.from(new Set(rows.map((row) => row.level))).sort();
  // Sorted by how full the fullest window is: the ones about to bite first;
  // a budget that enforces nothing sorts last.
  const shown = rows
    .filter((row) => level === "" || row.level === level)
    .sort((a, b) => fullestShare(b.windows) - fullestShare(a.windows));
  return (
    <Card>
      <p className="mb-3 text-xs text-slate-500">{t("policies.budgetIntro")}</p>
      <div className="mb-3 flex items-center gap-2">
        <label className="text-xs text-slate-500" htmlFor="budget-level">
          {t("policies.budgetFilter")}
        </label>
        <Select
          id="budget-level"
          value={level}
          onChange={(e) => setLevel(e.target.value)}
          className="w-40"
        >
          <option value="">{t("policies.budgetAllScopes")}</option>
          {levels.map((name) => (
            <option key={name} value={name}>
              {t(`policies.scope.${name}` as MessageKey)}
            </option>
          ))}
        </Select>
      </div>
      {shown.length === 0 ? (
        <Empty title={t("policies.budgetEmpty")} />
      ) : (
        <div className="space-y-3" data-testid="budget-overview">
          {shown.map((row) => (
            <div key={`${row.level}:${row.id}`} className="rounded border border-line-soft p-3">
              <div className="mb-2 flex flex-wrap items-baseline gap-2">
                <ScopeBadge scope={row.level} />
                <span className="text-sm font-medium">{row.name}</span>
                {row.level === "member" && row.team_name && (
                  <span className="text-xs text-slate-500">
                    {t("policies.budgetInTeam", { team: row.team_name })}
                  </span>
                )}
                {row.service_user && (
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500">
                    {t("policies.budgetServiceUser")}
                  </span>
                )}
                <span className="text-xs text-slate-500">
                  {t("policies.budgetFrom", { policy: row.policy ?? "—" })}
                  {row.source === "default" ? ` · ${t("policies.budgetSourceDefault")}` : ""}
                </span>
              </div>
              {row.windows.length === 0 ? (
                <p className="text-xs text-amber-700">
                  {t("policies.budgetEnforcesNothing", {
                    policy: row.policy ?? "—",
                    source: row.source,
                  })}
                </p>
              ) : (
                <WindowTable windows={row.windows} />
              )}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

type Draft = { amount: string; period: BudgetPeriod };

/** The window rows of one budget policy, edited as text and parsed on save. */
function WindowRows({
  rows,
  onChange,
  disabled,
}: {
  rows: Draft[];
  onChange: (rows: Draft[]) => void;
  disabled: boolean;
}) {
  const t = useT();
  const used = new Set(rows.map((r) => r.period));
  return (
    <div className="space-y-2">
      {rows.map((row, i) => (
        <div key={i} className="flex flex-wrap items-end gap-2" data-testid="budget-window-row">
          <Field label={t("policies.budgetAmount")}>
            <Input
              inputMode="decimal"
              className="w-28"
              value={row.amount}
              disabled={disabled}
              onChange={(e) =>
                onChange(rows.map((r, j) => (j === i ? { ...r, amount: e.target.value } : r)))
              }
            />
          </Field>
          <Field label={t("policies.budgetPeriod")}>
            <Select
              className="w-44"
              value={row.period}
              disabled={disabled}
              onChange={(e) =>
                onChange(
                  rows.map((r, j) =>
                    j === i ? { ...r, period: e.target.value as BudgetPeriod } : r,
                  ),
                )
              }
            >
              {BUDGET_PERIODS.map((p) => (
                <option key={p} value={p} disabled={p !== row.period && used.has(p)}>
                  {t(`policies.period.${p}` as MessageKey)}
                </option>
              ))}
            </Select>
          </Field>
          {rows.length > 1 && (
            <button
              type="button"
              className="pb-2 text-xs text-slate-500 underline"
              disabled={disabled}
              onClick={() => onChange(rows.filter((_, j) => j !== i))}
            >
              {t("policies.budgetRemoveWindow")}
            </button>
          )}
        </div>
      ))}
      {rows.length < BUDGET_PERIODS.length && (
        <button
          type="button"
          className="text-xs text-slate-600 underline"
          disabled={disabled}
          onClick={() => {
            const free = BUDGET_PERIODS.find((p) => !used.has(p)) ?? "calendar_month";
            onChange([...rows, { amount: "", period: free }]);
          }}
        >
          {t("policies.budgetAddWindow")}
        </button>
      )}
    </div>
  );
}

function parseWindows(rows: Draft[]): BudgetWindow[] | null {
  const out: BudgetWindow[] = [];
  for (const row of rows) {
    const amount = Number(row.amount);
    if (row.amount.trim() === "" || !Number.isFinite(amount) || amount < 0) return null;
    out.push({ amount, period: row.period });
  }
  return out.length > 0 ? out : null;
}

const toDrafts = (windows: BudgetWindow[] | null | undefined): Draft[] =>
  windows && windows.length > 0
    ? windows.map((w) => ({ amount: String(w.amount), period: w.period }))
    : [{ amount: "", period: "calendar_month" }];

/**
 * Create a budget policy, or save and activate a new version of one. The
 * windows are validated by the server (distinct periods, amounts ≥ 0); its
 * refusal is shown as is.
 */
function BudgetEditor({
  policy,
  onDone,
}: {
  policy: BudgetPolicy | null;
  onDone: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [name, setName] = useState(policy?.name ?? "");
  const [description, setDescription] = useState(policy?.description ?? "");
  const [rows, setRows] = useState<Draft[]>(
    toDrafts(policy?.draft_windows ?? policy?.windows),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const save = async () => {
    const windows = parseWindows(rows);
    if (!windows) {
      setError(t("pickers.customInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (policy) {
        const draft = await api.savePolicyDraft(policy.id, { kind: "budget", windows });
        await api.activatePolicy(policy.id, draft.version.version);
      } else {
        const created = await api.createPolicy({
          name: name.trim(),
          description: description.trim() || null,
          kind: "budget",
          windows,
        });
        await api.activatePolicy(created.id);
      }
      await qc.invalidateQueries({ queryKey: ["policies"] });
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-3 rounded border border-line-soft p-3" data-testid="budget-editor">
      {!policy && (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t("policies.budgetNameLabel")}>
            <Input value={name} disabled={busy} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("policies.budgetDescriptionLabel")}>
            <Input
              value={description}
              disabled={busy}
              onChange={(e) => setDescription(e.target.value)}
            />
          </Field>
        </div>
      )}
      <WindowRows rows={rows} onChange={setRows} disabled={busy} />
      <div className="flex items-center gap-3">
        <Button type="button" disabled={busy || (!policy && !name.trim())} onClick={() => void save()}>
          {policy ? t("policies.budgetSaveActivate") : t("policies.budgetCreate")}
        </Button>
        <button type="button" className="text-xs text-slate-500 underline" onClick={onDone}>
          {t("common.cancel")}
        </button>
      </div>
      {error && <p className="text-sm text-red-600">{error}</p>}
    </div>
  );
}

function PolicyLine({
  policy,
  canWrite,
  editing,
  onEdit,
  onDone,
}: {
  policy: BudgetPolicy;
  canWrite: boolean;
  editing: boolean;
  onEdit: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const money = useMoney();
  return (
    <li className="border-t border-line-soft py-2" data-testid="budget-policy">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className="font-mono text-sm">{policy.name}</span>
        <span className="text-xs text-slate-600">
          {policy.windows ? windowsText(policy.windows, money, t) : t("policies.budgetNoActive")}
        </span>
        {policy.draft && (
          <span className="rounded bg-amber-100 px-1.5 py-0.5 text-[10px] text-amber-700">
            {t("policies.budgetDraftPending")}
          </span>
        )}
        {policy.is_default && (
          <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
            {t("policies.budgetIsDefault")}
          </span>
        )}
        {canWrite && !editing && (
          <button type="button" className="text-xs text-slate-500 underline" onClick={onEdit}>
            {t("policies.budgetEdit")}
          </button>
        )}
        {canWrite && editing && (
          <DeletePolicyButton
            id={policy.id}
            name={policy.name}
            inUse={policy.attachments.length > 0 || policy.is_default}
            onDeleted={onDone}
          />
        )}
      </div>
      <div className="mt-1 flex flex-wrap gap-1">
        {policy.attachments.length === 0 ? (
          <span className="text-xs text-slate-400">{t("policies.budgetUnused")}</span>
        ) : (
          policy.attachments.map((a) => (
            <span key={`${a.scope}:${a.id}`} className="rounded bg-slate-100 px-2 py-0.5 text-xs">
              <span className="text-slate-400">{a.scope}:</span>{" "}
              <span className="font-medium">{a.id}</span>
            </span>
          ))
        )}
      </div>
      {editing && (
        <div className="mt-2">
          <BudgetEditor policy={policy} onDone={onDone} />
        </div>
      )}
    </li>
  );
}

function MemberBudgetDefault({
  names,
  current,
  memberDefault,
  canWrite,
}: {
  names: string[];
  current: string | null;
  memberDefault: string | null;
  canWrite: boolean;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [value, setValue] = useState(current ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => setValue(current ?? ""), [current]);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.setPolicyDefaults({ member: memberDefault, member_budget: value || null });
      await qc.invalidateQueries({ queryKey: ["policies"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mb-4">
      <h3 className="text-xs font-semibold">{t("policies.budgetDefaultTitle")}</h3>
      <p className="mb-2 text-xs text-slate-500">{t("policies.budgetDefaultIntro")}</p>
      <div className="flex flex-wrap items-end gap-3">
        <Select
          aria-label={t("policies.budgetDefaultTitle")}
          className="w-64"
          value={value}
          disabled={busy || !canWrite}
          onChange={(e) => setValue(e.target.value)}
        >
          <option value="">{t("policies.defaults.none")}</option>
          {names.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </Select>
        {canWrite && (
          <Button type="button" disabled={busy || value === (current ?? "")} onClick={() => void save()}>
            {t("policies.saveDefaults")}
          </Button>
        )}
      </div>
      {error && <p className="mt-2 text-sm text-red-600">{error}</p>}
    </div>
  );
}

function BudgetPolicies({
  policies,
  memberBudgetDefault,
  memberDefault,
}: {
  policies: BudgetPolicy[];
  memberBudgetDefault: string | null;
  memberDefault: string | null;
}) {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const canWrite = "policies:write" in (session.data?.permissions ?? {});
  const [editing, setEditing] = useState<string | null>(null);
  const named = policies.filter((p) => p.origin == null);
  const custom = policies.filter((p) => p.origin != null);
  const line = (policy: BudgetPolicy) => (
    <PolicyLine
      key={policy.id}
      policy={policy}
      canWrite={canWrite}
      editing={editing === policy.id}
      onEdit={() => setEditing(policy.id)}
      onDone={() => setEditing(null)}
    />
  );
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("policies.budgetPoliciesTitle")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("policies.budgetPoliciesIntro")}</p>
      <MemberBudgetDefault
        names={policies.filter((p) => p.windows != null).map((p) => p.name).sort()}
        current={memberBudgetDefault}
        memberDefault={memberDefault}
        canWrite={canWrite}
      />
      <ul>{named.map(line)}</ul>
      {custom.length > 0 && (
        <details className="mt-3" data-testid="budget-custom-group">
          <summary className="cursor-pointer text-xs font-medium text-slate-600">
            {t("policies.budgetCustomGroup", { count: custom.length })}
          </summary>
          <p className="mt-1 text-xs text-slate-500">{t("policies.budgetCustomIntro")}</p>
          <ul>{custom.map(line)}</ul>
        </details>
      )}
      {canWrite && (
        <div className="mt-4">
          {editing === "new" ? (
            <BudgetEditor policy={null} onDone={() => setEditing(null)} />
          ) : (
            <Button type="button" onClick={() => setEditing("new")}>
              {t("policies.budgetNew")}
            </Button>
          )}
        </div>
      )}
    </Card>
  );
}

export function BudgetsTab() {
  const q = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  return (
    <div className="space-y-4">
      <QueryStatus query={q} />
      <Overview rows={q.data?.budgets ?? []} />
      <BudgetPolicies
        policies={q.data?.budget_policies ?? []}
        memberBudgetDefault={q.data?.limit_policy_defaults.member_budget ?? null}
        memberDefault={q.data?.limit_policy_defaults.member ?? null}
      />
    </div>
  );
}
