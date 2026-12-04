// The Policies page's Budgets tab: the overview of every budgeted entity with
// each window it enforces, its spend and when it resets. The budget policies
// themselves are edited in the shared policy list with every other kind; the
// member budget fallback lives in the page-level Fallbacks card.
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type BudgetRow, type BudgetWindowStatus } from "../api";
import { fullestShare, resetText, spendText } from "../lib/budget";
import { useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { QueryStatus } from "./QueryStatus";
import { Card, Empty, Select } from "./ui";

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

export function BudgetsTab() {
  const q = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  return (
    <div className="space-y-4">
      <QueryStatus query={q} />
      <Overview rows={q.data?.budgets ?? []} />
    </div>
  );
}
