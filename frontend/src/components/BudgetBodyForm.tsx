// The body editor of a budget policy in the shared policy list: its money
// windows, at most one per period. Amounts are edited as text (so "12." can
// be typed) and turned into numbers when the body is sent; the server
// validates them (amount ≥ 0, distinct periods) and its refusal is shown.
import type { BudgetPeriod, BudgetWindow } from "../api";
import { BUDGET_PERIODS } from "../lib/budget";
import { useT, type MessageKey } from "../lib/i18n";
import { Field, Input, Select } from "./ui";

/** A budget body while it is edited: an amount may still be text. */
export interface BudgetFormBody {
  windows: { amount: number | string; period: BudgetPeriod }[];
}

export const emptyBudgetBody = (): BudgetFormBody => ({
  windows: [{ amount: "", period: "calendar_month" }],
});

/** The body as the API takes it. A blank or unparsable amount is sent as
 * NaN → null, which the server refuses with a message naming the field. */
export function budgetWindows(body: BudgetFormBody): BudgetWindow[] {
  return body.windows.map((w) => ({
    amount: typeof w.amount === "number" ? w.amount : w.amount.trim() === "" ? NaN : Number(w.amount),
    period: w.period,
  }));
}

export function BudgetBodyForm({
  body,
  onChange,
  disabled,
}: {
  body: BudgetFormBody;
  onChange: (body: BudgetFormBody) => void;
  disabled: boolean;
}) {
  const t = useT();
  const rows = body.windows ?? [];
  const set = (windows: BudgetFormBody["windows"]) => onChange({ ...body, windows });
  const used = new Set(rows.map((r) => r.period));
  return (
    <div className="space-y-2">
      {rows.map((row, i) => (
        <div key={i} className="flex flex-wrap items-end gap-2" data-testid="budget-window-row">
          <Field label={t("policies.budgetAmount")}>
            <Input
              inputMode="decimal"
              className="w-28"
              value={String(row.amount)}
              disabled={disabled}
              onChange={(e) =>
                set(rows.map((r, j) => (j === i ? { ...r, amount: e.target.value } : r)))
              }
            />
          </Field>
          <Field label={t("policies.budgetPeriod")}>
            <Select
              className="w-44"
              value={row.period}
              disabled={disabled}
              onChange={(e) =>
                set(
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
              onClick={() => set(rows.filter((_, j) => j !== i))}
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
            set([...rows, { amount: "", period: free }]);
          }}
        >
          {t("policies.budgetAddWindow")}
        </button>
      )}
    </div>
  );
}
