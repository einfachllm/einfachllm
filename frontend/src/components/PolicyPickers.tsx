// The limit and budget pickers every entity form shares (team, org, model,
// alias, provider, MCP server, A2A agent): a select of the policies by name,
// the resolved values inline under it ("600 req/min · 200,000 tok/min",
// "€500 per calendar month") — including when they come from a scope
// default — and, on the budget picker, "Custom amount…", which finds or
// creates the content-addressed policy for one amount and period.
// Every option names what its policy enforces ("team_research — 600 req/min"),
// so a policy is told apart by its content, not only by its name.
import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, currencySymbol, type BudgetPeriod, type BudgetPolicy, type LimitPolicy } from "../api";
import { BUDGET_PERIODS, guardrailText, rateText, toolAccessText, windowsText } from "../lib/budget";
import { useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { Button, Field, Input, Select } from "./ui";

const CUSTOM = "__custom__";

function usePolicies(enabled: boolean) {
  return useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false, enabled });
}

/** What each named policy enforces, as one line of text: the rate ceilings,
 * the budget windows, the tool-access rules. `""` for a policy that enforces
 * nothing (no active version) and `null` for a name that is no policy. */
export function usePolicySummaries(enabled = true) {
  const t = useT();
  const money = useMoney();
  const data = usePolicies(enabled).data;
  const limit = (name: string | null | undefined): string | null => {
    const p = (data?.limit_policies ?? []).find((x) => x.name === name);
    return p ? rateText(p, t) : null;
  };
  const budget = (name: string | null | undefined): string | null => {
    const p = (data?.budget_policies ?? []).find((x) => x.name === name);
    return p ? windowsText(p.windows, money, t) : null;
  };
  const tool = (name: string | null | undefined): string | null => {
    const p = (data?.tool_access_policies ?? []).find((x) => x.name === name);
    return p ? toolAccessText(p.body, t) : null;
  };
  const guardrail = (name: string | null | undefined): string | null => {
    const p = (data?.guardrail_policies ?? []).find((x) => x.name === name);
    return p ? guardrailText(p.steps) : null;
  };
  const guardrailDefault = (data?.guardrail_policies ?? []).find((p) => p.is_default)?.name ?? null;
  return {
    limit,
    budget,
    tool,
    guardrail,
    guardrailDefault,
    defaults: data?.limit_policy_defaults,
    loaded: data !== undefined,
  };
}

/** An option's label: the name plus what it enforces. Until the policies
 * have loaded the bare name, never a premature "not an active policy". */
export function useOptionLabel() {
  const t = useT();
  return (display: string, summary: string | null, loaded = true): string => {
    if (!loaded) return display;
    const text = summary === null ? t("pickers.unknownPolicy") : summary || t("pickers.enforcesNothing");
    return t("pickers.option", { name: display, summary: text });
  };
}

/** The line under a picker: what the chosen (or inherited) policy enforces. */
function Resolved({
  text,
  inherited,
  name,
}: {
  text: string;
  inherited: boolean;
  name: string | null;
}) {
  const t = useT();
  if (!name) return null;
  // A field that looks set but limits nothing reads as a warning, not a hint.
  const enforcesNothing = !text || text === t("pickers.unknownPolicy");
  return (
    <p
      className={"mt-1 text-xs " + (enforcesNothing ? "text-amber-700" : "text-ink-70")}
      data-testid="policy-resolved"
    >
      {inherited ? t("pickers.fromDefault", { name }) + " · " : ""}
      {text || t("pickers.enforcesNothing")}
    </p>
  );
}

export function LimitPicker({
  label,
  value,
  onChange,
  noneLabel,
  defaultName = null,
  allowUnlimited = true,
  enabled = true,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  noneLabel: string;
  /** The scope default an empty value inherits (the member default). */
  defaultName?: string | null;
  allowUnlimited?: boolean;
  enabled?: boolean;
}) {
  const t = useT();
  const q = usePolicies(enabled);
  const summaries = usePolicySummaries(enabled);
  const label_ = useOptionLabel();
  const optionLabel = (name: string, display = name) =>
    label_(display, summaries.limit(name), summaries.loaded);
  const policies: LimitPolicy[] = q.data?.limit_policies ?? [];
  const names = policies.map((p) => p.name).sort();
  const options = value && value !== "unlimited" && !names.includes(value) ? [...names, value] : names;
  const shown = value || defaultName;
  const policy = policies.find((p) => p.name === shown);
  return (
    <div>
      <Field label={label}>
        <Select value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">
            {defaultName
              ? optionLabel(defaultName, t("pickers.inheritDefault", { name: defaultName }))
              : noneLabel}
          </option>
          {allowUnlimited && <option value="unlimited">{t("teams.policyUnlimited")}</option>}
          {options.map((name) => (
            <option key={name} value={name}>
              {optionLabel(name)}
            </option>
          ))}
        </Select>
      </Field>
      {shown && shown !== "unlimited" && (
        <Resolved
          name={shown}
          inherited={!value}
          text={policy ? rateText(policy, t) : t("pickers.unknownPolicy")}
        />
      )}
    </div>
  );
}

/** The guardrail pipeline a team runs: empty runs the deployment default
 * (the server's `default_guardrail_policy`), so the empty option names it. */
export function GuardrailPicker({
  label,
  value,
  onChange,
  noneLabel,
  enabled = true,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  noneLabel: string;
  enabled?: boolean;
}) {
  const t = useT();
  const q = usePolicies(enabled);
  const summaries = usePolicySummaries(enabled);
  const label_ = useOptionLabel();
  const names = (q.data?.guardrail_policies ?? []).map((p) => p.name).sort();
  // A dangling name stays visible: the free-text field it replaces allowed
  // any, and hiding it would hide the typo.
  const options = value && !names.includes(value) ? [...names, value] : names;
  const fallback = summaries.guardrailDefault;
  const shown = value || fallback;
  const optionLabel = (name: string, display = name) =>
    label_(display, summaries.guardrail(name), summaries.loaded);
  return (
    <div>
      <Field label={label}>
        <Select value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">
            {fallback ? optionLabel(fallback, t("pickers.inheritDefault", { name: fallback })) : noneLabel}
          </option>
          {options.map((name) => (
            <option key={name} value={name}>
              {optionLabel(name)}
            </option>
          ))}
        </Select>
      </Field>
      {shown && (
        <Resolved
          name={shown}
          inherited={!value}
          text={summaries.guardrail(shown) ?? t("pickers.unknownPolicy")}
        />
      )}
    </div>
  );
}

export function BudgetPicker({
  label,
  value,
  onChange,
  noneLabel,
  defaultName = null,
  allowUnlimited = false,
  lifetimeAllowed = true,
  enabled = true,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  noneLabel: string;
  defaultName?: string | null;
  /** `unlimited` opts members out of the default; nowhere else. */
  allowUnlimited?: boolean;
  /** A model, alias or provider cannot measure a lifetime window. */
  lifetimeAllowed?: boolean;
  enabled?: boolean;
}) {
  const t = useT();
  const money = useMoney();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const qc = useQueryClient();
  const q = usePolicies(enabled);
  const summaries = usePolicySummaries(enabled);
  const label_ = useOptionLabel();
  const optionLabel = (name: string, display = name) =>
    label_(display, summaries.budget(name), summaries.loaded);
  const canCustom = useQuery({ queryKey: ["session"], queryFn: api.session }).data?.permissions?.[
    "policies:write"
  ] !== undefined;
  const policies: BudgetPolicy[] = q.data?.budget_policies ?? [];
  const usable = (p: BudgetPolicy) =>
    lifetimeAllowed || !(p.windows ?? []).some((w) => w.period === "lifetime");
  const named = policies.filter((p) => p.origin == null && usable(p)).map((p) => p.name).sort();
  const custom = policies.filter((p) => p.origin != null && usable(p)).map((p) => p.name).sort();
  const known = [...named, ...custom];
  const stray = value && value !== "unlimited" && !known.includes(value) ? [value] : [];
  const [picking, setPicking] = useState(false);
  const [amount, setAmount] = useState("");
  const periods = BUDGET_PERIODS.filter((p) => lifetimeAllowed || p !== "lifetime");
  const [period, setPeriod] = useState<BudgetPeriod>("calendar_month");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const shown = value || defaultName;
  const policy = policies.find((p) => p.name === shown);

  const useCustom = async () => {
    const parsed = Number(amount);
    if (amount.trim() === "" || !Number.isFinite(parsed) || parsed < 0) {
      setError(t("pickers.customInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const created = await api.customBudget(parsed, period);
      await qc.invalidateQueries({ queryKey: ["policies"] });
      onChange(created.name);
      setPicking(false);
      setAmount("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <Field label={label}>
        <Select
          value={picking ? CUSTOM : value}
          onChange={(e) => {
            if (e.target.value === CUSTOM) {
              setPicking(true);
              return;
            }
            setPicking(false);
            onChange(e.target.value);
          }}
        >
          <option value="">
            {defaultName
              ? optionLabel(defaultName, t("pickers.inheritDefault", { name: defaultName }))
              : noneLabel}
          </option>
          {allowUnlimited && <option value="unlimited">{t("teams.policyUnlimited")}</option>}
          {[...named, ...stray].map((name) => (
            <option key={name} value={name}>
              {optionLabel(name)}
            </option>
          ))}
          {custom.length > 0 && (
            <optgroup label={t("pickers.customGroup")}>
              {custom.map((name) => (
                <option key={name} value={name}>
                  {optionLabel(name)}
                </option>
              ))}
            </optgroup>
          )}
          {canCustom && <option value={CUSTOM}>{t("pickers.customAmount")}</option>}
        </Select>
      </Field>
      {picking && (
        <div
          className="mt-2 flex flex-wrap items-end gap-2"
          data-testid="custom-budget"
        >
          <Input
            aria-label={t("pickers.customAmountLabel")}
            inputMode="decimal"
            className="w-32"
            unit={symbol}
            value={amount}
            placeholder="500"
            onChange={(e) => setAmount(e.target.value)}
            // Inside a form, Enter in the amount would submit it with the
            // amount not yet applied: here Enter means "Use" — once, as the
            // button, which stays disabled while a budget is being created.
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                e.preventDefault();
                if (!busy) void useCustom();
              }
            }}
          />
          <Select
            aria-label={t("pickers.customPeriodLabel")}
            className="w-40"
            value={period}
            onChange={(e) => setPeriod(e.target.value as BudgetPeriod)}
          >
            {periods.map((p) => (
              <option key={p} value={p}>
                {t(`policies.period.${p}` as MessageKey)}
              </option>
            ))}
          </Select>
          <Button type="button" variant="secondary" size="sm" disabled={busy} onClick={() => void useCustom()}>
            {t("pickers.customUse")}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              setPicking(false);
              setError(null);
            }}
          >
            {t("common.cancel")}
          </Button>
        </div>
      )}
      {error && <p className="mt-1 text-xs text-danger">{error}</p>}
      {!picking && shown && shown !== "unlimited" && (
        <Resolved
          name={shown}
          inherited={!value}
          text={
            policy
              ? windowsText(policy.windows, money, t)
              : t("pickers.unknownPolicy")
          }
        />
      )}
    </div>
  );
}
