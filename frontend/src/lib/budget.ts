// Rendering helpers for rate and budget policies: the one-line summaries the
// pickers, the Budgets tab, the members list and the effective-limits panel
// all show, so a policy reads the same everywhere.
import type {
  BudgetPeriod,
  BudgetWindow,
  BudgetWindowStatus,
  LimitPolicyBody,
  ResolvedPolicy,
} from "../api";
import type { MessageKey } from "./i18n";

type T = (key: MessageKey, vars?: Record<string, string | number>) => string;
type Money = (n: number | null | undefined) => string;

export const BUDGET_PERIODS: BudgetPeriod[] = [
  "calendar_month",
  "month",
  "week",
  "day",
  "lifetime",
];

/** "€500 per calendar month", "€1,500 in total". */
export function windowText(window: BudgetWindow, money: Money, t: T): string {
  const amount = money(window.amount);
  if (window.period === "lifetime") return t("budget.inTotal", { amount });
  return t("budget.per", {
    amount,
    period: t(`policies.period.${window.period}` as MessageKey),
  });
}

/** Every window of a body, joined: "€500 per calendar month · €1,500 in total". */
export function windowsText(windows: BudgetWindow[] | null | undefined, money: Money, t: T): string {
  if (!windows || windows.length === 0) return "";
  return windows.map((w) => windowText(w, money, t)).join(" · ");
}

/** "600 req/min · 200,000 tok/min"; empty when nothing is set. */
export function rateText(
  body: Pick<LimitPolicyBody, "rpm" | "tpm" | "successful_rpm"> | ResolvedPolicy | null | undefined,
  t: T,
): string {
  if (!body) return "";
  const parts: string[] = [];
  if (body.rpm != null) parts.push(t("budget.rpm", { value: body.rpm.toLocaleString() }));
  if (body.tpm != null) parts.push(t("budget.tpm", { value: body.tpm.toLocaleString() }));
  if (body.successful_rpm != null)
    parts.push(t("budget.successfulRpm", { value: body.successful_rpm.toLocaleString() }));
  return parts.join(" · ");
}

/** One section of a tool-access body: absent restricts nothing, present
 * with an empty allow permits nothing — the two must not read alike. */
function toolSectionText(
  label: string,
  section: { allow: string[]; deny: string[] } | null | undefined,
  t: T,
): string | null {
  if (section == null) return null;
  const allow = section.allow.length
    ? t("toolPolicy.allow", { patterns: section.allow.join(", ") })
    : t("toolPolicy.allowNothing");
  const deny = section.deny.length ? ", " + t("toolPolicy.deny", { patterns: section.deny.join(", ") }) : "";
  return `${label}: ${allow}${deny}`;
}

/** "servers: allow github, jira · tools: deny *delete*"; a body without
 * sections says it restricts nothing. Empty only for a missing body. */
export function toolAccessText(
  body: { servers?: { allow: string[]; deny: string[] } | null; tools?: { allow: string[]; deny: string[] } | null } | null | undefined,
  t: T,
): string {
  if (!body) return "";
  const parts = [
    toolSectionText(t("toolPolicy.sectionServers"), body.servers, t),
    toolSectionText(t("toolPolicy.sectionTools"), body.tools, t),
  ].filter((p): p is string => p !== null);
  return parts.length ? parts.join(" · ") : t("toolPolicy.restrictsNothing");
}

/** "regex (block) · presidio (redact: PERSON, EMAIL)"; empty for no steps. */
export function guardrailText(
  steps: { type: string; mode: string; entities: string[] }[] | null | undefined,
): string {
  return (steps ?? [])
    .map((s) => `${s.type} (${s.mode}${s.entities.length ? ": " + s.entities.join(", ") : ""})`)
    .join(" · ");
}

/** When a window resets: a date for a calendar month, else rolling / never. */
export function resetText(window: BudgetWindowStatus, t: T): string {
  if (window.lifetime) return t("policies.budgetNoReset");
  if (window.rolling) return t("policies.budgetRolling");
  if (window.resets_at) return new Date(window.resets_at).toLocaleDateString();
  return "—";
}

/** "€12.40 of €500 (2%)", or the amount with "spend unavailable". */
export function spendText(window: BudgetWindowStatus, money: Money, t: T): string {
  if (window.spend == null || window.spent_share == null)
    return t("budget.spendUnavailable", { amount: money(window.amount) });
  return t("budget.spendOf", {
    spend: money(window.spend),
    amount: money(window.amount),
    pct: Math.round(window.spent_share * 100),
  });
}

/** The fullest window's share, for sorting; an unread window counts as 0. */
export function fullestShare(windows: BudgetWindowStatus[]): number {
  return windows.reduce((max, w) => Math.max(max, w.spent_share ?? 0), 0);
}
