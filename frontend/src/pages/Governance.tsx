import { useState, type ReactNode } from "react";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  api,
  type ApiKeyRow,
  type BudgetRow,
  type Org,
  type PoliciesResponse,
  type Team,
  type User,
} from "../api";
import { AuditAction } from "../components/AuditAction";
import { fullestShare } from "../lib/budget";
import { Card, Empty, rowCls, Th, THead } from "../components/ui";
import { useMoney } from "../lib/format";
import { useT, useTn, type MessageKey } from "../lib/i18n";
import { buildOrgTree, type OrgNode } from "../lib/tenancyTree";
import { RiskBadge, SpendBar } from "./Teams";

// Access & governance at a glance: one card per area, each counting what an
// admin should look at and linking to the page that fixes it, plus a structure
// tree that walks the same tenancy lists as organization → team. Every card is
// fetched only under its own read permission — the server enforces the same
// permission (403), so a missing card is UX, not security — and the counts are
// derived from the same list endpoints the detail pages render.

const DAY_MS = 24 * 60 * 60 * 1000;
/** A key expiring within this window counts as "expiring soon". */
const EXPIRY_WINDOW_DAYS = 30;
/** A team with any budget window at or above this share counts as "near budget". */
const BUDGET_WARN_SHARE = 0.8;
const AUDIT_PREVIEW = 8;
/** The card row's widest grid per number of visible cards, so five cards sit
 *  in one balanced row instead of four plus an orphan (literal classes: the
 *  Tailwind scanner must see each one). */
const CARD_COLUMNS: Record<number, string> = {
  1: "",
  2: "sm:grid-cols-2",
  3: "sm:grid-cols-2 lg:grid-cols-3",
  4: "sm:grid-cols-2 xl:grid-cols-4",
  5: "sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5",
};

/** One counted line of a card. `warn` lines are printed in the alarm ink while
 * their count is non-zero; a zero always reads quietly. */
type Line = { labelKey: MessageKey; count: number; warn?: boolean };

/** Organization counts for the governance card. "Without teams" is derived
 * from the team list — the same source the structure tree groups by. */
function orgCounts(orgs: Org[], teams: Team[]): Line[] {
  const withTeam = new Set(teams.map((tm) => tm.org_id));
  return [
    // The money ceiling is a `budget` policy reference now, so "no budget"
    // means "no policy named"; the window-vs-spend view lives on the
    // Policies page's Budgets tab, which can read the windows.
    { labelKey: "governance.orgs.noBudget", count: orgs.filter((org) => org.budget_policy == null).length },
    { labelKey: "governance.orgs.ownRegions", count: orgs.filter((org) => org.allowed_regions != null).length },
    { labelKey: "governance.orgs.empty", count: orgs.filter((org) => !withTeam.has(org.id)).length },
  ];
}

function userCounts(users: User[]): Line[] {
  const by = (source: string) => users.filter((u) => u.source === source).length;
  return [
    // Local users carry source "local": DB-authored, credentials in this gateway.
    { labelKey: "governance.users.local", count: users.filter((u) => u.source === "local").length },
    { labelKey: "governance.users.sso", count: by("sso") },
    { labelKey: "governance.users.scim", count: by("scim") },
    { labelKey: "governance.users.disabled", count: users.filter((u) => u.disabled).length, warn: true },
  ];
}

/** `budgets` is the Budgets overview (policies:read); without it the
 * near-budget line is left out rather than shown as a reassuring zero. */
function teamCounts(teams: Team[], budgets?: BudgetRow[]): Line[] {
  const near: Line[] = budgets
    ? [
        {
          labelKey: "governance.teams.nearBudget",
          // Any window of the team's own budget at or past the share.
          count: budgets.filter(
            (row) => row.level === "team" && fullestShare(row.windows) >= BUDGET_WARN_SHARE,
          ).length,
          warn: true,
        },
      ]
    : [];
  return [
    // Informational: a team without its own budget may still be capped by its org.
    { labelKey: "governance.teams.noBudget", count: teams.filter((tm) => tm.budget_policy == null).length },
    ...near,
    { labelKey: "governance.teams.highRisk", count: teams.filter((tm) => tm.risk_class === "high").length },
    { labelKey: "governance.teams.unclassified", count: teams.filter((tm) => !tm.risk_class).length, warn: true },
  ];
}

/** Revoked wins over expired: a revoked key is dead whatever its date says. */
function keyCounts(keys: ApiKeyRow[], now: number): { active: number; lines: Line[] } {
  const live = keys.filter((k) => !k.revoked);
  const expiry = (k: ApiKeyRow) => (k.expires_at ? new Date(k.expires_at).getTime() : null);
  const expired = live.filter((k) => {
    const at = expiry(k);
    return at !== null && at <= now;
  });
  const active = live.filter((k) => !expired.includes(k));
  return {
    active: active.length,
    lines: [
      {
        labelKey: "governance.keys.expiring",
        count: active.filter((k) => {
          const at = expiry(k);
          return at !== null && at - now <= EXPIRY_WINDOW_DAYS * DAY_MS;
        }).length,
        warn: true,
      },
      { labelKey: "governance.keys.expired", count: expired.length, warn: true },
      { labelKey: "governance.keys.revoked", count: keys.length - live.length },
    ],
  };
}

/** Policy counts for the governance card. The version records (`active`,
 * `draft`) are sent to all-scope readers only, so a team-scoped reader sees
 * the totals without a misleading zero on the version lines. */
function policyCounts(pol: PoliciesResponse): Line[] {
  const list = pol.limit_policies;
  const lines: Line[] = [];
  if (list.some((p) => p.active !== undefined)) {
    lines.push(
      { labelKey: "governance.policies.active", count: list.filter((p) => p.active).length },
      { labelKey: "governance.policies.draft", count: list.filter((p) => p.draft).length },
    );
  }
  lines.push(
    { labelKey: "governance.policies.limit", count: list.length },
    { labelKey: "governance.policies.guardrail", count: (pol.guardrail_policies ?? []).length },
  );
  return lines;
}

function Section({
  title,
  to,
  total,
  totalKey,
  lines,
  error,
  loading,
}: {
  title: string;
  to: string;
  total?: number;
  /** Plural message base: `<totalKey>.one` / `.other`, the unit after the figure. */
  totalKey: string;
  lines: Line[];
  error: Error | null;
  loading: boolean;
}) {
  const t = useT();
  const tn = useTn();
  return (
    <Card>
      <section aria-label={title}>
        <div className="mb-2 flex items-baseline justify-between gap-2">
          <h2 className="text-[10px] uppercase tracking-[0.1em] text-accent">{title}</h2>
          <Link to={to} className="text-xs text-accent hover:underline">
            {t("governance.open")}
          </Link>
        </div>
        {error ? (
          <p role="alert" className="text-xs text-danger">{error.message}</p>
        ) : loading || total === undefined ? (
          <p role="status" className="text-xs text-slate-500">{t("common.loading")}</p>
        ) : (
          <>
            <div className="flex items-baseline gap-2">
              <span className="text-[28px] font-semibold leading-none tabular-nums">{total}</span>
              <span className="text-xs text-slate-500">{tn(totalKey, total)}</span>
            </div>
            <dl className="mt-3 space-y-1 text-[13px]">
              {lines.map((l) => (
                <div key={l.labelKey} className="flex items-baseline justify-between gap-2 border-b border-line-soft pb-1 last:border-0">
                  <dt className="text-slate-600">{t(l.labelKey)}</dt>
                  <dd
                    data-warn={l.warn && l.count > 0 ? "" : undefined}
                    className={
                      "tabular-nums " +
                      (l.warn && l.count > 0
                        ? "rounded-full bg-accent2-100 px-2 text-xs font-semibold text-accent2-800"
                        : "text-slate-500")
                    }
                  >
                    {l.count}
                  </dd>
                </div>
              ))}
            </dl>
          </>
        )}
      </section>
    </Card>
  );
}

/** The team columns, shared verbatim by the header and every team row so the
 *  hierarchy reads as one aligned table — name, use case, risk, members, keys,
 *  spend — instead of ragged inline chips. The keys column exists only for a
 *  keys:read principal; the counts below it are plain numbers, the header
 *  carries the unit. */
const TEAM_GRID =
  "grid grid-cols-[minmax(150px,1.3fr)_minmax(0,2fr)_84px_64px_90px] items-center gap-x-3";
const TEAM_GRID_KEYS =
  "grid grid-cols-[minmax(150px,1.3fr)_minmax(0,2fr)_84px_64px_56px_90px] items-center gap-x-3";

/** One organization: a quiet group bar (toggle, name, one summary line, the
 *  budget meter) with its teams aligned beneath. Collapsed, the bar still
 *  answers "how big, how much" without opening it. Ids live on the detail
 *  pages, not here — the overview stays calm. */
function OrgTreeRow({ node, expanded, onToggle, showKeys }: {
  node: OrgNode;
  expanded: boolean;
  onToggle: () => void;
  showKeys: boolean;
}) {
  const t = useT();
  const tn = useTn();
  const money = useMoney();
  const { org } = node;
  const summary = [
    tn("governance.structure.teamCount", node.teams.length),
    tn("governance.structure.userCount", node.users),
    ...(node.keys !== null ? [tn("governance.structure.keyCount", node.keys)] : []),
  ].join(" · ");
  return (
    <div className="border-b border-line-soft py-1.5 last:border-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-sm bg-hover-soft px-2 py-1.5">
        <button
          type="button"
          aria-expanded={expanded}
          aria-label={t(expanded ? "governance.structure.collapse" : "governance.structure.expand", { name: org.name })}
          onClick={onToggle}
          className="grid h-5 w-5 shrink-0 place-items-center rounded-sm text-slate-500 hover:bg-hover hover:text-slate-900"
        >
          <svg
            width="9"
            height="9"
            viewBox="0 0 16 16"
            fill="none"
            aria-hidden="true"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            className={"shrink-0 transition-transform " + (expanded ? "rotate-90" : "")}
          >
            <path d="M5.5 3.5 10.5 8l-5 4.5" />
          </svg>
        </button>
        <Link
          to={`/orgs/${encodeURIComponent(org.id)}`}
          title={t("governance.structure.openOrg", { name: org.name })}
          className="font-semibold text-accent hover:underline"
        >
          {org.name}
        </Link>
        <span className="text-xs text-slate-500">{summary}</span>
        <span className="ml-auto">
          <SpendBar spend={org.spend} policy={org.budget_policy} />
        </span>
      </div>
      {expanded && (
        <div className="mt-1">
          {node.teams.length === 0 ? (
            <p className="py-1 pl-7 text-xs text-slate-400">{t("governance.structure.noTeams")}</p>
          ) : (
            node.teams.map(({ team, members, keys }) => (
              <div
                key={team.id}
                className={(showKeys ? TEAM_GRID_KEYS : TEAM_GRID) + " rounded-sm py-1.5 hover:bg-hover-soft"}
              >
                <span className="truncate pl-7" title={team.name}>
                  <Link to={`/teams/${encodeURIComponent(team.id)}`} className="font-medium text-accent hover:underline">
                    {team.name}
                  </Link>
                </span>
                {team.use_case ? (
                  <span className="truncate text-slate-600" title={team.use_case}>
                    {team.use_case}
                  </span>
                ) : (
                  <span className="truncate text-slate-400">{t("governance.structure.useCaseMissing")}</span>
                )}
                <span>
                  <RiskBadge risk={team.risk_class} annexIii={team.annex_iii} />
                </span>
                <span className="text-right tabular-nums text-slate-600">{members}</span>
                {showKeys && <span className="text-right tabular-nums text-slate-600">{keys ?? "—"}</span>}
                <span className="text-right tabular-nums text-slate-600">{money(team.spend)}</span>
              </div>
            ))
          )}
          {node.usersWithoutTeam > 0 && (
            <p className="py-1 pl-7 text-xs text-slate-500">{t("governance.structure.usersWithoutTeam", { count: node.usersWithoutTeam })}</p>
          )}
        </div>
      )}
    </div>
  );
}

/** The hierarchy under the cards: organization → team → members, use cases
 * and keys. It reads the same lists the cards count, so tree and totals never
 * disagree; without keys:read the key counts stay hidden, never a fake zero.
 * Orgs start expanded; the collapsed set is the only local state. */
function Structure({ orgs, teams, users, keys }: {
  orgs: UseQueryResult<Org[], Error>;
  teams: UseQueryResult<Team[], Error>;
  users: UseQueryResult<User[], Error>;
  keys: UseQueryResult<ApiKeyRow[], Error> | null;
}) {
  const t = useT();
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const toggle = (id: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const errors = [orgs.error, teams.error, users.error].filter(Boolean);
  const tree = buildOrgTree(orgs.data ?? [], teams.data ?? [], users.data ?? [], keys?.data ?? null, Date.now());
  const showKeys = keys !== null;
  return (
    <Card>
      <section aria-label={t("governance.structure.title")}>
        <h2 className="text-[10px] uppercase tracking-[0.1em] text-accent">{t("governance.structure.title")}</h2>
        <p className="mt-1 text-xs text-slate-500">{t("governance.structure.intro")}</p>
        <div className="mt-3 text-[13px]">
          {errors.length > 0 ? (
            errors.map((error, index) => (
              <p key={index} role="alert" className="text-xs text-danger">{error?.message}</p>
            ))
          ) : orgs.isPending || teams.isPending || users.isPending ? (
            <p role="status" className="text-xs text-slate-500">{t("common.loading")}</p>
          ) : tree.length === 0 ? (
            <Empty title={t("governance.structure.empty")} />
          ) : (
            <div className="overflow-x-auto">
              {/* The columns never collapse into a ragged stack: on narrow
                  viewports the tree scrolls like the app's other tables. */}
              <div className="min-w-[680px]">
                <div className={(showKeys ? TEAM_GRID_KEYS : TEAM_GRID) + " border-b border-line pb-1.5 text-[10px] uppercase tracking-[0.08em] text-ink-60"}>
                  <span className="pl-7">{t("teams.th.team")}</span>
                  <span>{t("teams.th.useCase")}</span>
                  <span>{t("teams.th.risk")}</span>
                  <span className="text-right">{t("teams.th.members")}</span>
                  {showKeys && <span className="text-right">{t("teams.th.keys")}</span>}
                  <span className="text-right">{t("teams.th.spend")}</span>
                </div>
                {tree.map((node) => (
                  <OrgTreeRow
                    key={node.org.id}
                    node={node}
                    expanded={!collapsed.has(node.org.id)}
                    onToggle={() => toggle(node.org.id)}
                    showKeys={showKeys}
                  />
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    </Card>
  );
}

export function Governance() {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const can = (perm: string) => perm in perms;
  const tenancy = can("tenancy:read");

  const orgs = useQuery({ queryKey: ["orgs"], queryFn: api.orgs, enabled: tenancy });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users, enabled: tenancy });
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams, enabled: tenancy });
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys, enabled: can("keys:read") });
  const policies = useQuery({ queryKey: ["policies"], queryFn: api.policies, enabled: can("policies:read") });
  const audit = useQuery({
    queryKey: ["audit", { limit: AUDIT_PREVIEW }],
    queryFn: () => api.audit({ limit: AUDIT_PREVIEW }),
    enabled: can("audit:read"),
  });

  const keyStats = keys.data ? keyCounts(keys.data, Date.now()) : null;
  const pol = policies.data;
  const cards: ReactNode[] = [];
  if (tenancy) {
    cards.push(
      <Section key="orgs" title={t("nav.orgs")} to="/orgs" totalKey="governance.orgs.total"
        total={orgs.data?.length} lines={orgCounts(orgs.data ?? [], teams.data ?? [])}
        error={orgs.error} loading={orgs.isPending} />,
      <Section key="users" title={t("nav.users")} to="/users" totalKey="governance.users.total"
        total={users.data?.length} lines={userCounts(users.data ?? [])}
        error={users.error} loading={users.isPending} />,
      <Section key="teams" title={t("nav.teams")} to="/teams" totalKey="governance.teams.total"
        total={teams.data?.length} lines={teamCounts(teams.data ?? [], policies.data?.budgets)}
        error={teams.error} loading={teams.isPending} />,
    );
  }
  if (can("keys:read")) {
    cards.push(
      <Section key="keys" title={t("nav.keys")} to="/keys" totalKey="governance.keys.active"
        total={keyStats?.active} lines={keyStats?.lines ?? []}
        error={keys.error} loading={keys.isPending} />,
    );
  }
  if (can("policies:read")) {
    cards.push(
      <Section key="policies" title={t("nav.policies")} to="/policies" totalKey="governance.policies.roles"
        total={pol ? Object.keys(pol.roles ?? {}).length : undefined}
        lines={pol ? policyCounts(pol) : []}
        error={policies.error} loading={policies.isPending} />,
    );
  }

  return (
    <div className="space-y-6">
      {cards.length > 0 && (
        <div data-cards={cards.length} className={"grid gap-4 " + CARD_COLUMNS[cards.length]}>
          {cards}
        </div>
      )}
      {tenancy && (
        <Structure orgs={orgs} teams={teams} users={users} keys={can("keys:read") ? keys : null} />
      )}
      {can("audit:read") && (
        <Card>
          <section aria-label={t("governance.audit.title")}>
            <div className="mb-2 flex items-baseline justify-between gap-2">
              <h2 className="text-[10px] uppercase tracking-[0.1em] text-accent">{t("governance.audit.title")}</h2>
              <Link to="/audit" className="text-xs text-accent hover:underline">
                {t("governance.open")}
              </Link>
            </div>
            {audit.error ? (
              <p role="alert" className="text-xs text-danger">{audit.error.message}</p>
            ) : audit.isPending ? (
              <p role="status" className="text-xs text-slate-500">{t("common.loading")}</p>
            ) : audit.data.items.length === 0 ? (
              <Empty title={t("governance.audit.empty")} />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <THead>
                    <Th>{t("governance.audit.th.time")}</Th>
                    <Th>{t("governance.audit.th.actor")}</Th>
                    <Th>{t("governance.audit.th.action")}</Th>
                    <Th>{t("governance.audit.th.target")}</Th>
                  </THead>
                  <tbody>
                    {audit.data.items.map((r) => (
                      <tr key={r.id} className={rowCls}>
                        <td className="whitespace-nowrap py-1.5 text-slate-500">{new Date(r.ts).toLocaleString()}</td>
                        <td className="py-1.5">{r.actor}</td>
                        <td className="py-1.5"><AuditAction row={r} /></td>
                        <td className="py-1.5 text-slate-600" title={r.target}>{r.target_label ?? r.target}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </Card>
      )}
    </div>
  );
}
