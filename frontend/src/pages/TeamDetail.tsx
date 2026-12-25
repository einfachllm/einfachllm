import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, api, currencySymbol, hasTeamReach, type Team } from "../api";
import { AccessStop } from "../components/AccessStop";
import { usePolicySummaries } from "../components/PolicyPickers";
import { CachePolicySelect, canChangeCache } from "../components/CachePolicySelect";
import { ToolPolicySelect } from "../components/ToolPolicySelect";
import { Card, Empty, Kpi, rowCls, Seg, Tag, Th, THead } from "../components/ui";
import { num, useMoney } from "../lib/format";
import { rateText, spendText } from "../lib/budget";
import { useT, type MessageKey } from "../lib/i18n";
import { useUrlParam } from "../lib/urlState";
import {
  activeTeamKeys,
  EditLimits,
  EditSsoGroups,
  EditUseCase,
  RiskBadge,
  SpendBar,
  teamMembers,
  useLimitOptions,
  useSsoConfigured,
} from "./Teams";
import { useConfirm } from "../components/confirm";

// One team at a glance: what it may spend and call, who is in it, which keys
// it issued. There is no single-team read endpoint; the row comes from the
// same list the Teams page shows (and caches), so both always agree.

const TABS = ["overview", "members", "keys"] as const;
type Tab = (typeof TABS)[number];

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 border-b border-line-soft py-1.5 last:border-b-0">
      <span className="text-slate-500">{label}</span>
      <span className="text-right tabular-nums">{children}</span>
    </div>
  );
}

/** A policy reference as the summary card shows it: the name (or the default
 * it inherits) over what it enforces; a policy that enforces nothing says so
 * in the warning ink, since the field looks set but limits nothing. */
function PolicyValue({
  name,
  inherited = null,
  summary,
}: {
  name: string | null | undefined;
  inherited?: string | null;
  summary: (name: string) => string | null;
}) {
  const t = useT();
  const shown = name || inherited;
  if (!shown) return <>—</>;
  if (shown === "unlimited") return <>{t("teams.policyUnlimited")}</>;
  const text = summary(shown);
  return (
    <span className="flex flex-col items-end">
      <span>{name ? name : t("pickers.inheritDefault", { name: shown })}</span>
      <span className={"text-xs " + (text ? "text-slate-500" : "text-amber-700")}>
        {text === null ? t("pickers.unknownPolicy") : text || t("pickers.enforcesNothing")}
      </span>
    </span>
  );
}

const dash = (v: string | number | null | undefined) =>
  v == null || v === "" ? "—" : typeof v === "number" ? num.format(v) : v;

export function TeamDetail() {
  const t = useT();
  const confirm = useConfirm();
  const money = useMoney();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { id = "" } = useParams();
  const [tab, setTab] = useUrlParam<Tab>("tab", "overview", { allowed: TABS });
  const [editing, setEditing] = useState<"use_case" | "limits" | "sso" | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canWrite = "tenancy:write" in perms;
  const ssoConfigured = useSsoConfigured();
  // The tool-access ceiling is deployment-wide governance: global
  // policies:write, not the team's own tenancy grant.
  const canAttachCeiling = "policies:write" in perms;
  const canReadKeys = "keys:read" in perms;
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys, enabled: canReadKeys, retry: false });
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const { modelNames } = useLimitOptions(canWrite);
  const policyText = usePolicySummaries();
  // The team's own budget windows with their spend, from the Budgets
  // overview rows: the KPI shows the fullest window against its amount.
  const policies = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false });
  // Until the policies load, show names only rather than "not a policy".
  const sum = (fn: (n: string) => string | null) => (n: string) =>
    policyText.loaded ? fn(n) : "";
  // The members list's limits: the member policies resolved once, each
  // member's spend against the member budget's windows.
  const memberLimits = useQuery({
    queryKey: ["team-member-limits", id],
    queryFn: () => api.teamMemberLimits(id),
    enabled: tab === "members",
    retry: false,
  });

  const deleteTeam = useMutation({
    mutationFn: () => api.deleteTeam(id, true),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["keys"] });
      qc.invalidateQueries({ queryKey: ["session"] });
      navigate("/teams");
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });

  if (teams.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  const tm: Team | undefined = teams.data?.find((x) => x.id === id);
  if (teams.isError || !tm) {
    return (
      <Card>
        <p role="alert" className="text-sm text-danger">
          {teams.error?.message ?? t("teamDetail.notFound", { id })}
        </p>
        <Link to="/teams" className="mt-2 inline-block text-sm text-slate-500 hover:underline">
          {t("teamDetail.backToTeams")}
        </Link>
      </Card>
    );
  }

  const members = teamMembers(users.data, tm.id);
  const memberWindows = new Map(
    (Array.isArray(memberLimits.data?.members) ? memberLimits.data.members : []).map((m) => [
      m.user_id,
      m.windows ?? [],
    ]),
  );
  const teamKeys = (keys.data ?? []).filter((k) => k.team_id === tm.id);
  const activeKeys = activeTeamKeys(keys.data, tm.id);
  const models = tm.allowed_models ?? [];
  // The money ceiling is a `budget` policy reference now, so there is no
  // inline limit to compute a percentage against here; the Budgets view
  // renders the windows with their spend.
  const budgetUsed = undefined;
  const budgetRow = (policies.data?.budgets ?? []).find((row) => row.level === "team" && row.id === tm.id);
  const budgetWindow = (budgetRow?.windows ?? [])
    .filter((w) => w.amount > 0 && w.spent_share != null)
    .sort((a, b) => (b.spent_share ?? 0) - (a.spent_share ?? 0))[0];
  const budgetPct = budgetWindow ? Math.round((budgetWindow.spent_share ?? 0) * 100) : null;
  const budgetInk =
    budgetPct == null ? "" : budgetPct >= 100 ? "bg-red-500" : budgetPct >= 80 ? "bg-amber-500" : "bg-accent";
  const done = () => {
    setEditing(null);
    qc.invalidateQueries({ queryKey: ["teams"] });
  };

  const tabLabel: Record<Tab, string> = {
    overview: t("teamDetail.tab.overview"),
    members: t("teamDetail.tab.members", { count: users.isSuccess ? members.length : "…" }),
    keys: t("teamDetail.tab.keys", { count: keys.isSuccess ? teamKeys.length : "…" }),
  };
  const shownTabs = TABS.filter((x) => x !== "keys" || canReadKeys);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <Link to="/teams" className="text-sm text-slate-500 hover:underline">
          {t("teamDetail.back")}
        </Link>
        <h2 className="text-lg font-semibold">{tm.name}</h2>
        <code className="font-mono text-xs text-slate-500">{tm.id}</code>
        <Tag>{tm.org_name}</Tag>
        {tm.risk_class && <RiskBadge risk={tm.risk_class} annexIii={tm.annex_iii} />}
        <div className="ml-auto flex items-center gap-3">
          {/* The team's insights: the dashboard and the sessions view,
              narrowed to this team by their shared `team` filter. */}
          {hasTeamReach(session.data, "analytics:read", tm.id) && (
            <Link to={`/?team=${encodeURIComponent(tm.id)}`} className="text-sm text-accent hover:underline">
              {t("teamDetail.viewInsights")}
            </Link>
          )}
          {hasTeamReach(session.data, "costs:read", tm.id) && (
            <Link
              to={`/sessions?team=${encodeURIComponent(tm.id)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("teamDetail.viewSessions")}
            </Link>
          )}
          {hasTeamReach(session.data, "costs:read", tm.id) && (
            <Link
              to={`/requests?team=${encodeURIComponent(tm.id)}`}
              className="text-sm text-accent hover:underline"
            >
              {t("teamDetail.viewRequests")}
            </Link>
          )}
          {canWrite && (
            <button
              className="text-xs text-danger hover:underline"
              disabled={deleteTeam.isPending}
              title={t("teams.deleteTitle")}
              onClick={async () => {
                if ((await confirm({ title: t("teams.deleteConfirm", { id: tm.id }), confirmLabel: t("confirm.delete"), danger: true, typeToConfirm: tm.id }))) deleteTeam.mutate();
              }}
            >
              {t("teamDetail.deleteBtn")}
            </button>
          )}
        </div>
      </div>
      {actionError && <p role="alert" className="text-sm text-danger">{actionError}</p>}
      <AccessStop
        scope="teams"
        id={tm.id}
        name={tm.name}
        suspended={!!tm.suspended}
        suspendedByOrg={!!tm.org_suspended}
        session={session.data}
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label={t("teamDetail.kpiSpend")} value={money(tm.spend)} delta={budgetUsed} />
        {budgetWindow ? (
          <Kpi
            label={t("teamDetail.kpiBudget")}
            value={`${money(budgetWindow.spend ?? 0)} / ${money(budgetWindow.amount)}`}
            delta={<span className="text-slate-500">{budgetPct}%</span>}
            footer={
              <div className="mt-2">
                <div
                  className="h-1.5 w-full rounded bg-slate-200"
                  role="meter"
                  aria-label={t("teamDetail.kpiBudget")}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={Math.min(100, budgetPct ?? 0)}
                >
                  <div
                    className={"h-full rounded " + budgetInk}
                    style={{ width: `${Math.min(100, budgetPct ?? 0)}%` }}
                  />
                </div>
                <div className="mt-1 truncate text-xs text-slate-500">
                  {[budgetRow?.policy, t(`policies.period.${budgetWindow.period}` as MessageKey)]
                    .filter(Boolean)
                    .join(" · ")}
                </div>
              </div>
            }
          />
        ) : (
          <Kpi
            label={t("teamDetail.kpiBudget")}
            value={tm.budget_policy ?? t("common.noLimit")}
          />
        )}
        <Kpi
          label={t("teamDetail.kpiMembers")}
          value={users.isSuccess ? num.format(members.length) : "—"}
        />
        {canReadKeys ? (
          <Kpi
            label={t("teamDetail.kpiKeys")}
            value={keys.isSuccess ? num.format(activeKeys.length) : "—"}
          />
        ) : (
          <Kpi
            label={t("teamDetail.kpiModels")}
            value={models.length ? num.format(models.length) : t("teams.allModels")}
          />
        )}
      </div>

      <Seg
        options={shownTabs.map((x) => ({ id: x, label: tabLabel[x] }))}
        value={tab}
        onChange={setTab}
      />

      {tab === "overview" && (
        <>
          {canWrite && editing === "use_case" && <EditUseCase team={tm} onDone={done} />}
          {canWrite && editing === "limits" && (
            <EditLimits
              team={tm}
              modelNames={modelNames}
              symbol={symbol}
              canAttachTool={canAttachCeiling}
              onDone={done}
            />
          )}
          {canWrite && editing === "sso" && <EditSsoGroups team={tm} onDone={done} />}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold">{t("teamDetail.budgetLimits")}</h3>
                {canWrite && editing !== "limits" && (
                  <button
                    className="text-xs text-accent hover:underline"
                    title={t("teams.editLimitsTitle")}
                    onClick={() => setEditing("limits")}
                  >
                    {t("teamDetail.editLimits")}
                  </button>
                )}
              </div>
              <div className="mb-3 text-sm">
                <SpendBar spend={tm.spend} policy={tm.budget_policy} warnUnlimited />
              </div>
              <div className="text-sm">
                <Meta label={t("teamDetail.memberBudget")}>
                  <PolicyValue
                    name={tm.member_budget_policy}
                    inherited={policyText.defaults?.member_budget}
                    summary={sum(policyText.budget)}
                  />
                </Meta>
                <Meta label={t("teams.fieldLimitPolicy")}>
                  <PolicyValue name={tm.limit_policy} summary={sum(policyText.limit)} />
                </Meta>
                <Meta label={t("teams.fieldMemberLimitPolicy")}>
                  <PolicyValue
                    name={tm.member_limit_policy}
                    inherited={policyText.defaults?.member}
                    summary={sum(policyText.limit)}
                  />
                </Meta>
                <Meta label={t("teams.fieldGuardrailPolicy")}>
                  <PolicyValue
                    name={tm.guardrail_policy}
                    inherited={policyText.guardrailDefault}
                    summary={sum(policyText.guardrail)}
                  />
                </Meta>
                {(canWrite || !canAttachCeiling) && (
                  <Meta label={t("toolPolicy.label")}>
                    <PolicyValue name={tm.tool_policy} summary={sum(policyText.tool)} />
                  </Meta>
                )}
              </div>
              {/* The ceiling is edited with the other limits; a policies:write
                  holder without tenancy:write has no edit panel, so it keeps
                  its own select. */}
              {!canWrite && canAttachCeiling && (
                <div className="mt-3 max-w-sm">
                  <ToolPolicySelect
                    scope="teams"
                    id={tm.id}
                    value={tm.tool_policy}
                    canWrite={canAttachCeiling}
                  />
                </div>
              )}
              {/* Response caching is opt-in per team: its own attach route
                  (policies:write with reach on the team), applied at once. */}
              <div className="mt-3 max-w-sm">
                <CachePolicySelect
                  scope="teams"
                  id={tm.id}
                  value={tm.cache_policy}
                  canWrite={canChangeCache(session.data, "teams", tm.id)}
                />
              </div>
            </Card>
            <Card>
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold">{t("teamDetail.useCase")}</h3>
                {canWrite && editing !== "use_case" && (
                  <button
                    className="text-xs text-accent hover:underline"
                    title={t("teams.editUseCaseTitle")}
                    onClick={() => setEditing("use_case")}
                  >
                    {t("teamDetail.editUseCase")}
                  </button>
                )}
              </div>
              <div className="text-sm">
                <Meta label={t("teams.fieldUseCase")}>{dash(tm.use_case)}</Meta>
                <Meta label={t("teams.fieldRisk")}>
                  <RiskBadge risk={tm.risk_class} annexIii={tm.annex_iii} />
                </Meta>
                <Meta label={t("teams.fieldOwner")}>{dash(tm.owner)}</Meta>
                <Meta label={t("teams.fieldContact")}>{dash(tm.contact)}</Meta>
                <Meta label={t("teams.fieldAuditContent")}>
                  {tm.audit_content ? t("teams.on") : t("teams.off")}
                </Meta>
                <Meta label={t("teams.fieldContentExport")}>
                  {tm.allow_content_export_langfuse ? t("teams.on") : t("teams.off")}
                </Meta>
                <Meta label={t("teams.fieldOrg")}>{tm.org_name}</Meta>
              </div>
            </Card>
          </div>
          <Card>
            <h3 className="mb-2 text-sm font-semibold">{t("teams.fieldAllowedModels")}</h3>
            {models.length === 0 ? (
              <p className="text-sm text-slate-500">{t("teamDetail.allModelsHint")}</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {models.map((m) => (
                  <Tag key={m} color="accent">
                    {m}
                  </Tag>
                ))}
              </div>
            )}
          </Card>
          {(ssoConfigured || (tm.sso_groups ?? []).length > 0) && (
            <Card>
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold">{t("teamDetail.sso")}</h3>
                {canWrite && editing !== "sso" && (
                  <button
                    className="text-xs text-accent hover:underline"
                    title={t("teams.editSsoTitle")}
                    onClick={() => setEditing("sso")}
                  >
                    {t("teamDetail.editSso")}
                  </button>
                )}
              </div>
              <p className="mb-2 text-xs text-slate-500">{t("teamDetail.ssoHint")}</p>
              {(tm.sso_groups ?? []).length === 0 ? (
                <p className="text-sm text-slate-500">{t("teamDetail.noSso")}</p>
              ) : (
                <div className="text-sm">
                  {(tm.sso_groups ?? []).map((entry) => (
                    <Meta key={entry.group} label={entry.group}>
                      {entry.role ?? t("teamDetail.ssoDefaultRole")}
                    </Meta>
                  ))}
                </div>
              )}
            </Card>
          )}
        </>
      )}

      {tab === "members" && (
        <Card>
          {memberLimits.data?.policy && memberLimits.data.budget && (
            <p className="mb-3 text-xs text-slate-500" data-testid="member-limits-source">
              {t("teamDetail.memberLimitsFrom", {
                rate: memberLimits.data.policy.name
                  ? `${memberLimits.data.policy.name} (${rateText(memberLimits.data.policy, t) || t("pickers.enforcesNothing")})`
                  : t("teamDetail.memberNoRate"),
                budget: memberLimits.data.budget.name ?? t("teamDetail.memberNoBudget"),
              })}
              {canWrite && (
                <button
                  type="button"
                  className="ml-2 underline"
                  onClick={() => {
                    setTab("overview");
                    setEditing("limits");
                  }}
                >
                  {t("teamDetail.memberLimitsEdit")}
                </button>
              )}
            </p>
          )}
          {users.isError && (
            <p role="alert" className="text-sm text-danger">{users.error.message}</p>
          )}
          {users.isSuccess && members.length === 0 ? (
            <Empty title={t("teamDetail.noMembers")} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("users.th.id")}</Th>
                  <Th>{t("users.th.email")}</Th>
                  <Th>{t("teamDetail.th.teamRole")}</Th>
                  <Th>{t("users.th.type")}</Th>
                  <Th>{t("users.th.source")}</Th>
                  <Th>{t("users.th.status")}</Th>
                  <Th>{t("teamDetail.th.memberRpm")}</Th>
                  <Th>{t("teamDetail.th.memberBudget")}</Th>
                </THead>
                <tbody>
                  {members.map((u) => (
                    <tr key={u.id} className={rowCls}>
                      <td className="py-2">
                        <Link
                          to={`/users?q=${encodeURIComponent(u.id)}`}
                          className="font-medium hover:underline"
                        >
                          {u.id}
                        </Link>
                      </td>
                      <td className="py-2 text-slate-600">{u.email ?? "—"}</td>
                      <td className="py-2">
                        {u.team_roles?.[tm.id] ?? u.role}
                        {u.team_roles?.[tm.id] && (
                          <span className="ml-1 text-xs text-slate-400">
                            {t("teamDetail.roleOverride")}
                          </span>
                        )}
                      </td>
                      <td className="py-2">
                        {u.type === "service" ? (
                          <Tag>{t("policies.budgetServiceUser")}</Tag>
                        ) : (
                          u.type
                        )}
                      </td>
                      <td className="py-2">{u.source}</td>
                      <td className="py-2">
                        {u.disabled ? (
                          <span className="text-danger">{t("teamDetail.disabled")}</span>
                        ) : (
                          <span className="text-green-700">{t("common.active")}</span>
                        )}
                      </td>
                      <td className="py-2 tabular-nums">
                        {memberLimits.data?.policy?.rpm != null
                          ? num.format(memberLimits.data.policy.rpm)
                          : "—"}
                      </td>
                      <td className="py-2 text-xs" data-testid="member-budget">
                        {(memberWindows.get(u.id) ?? []).length === 0
                          ? "—"
                          : (memberWindows.get(u.id) ?? []).map((w) => (
                              <div key={w.period}>
                                <span className="text-slate-500">
                                  {t(`policies.period.${w.period}` as MessageKey)}:
                                </span>{" "}
                                {spendText(w, money, t)}
                              </div>
                            ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {tab === "keys" && canReadKeys && (
        <Card>
          {keys.isError && (
            <p role="alert" className="text-sm text-danger">{keys.error.message}</p>
          )}
          {keys.isSuccess && teamKeys.length === 0 ? (
            <Empty title={t("teamDetail.noKeys")} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("keys.th.name")}</Th>
                  <Th>{t("keys.th.prefix")}</Th>
                  <Th>{t("keys.th.user")}</Th>
                  <Th right>{t("keys.th.spend")}</Th>
                  <Th>{t("keys.th.expires")}</Th>
                  <Th>{t("keys.th.status")}</Th>
                </THead>
                <tbody>
                  {teamKeys.map((k) => {
                    const expired =
                      !!k.expires_at && new Date(k.expires_at).getTime() <= Date.now();
                    return (
                      <tr key={k.id} className={rowCls}>
                        <td className="py-2">
                          <Link
                            to={`/keys/${encodeURIComponent(k.id)}`}
                            className="font-medium hover:underline"
                          >
                            {k.name}
                          </Link>
                        </td>
                        <td className="py-2 font-mono text-xs">{k.prefix}…</td>
                        <td className="py-2">{k.user_label}</td>
                        <td className="py-2 text-right tabular-nums">{money(k.spend)}</td>
                        <td className="py-2">
                          {k.expires_at ? new Date(k.expires_at).toLocaleDateString() : t("common.never")}
                        </td>
                        <td className="py-2">
                          {k.revoked ? (
                            <span className="text-danger">{t("common.revoked")}</span>
                          ) : expired ? (
                            <span className="text-amber-700">{t("keys.expired")}</span>
                          ) : (
                            <span className="text-green-700">{t("common.active")}</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
