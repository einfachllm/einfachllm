import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, api, type Org } from "../api";
import { AccessStop } from "../components/AccessStop";
import { ToolPolicySelect } from "../components/ToolPolicySelect";
import { Card, Empty, Kpi, rowCls, Seg, Th, THead } from "../components/ui";
import { num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { buildOrgTree } from "../lib/tenancyTree";
import { useUrlParam } from "../lib/urlState";
import { EditOrg } from "./Orgs";
import { OrgRegionsSummary } from "../components/RegionPicker";
import { RiskBadge, SpendBar } from "./Teams";
import { useConfirm } from "../components/confirm";

// One organization at a glance: what it may spend, whether it may leave the
// EU, and the teams and people beneath it. Like TeamDetail, the row comes from
// the same list the Orgs page shows (and caches) rather than the single-org
// read, so list and detail always agree. Counts derive from the shared
// tenancy tree.

const TABS = ["overview", "teams", "users", "keys"] as const;
type Tab = (typeof TABS)[number];

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 border-b border-line-soft py-1.5 last:border-b-0">
      <span className="text-slate-500">{label}</span>
      <span className="text-right tabular-nums">{children}</span>
    </div>
  );
}

export function OrgDetail() {
  const t = useT();
  const confirm = useConfirm();
  const tn = useTn();
  const money = useMoney();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { id = "" } = useParams();
  const [tab, setTab] = useUrlParam<Tab>("tab", "overview", { allowed: TABS });
  const [editing, setEditing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canWrite = "tenancy:write" in perms;
  // The org tool-access ceiling needs global policies:write, like the team's.
  const canAttachCeiling = "policies:write" in perms;
  const canReadKeys = "keys:read" in perms;
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: api.orgs });
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys, enabled: canReadKeys, retry: false });

  const deleteOrg = useMutation({
    mutationFn: () => api.deleteOrg(id),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["orgs"] });
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["session"] });
      navigate("/orgs");
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });

  if (orgs.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  const org: Org | undefined = orgs.data?.find((o) => o.id === id);
  if (orgs.isError || !org) {
    return (
      <Card>
        <p role="alert" className="text-sm text-danger">
          {orgs.error?.message ?? t("orgDetail.notFound", { id })}
        </p>
        <Link to="/orgs" className="mt-2 inline-block text-sm text-slate-500 hover:underline">
          {t("orgDetail.back")}
        </Link>
      </Card>
    );
  }

  // The same hierarchy the list counts from, narrowed to this org.
  const node = buildOrgTree([org], teams.data ?? [], users.data ?? [], keys.data ?? null, Date.now())[0];
  const teamIds = new Set(node.teams.map(({ team }) => team.id));
  const orgUsers = (users.data ?? []).filter((u) => u.org_id === org.id);
  const orgKeys = (keys.data ?? []).filter((k) => teamIds.has(k.team_id));
  // The money ceiling is a `budget` policy reference now; the window view
  // with its spend lives on the Policies page's Budgets tab.
  const budgetUsed = undefined;
  const done = () => {
    setEditing(false);
    qc.invalidateQueries({ queryKey: ["orgs"] });
    // org_name is denormalized onto team rows; a rename must refresh them too.
    qc.invalidateQueries({ queryKey: ["teams"] });
  };

  const tabLabel: Record<Tab, string> = {
    overview: t("orgDetail.tab.overview"),
    teams: t("orgDetail.tab.teams", { count: teams.isSuccess ? node.teams.length : "…" }),
    users: t("orgDetail.tab.users", { count: users.isSuccess ? node.users : "…" }),
    keys: t("orgDetail.tab.keys", { count: keys.isSuccess ? orgKeys.length : "…" }),
  };
  const shownTabs = TABS.filter((x) => x !== "keys" || canReadKeys);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <Link to="/orgs" className="text-sm text-slate-500 hover:underline">
          {t("orgDetail.back")}
        </Link>
        <h2 className="text-lg font-semibold">{org.name}</h2>
        <code className="font-mono text-xs text-slate-500">{org.id}</code>
        <div className="ml-auto flex items-center gap-3">
          {canWrite && (
            <>
              <button
                className="text-xs text-accent hover:underline"
                title={t("orgs.editTitle")}
                onClick={() => setEditing(true)}
              >
                {t("orgs.editBtn")}
              </button>
              <button
                className="text-xs text-danger hover:underline"
                disabled={deleteOrg.isPending}
                title={t("orgs.deleteTitle")}
                onClick={async () => {
                  if ((await confirm({ title: t("orgs.deleteConfirm", { id: org.id }), confirmLabel: t("confirm.delete"), danger: true, typeToConfirm: org.id }))) deleteOrg.mutate();
                }}
              >
                {t("orgDetail.deleteBtn")}
              </button>
            </>
          )}
        </div>
      </div>
      {actionError && <p role="alert" className="text-sm text-danger">{actionError}</p>}
      <AccessStop scope="orgs" id={org.id} name={org.name} suspended={!!org.suspended} session={session.data} />
      {canWrite && editing && <EditOrg org={org} onDone={done} />}

      <div className={"grid gap-4 sm:grid-cols-2 " + (canReadKeys ? "lg:grid-cols-5" : "lg:grid-cols-4")}>
        <Kpi label={t("orgDetail.kpiSpend")} value={money(org.spend)} delta={budgetUsed} />
        <Kpi label={t("orgDetail.kpiBudget")} value={org.budget_policy ?? t("common.noLimit")} />
        <Kpi
          label={t("orgDetail.kpiTeams")}
          value={teams.isSuccess ? num.format(node.teams.length) : "—"}
        />
        <Kpi
          label={t("orgDetail.kpiUsers")}
          value={users.isSuccess ? num.format(node.users) : "—"}
        />
        {canReadKeys && (
          <Kpi
            label={t("orgDetail.kpiKeys")}
            value={keys.isSuccess ? num.format(node.keys ?? 0) : "—"}
          />
        )}
      </div>

      <Seg
        options={shownTabs.map((x) => ({ id: x, label: tabLabel[x] }))}
        value={tab}
        onChange={setTab}
      />

      {tab === "overview" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-sm font-semibold">{t("orgDetail.settings")}</h3>
              {canWrite && !editing && (
                <button
                  className="text-xs text-accent hover:underline"
                  title={t("orgs.editTitle")}
                  onClick={() => setEditing(true)}
                >
                  {t("orgs.editBtn")}
                </button>
              )}
            </div>
            <div className="mb-3 text-sm">
              <SpendBar spend={org.spend} policy={org.budget_policy} />
            </div>
            <div className="text-sm">
              <Meta label={t("orgDetail.kpiBudget")}>
                {org.budget_policy ?? t("common.noLimit")}
              </Meta>
              <Meta label={t("orgs.fieldLimitPolicy")}>
                {org.limit_policy ?? t("orgs.noLimitPolicy")}
              </Meta>
              <Meta label={t("orgs.fieldRegions")}>
                <OrgRegionsSummary allowed={org.allowed_regions} />
              </Meta>
            </div>
            <div className="mt-3 max-w-sm">
              <ToolPolicySelect
                scope="orgs"
                id={org.id}
                value={org.tool_policy}
                canWrite={canAttachCeiling}
              />
            </div>
          </Card>
          <Card>
            <h3 className="mb-2 text-sm font-semibold">{t("orgDetail.structure")}</h3>
            <p className="mb-2 text-xs text-slate-500">{t("orgDetail.structureHint")}</p>
            {node.teams.length === 0 ? (
              <p className="text-sm text-slate-500">{t("orgDetail.noTeams")}</p>
            ) : (
              <div className="text-sm">
                {node.teams.map(({ team, members, keys: teamKeyCount }) => (
                  <div
                    key={team.id}
                    className="flex flex-wrap items-center gap-3 border-b border-line-soft py-1.5 last:border-b-0"
                  >
                    <Link
                      to={`/teams/${encodeURIComponent(team.id)}`}
                      className="font-medium hover:underline"
                    >
                      {team.name}
                    </Link>
                    {team.use_case ? (
                      <span className="text-slate-600">{team.use_case}</span>
                    ) : (
                      <span className="text-slate-400">{t("teams.useCaseMissing")}</span>
                    )}
                    <RiskBadge risk={team.risk_class} annexIii={team.annex_iii} />
                    <span className="text-xs text-slate-500 tabular-nums">
                      {tn("governance.structure.memberCount", members)}
                      {teamKeyCount != null && (
                        <>
                          {" · "}
                          {tn("governance.structure.keyCount", teamKeyCount)}
                        </>
                      )}
                    </span>
                    <span className="ml-auto tabular-nums">{money(team.spend)}</span>
                  </div>
                ))}
              </div>
            )}
            {node.usersWithoutTeam > 0 && (
              <p className="mt-2 text-xs text-slate-500">
                {t("orgDetail.usersWithoutTeam", { count: node.usersWithoutTeam })}
              </p>
            )}
          </Card>
        </div>
      )}

      {tab === "teams" && (
        <Card>
          {teams.isError && (
            <p role="alert" className="text-sm text-danger">{teams.error.message}</p>
          )}
          {teams.isSuccess && node.teams.length === 0 ? (
            <Empty title={t("orgDetail.noTeams")} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("teams.th.team")}</Th>
                  <Th>{t("teams.th.useCase")}</Th>
                  <Th>{t("teams.th.risk")}</Th>
                  <Th right>{t("teams.th.members")}</Th>
                  {canReadKeys && <Th right>{t("teams.th.keys")}</Th>}
                  <Th className="pl-4">{t("orgs.th.spendBudget")}</Th>
                </THead>
                <tbody>
                  {node.teams.map(({ team, members, keys: teamKeyCount }) => (
                    <tr key={team.id} className={rowCls}>
                      <td className="py-2">
                        <Link
                          to={`/teams/${encodeURIComponent(team.id)}`}
                          className="font-medium hover:underline"
                        >
                          {team.name}
                        </Link>
                      </td>
                      <td className="py-2 text-slate-600">
                        {team.use_case ?? <span className="text-slate-400">{t("teams.useCaseMissing")}</span>}
                      </td>
                      <td className="py-2">
                        <RiskBadge risk={team.risk_class} annexIii={team.annex_iii} />
                      </td>
                      <td className="py-2 text-right tabular-nums">{num.format(members)}</td>
                      {canReadKeys && (
                        <td className="py-2 text-right tabular-nums">
                          {teamKeyCount == null ? "—" : num.format(teamKeyCount)}
                        </td>
                      )}
                      <td className="py-2 pl-4">
                        <SpendBar spend={team.spend} policy={team.budget_policy} warnUnlimited />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {tab === "users" && (
        <Card>
          {users.isError && (
            <p role="alert" className="text-sm text-danger">{users.error.message}</p>
          )}
          {users.isSuccess && orgUsers.length === 0 ? (
            <Empty title={t("orgDetail.noUsers")} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("users.th.id")}</Th>
                  <Th>{t("users.th.email")}</Th>
                  <Th>{t("users.th.role")}</Th>
                  <Th>{t("users.th.teams")}</Th>
                  <Th>{t("users.th.source")}</Th>
                  <Th>{t("users.th.status")}</Th>
                </THead>
                <tbody>
                  {orgUsers.map((u) => (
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
                      <td className="py-2">{u.role}</td>
                      <td className="py-2">{u.teams.length ? u.teams.join(", ") : "—"}</td>
                      <td className="py-2">{u.source}</td>
                      <td className="py-2">
                        {u.disabled ? (
                          <span className="text-danger">{t("teamDetail.disabled")}</span>
                        ) : (
                          <span className="text-green-700">{t("common.active")}</span>
                        )}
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
          {keys.isSuccess && orgKeys.length === 0 ? (
            <Empty title={t("orgDetail.noKeys")} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("keys.th.name")}</Th>
                  <Th>{t("keys.th.prefix")}</Th>
                  <Th>{t("keys.th.team")}</Th>
                  <Th>{t("keys.th.user")}</Th>
                  <Th right>{t("keys.th.spend")}</Th>
                  <Th>{t("keys.th.expires")}</Th>
                  <Th>{t("keys.th.status")}</Th>
                </THead>
                <tbody>
                  {orgKeys.map((k) => {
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
                        <td className="py-2">{k.team_name}</td>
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