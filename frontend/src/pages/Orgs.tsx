import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, currencySymbol, type Org } from "../api";
import { StoppedBadge } from "../components/AccessStop";
import { DataTable, type Column } from "../components/DataTable";
import { Button, Card, Empty, Field, Input, Kpi } from "../components/ui";
import { Form, FormActions, FormHeader, isDirty, useUnsavedGuard } from "../components/form";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { buildOrgTree, type OrgNode } from "../lib/tenancyTree";
import { useUrlText } from "../lib/urlState";
import { SpendBar } from "./Teams";
import { BudgetPicker, LimitPicker } from "../components/PolicyPickers";
import { OrgRegionsField, OrgRegionsSummary } from "../components/RegionPicker";
import { useConfirm } from "../components/confirm";

// The org id rule, mirrored from the backend so the form refuses what the
// server would 422 before a round trip: lowercase alphanumerics and hyphens,
// starting with a letter or digit, at most 64 characters. The id is immutable
// once created, so it is validated only here, never in the edit panel.
const ORG_ID = /^[a-z0-9][a-z0-9-]*$/;

function orgIdValid(raw: string): boolean {
  const id = raw.trim();
  return id.length > 0 && id.length <= 64 && ORG_ID.test(id);
}

/** Create-organization form: tenancy is DB-owned, orgs are created here. */
function CreateOrg({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const t = useT();
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [budgetPolicy, setBudgetPolicy] = useState("");
  // null = follow the deployment's default regions.
  const [regions, setRegions] = useState<string[] | null>(null);
  const [limitPolicy, setLimitPolicy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const idError = !id.trim()
    ? t("form.fieldRequired")
    : !orgIdValid(id)
      ? t("form.errOrgId")
      : null;
  const valid = idError === null;
  const leave = useUnsavedGuard(!!(id || name || budgetPolicy || limitPolicy) || regions !== null);
  const body = () => ({
    id: id.trim(),
    name: name.trim() || id.trim(),
    allowed_regions: regions,
    budget_policy: budgetPolicy || null,
    limit_policy: limitPolicy || null,
  });
  const create = useMutation({
    mutationFn: () => api.createOrg(body()),
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <Form
      valid={valid}
      onSubmit={() => {
        setError(null);
        create.mutate();
      }}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("orgs.newBtn")}
    >
      <FormHeader title={t("orgs.newBtn")} onClose={() => leave(onCancel)} pending={create.isPending} />
      <div className="space-y-3 p-4">
        <p className="text-xs text-ink-60">{t("orgs.createIntro")}</p>
        <div className="grid gap-3 md:grid-cols-2">
          <Field label={t("orgs.fieldId")} required hint={t("orgs.idHint")} error={idError}>
            <Input
              autoComplete="off"
              placeholder={t("orgs.idPlaceholder")}
              value={id}
              onChange={(e) => setId(e.target.value)}
            />
          </Field>
          <Field label={t("orgs.fieldName")}>
            <Input
              placeholder={t("orgs.namePlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <BudgetPicker
            value={budgetPolicy}
            onChange={setBudgetPolicy}
            label={t("orgs.fieldBudgetPolicy", { symbol })}
            noneLabel={t("orgs.noLimitPolicy")}
          />
          <LimitPicker
            value={limitPolicy}
            onChange={setLimitPolicy}
            label={t("orgs.fieldLimitPolicy")}
            noneLabel={t("orgs.noLimitPolicy")}
          />
        </div>
        <OrgRegionsField value={regions} onChange={setRegions} />
      </div>
      <FormActions
        submitLabel={t("orgs.createBtn")}
        pending={create.isPending}
        onCancel={() => leave(onCancel)}
        curl={() => [{ method: "POST", path: "/admin/api/orgs", body: body() }]}
        error={error}
      />
    </Form>
  );
}

/** Edit panel for one organization: name, budget and its regions. The
 *  id is immutable, so it is named in the intro but never editable. An emptied
 *  budget goes through the API's explicit clear flag (a JSON null is
 *  indistinguishable from absent on PATCH). */
export function EditOrg({ org, onDone }: { org: Org; onDone: () => void }) {
  const t = useT();
  const [name, setName] = useState(org.name);
  const [budgetPolicy, setBudgetPolicy] = useState(org.budget_policy ?? "");
  const [regions, setRegions] = useState<string[] | null>(org.allowed_regions);
  // "" = no attachment of its own, else a policy name. The org ceiling bounds
  // the whole deployment, so only a caller holding global policies:write may
  // set it — the API refuses it otherwise.
  const [limitPolicy, setLimitPolicy] = useState(org.limit_policy ?? "");
  const [error, setError] = useState<string | null>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const [initial] = useState(() => ({
    name: org.name,
    budgetPolicy: org.budget_policy ?? "",
    regions: org.allowed_regions,
    limitPolicy: org.limit_policy ?? "",
  }));
  const leave = useUnsavedGuard(isDirty(initial, { name, budgetPolicy, regions, limitPolicy }));
  const patchBody = () => ({
    name: name.trim() || org.name,
    ...(regions === null ? { clear_allowed_regions: true } : { allowed_regions: regions }),
    ...(budgetPolicy ? { budget_policy: budgetPolicy } : { clear_budget_policy: true }),
    ...(limitPolicy ? { limit_policy: limitPolicy } : { clear_limit_policy: true }),
  });
  const save = useMutation({
    mutationFn: () => api.patchOrg(org.id, patchBody()),
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <Form
      onSubmit={() => {
        setError(null);
        save.mutate();
      }}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("orgs.editIntro", { name: org.name })}
    >
      <FormHeader title={org.name} onClose={() => leave(onDone)} pending={save.isPending} />
      <div className="space-y-3 p-4">
        <p className="text-xs text-ink-60">{t("orgs.editIntro", { name: org.name })}</p>
        <div className="grid gap-3 md:grid-cols-3">
          <Field label={t("orgs.fieldName")}>
            <Input
              placeholder={t("orgs.namePlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <BudgetPicker
            value={budgetPolicy}
            onChange={setBudgetPolicy}
            label={t("orgs.fieldBudgetPolicy", { symbol })}
            noneLabel={t("orgs.noLimitPolicy")}
          />
          <LimitPicker
            value={limitPolicy}
            onChange={setLimitPolicy}
            label={t("orgs.fieldLimitPolicy")}
            noneLabel={t("orgs.noLimitPolicy")}
          />
        </div>
        <OrgRegionsField value={regions} onChange={setRegions} />
      </div>
      <FormActions
        submitLabel={t("orgs.saveBtn")}
        pending={save.isPending}
        onCancel={() => leave(onDone)}
        curl={() => [{ method: "PATCH", path: `/admin/api/orgs/${encodeURIComponent(org.id)}`, body: patchBody() }]}
        error={error}
      />
    </Form>
  );
}

// The list's columns. Which show is the viewer's choice, stored per browser;
// `name` is the row's handle and cannot be hidden. The keys column appears only
// for a keys:read principal; a null count (unreadable) renders "—".
function orgColumns(t: ReturnType<typeof useT>, canReadKeys: boolean): Column<OrgNode>[] {
  const columns: (Column<OrgNode> | false)[] = [
    {
      id: "name",
      label: "orgs.th.org",
      value: ({ org }) => org.name.toLowerCase(),
      cell: ({ org }) => (
        <>
          {org.name}
          {org.suspended && <StoppedBadge />}
        </>
      ),
      sub: ({ org }) =>
        org.name !== org.id && <div className="font-mono text-[11px] text-slate-500">{org.id}</div>,
      csvHead: ["id", t("orgs.th.org")],
      csv: ({ org }) => [org.id, org.name],
    },
    { id: "teams", label: "orgs.th.teams", right: true, value: (r) => r.teams.length },
    { id: "users", label: "orgs.th.users", right: true, value: (r) => r.users },
    canReadKeys && { id: "keys", label: "orgs.th.keys", right: true, value: (r) => r.keys },
    {
      id: "spend_budget",
      label: "orgs.th.spendBudget",
      className: "pl-4",
      value: ({ org }) => org.spend,
      cell: ({ org }) => <SpendBar spend={org.spend} policy={org.budget_policy} warnUnlimited />,
      csvHead: [t("teams.th.spend"), t("teams.th.budget")],
      csv: ({ org }) => [String(org.spend), org.budget_policy ?? ""],
    },
    {
      id: "regions",
      label: "orgs.th.regions",
      value: ({ org }) => (org.allowed_regions === null ? "" : org.allowed_regions.join(",")),
      cell: ({ org }) => <OrgRegionsSummary allowed={org.allowed_regions} />,
      csv: ({ org }) => [
        org.allowed_regions === null ? t("orgs.regionsFollowDefault") : org.allowed_regions.join(" "),
      ],
    },
  ];
  return columns.filter((c): c is Column<OrgNode> => c !== false);
}

const DEFAULT_COLUMNS = ["name", "teams", "users", "keys", "spend_budget", "regions"];

// Quick filters: what an org review looks for — no money ceiling, an org
// with its own region list, an org nobody has set up teams in yet.
const QUICK_FILTERS = {
  all: () => true,
  no_budget: ({ org }: OrgNode) => !org.budget_policy,
  own_regions: ({ org }: OrgNode) => org.allowed_regions !== null,
  no_teams: ({ teams }: OrgNode) => teams.length === 0,
};

export function Orgs() {
  const t = useT();
  const confirm = useConfirm();
  const tn = useTn();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canWrite = "tenancy:write" in perms;
  const canReadKeys = "keys:read" in perms;
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: api.orgs });
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  // Key counts are a convenience column: a failed or forbidden read shows "—".
  const keys = useQuery({ queryKey: ["keys"], queryFn: api.keys, enabled: canReadKeys, retry: false });
  const [showCreate, setShowCreate] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [view, setView] = useQuickFilter(QUICK_FILTERS);
  const money = useMoney();
  const [actionError, setActionError] = useState<string | null>(null);

  const noOrgs = orgs.isSuccess && orgs.data.length === 0;

  // One hierarchy pass feeds every count, so the list and the detail agree.
  const tree = buildOrgTree(
    orgs.data ?? [],
    teams.data ?? [],
    users.data ?? [],
    keys.data ?? null,
    Date.now(),
  );
  const q = filter.toLowerCase();
  const matching = tree.filter(
    ({ org }) => org.id.toLowerCase().includes(q) || org.name.toLowerCase().includes(q),
  );
  const rows = matching.filter(QUICK_FILTERS[view]);
  const allOrgs = orgs.data ?? [];
  const ownRegions = allOrgs.filter((org) => org.allowed_regions !== null).length;
  const editingOrg = editing ? orgs.data?.find((o) => o.id === editing) : undefined;

  const deleteOrg = useMutation({
    mutationFn: (id: string) => api.deleteOrg(id),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      // An org delete never cascades; re-read the inventories so a stale
      // "still has members" refusal cannot linger after they have moved.
      qc.invalidateQueries({ queryKey: ["orgs"] });
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["session"] });
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });

  const doneEditing = () => {
    setEditing(null);
    qc.invalidateQueries({ queryKey: ["orgs"] });
    // org_name is denormalized onto team rows; a rename must refresh them too.
    qc.invalidateQueries({ queryKey: ["teams"] });
  };

  return (
    <>
      <p className="mb-3 text-xs text-slate-500">{t("orgs.intro")}</p>
      {orgs.isSuccess && allOrgs.length > 0 && (
        <div className="mb-4 grid gap-4 sm:grid-cols-3">
          <Kpi label={t("orgs.kpi.orgs")} value={num.format(allOrgs.length)} />
          <Kpi label={t("orgs.kpi.spend")} value={money(allOrgs.reduce((sum, org) => sum + org.spend, 0))} />
          <Kpi
            label={t("orgs.kpi.residency")}
            value={ownRegions > 0 ? tn("orgs.kpi.ownRegions", ownRegions) : t("orgs.kpi.defaultRegions")}
          />
        </div>
      )}
      <Card>
        {showCreate && (
          <CreateOrg
            onDone={() => {
              setShowCreate(false);
              qc.invalidateQueries({ queryKey: ["orgs"] });
            }}
            onCancel={() => setShowCreate(false)}
          />
        )}
        {/* Keyed by id so switching rows remounts the panel with that org's
            values rather than keeping the previous row's in-progress edits. */}
        {canWrite && editingOrg && <EditOrg key={editingOrg.id} org={editingOrg} onDone={doneEditing} />}
        {actionError && <p role="alert" className="mb-2 text-sm text-danger">{actionError}</p>}
        <QuickFilters
          label={t("orgs.quickFilter")}
          filters={QUICK_FILTERS}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`orgs.quick.${key}`, { n })}
        />
        <DataTable
          table="orgs"
          columns={orgColumns(t, canReadKeys)}
          defaultColumns={DEFAULT_COLUMNS}
          rows={rows}
          rowKey={({ org }) => org.id}
          href={({ org }) => `/orgs/${encodeURIComponent(org.id)}`}
          rowTitle={({ org }) => t("orgs.openTitle", { name: org.name })}
          total={orgs.data?.length}
          title={<h2 className="text-sm font-semibold">{t("orgs.title")}</h2>}
          toolbar={
            <>
              {canWrite && !noOrgs && (
                <Button
                  size="sm"
                  disabled={orgs.isPending || orgs.isError}
                  onClick={() => setShowCreate((v) => !v)}
                >
                  {showCreate ? t("teams.closeBtn") : t("orgs.newBtn")}
                </Button>
              )}
              <div className="w-56">
                <Input
                  placeholder={t("orgs.filterPlaceholder")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
            </>
          }
          actions={
            canWrite
              ? ({ org }) => (
                  <>
                    <button
                      className="text-xs text-accent hover:underline"
                      title={t("orgs.editTitle")}
                      onClick={() => setEditing(org.id)}
                    >
                      {t("orgs.editBtn")}
                    </button>
                    <button
                      className="ml-3 text-xs text-danger hover:underline"
                      disabled={deleteOrg.isPending}
                      title={t("orgs.deleteTitle")}
                      onClick={async () => {
                        if ((await confirm({ title: t("orgs.deleteConfirm", { id: org.id }), confirmLabel: t("confirm.delete"), danger: true, typeToConfirm: org.id }))) deleteOrg.mutate(org.id);
                      }}
                    >
                      {t("orgs.deleteBtn")}
                    </button>
                  </>
                )
              : undefined
          }
        />
        {[orgs.error, teams.error, users.error].filter(Boolean).map((error, index) => (
          <p key={index} role="alert" className="text-sm text-danger">{error?.message}</p>
        ))}
        {!orgs.isError && rows.length === 0 &&
          (orgs.isLoading ? (
            <p className="text-sm text-slate-500">{t("common.loading")}</p>
          ) : (
            noOrgs ? (
              <Empty
                title={t("orgs.none")}
                hint={t("orgs.noneHint")}
                action={
                  canWrite && !showCreate && (
                    <Button size="sm" onClick={() => setShowCreate(true)}>
                      {t("orgs.newBtn")}
                    </Button>
                  )
                }
              />
            ) : (
              <Empty title={t("orgs.noMatch")} />
            )
          ))}
      </Card>
    </>
  );
}