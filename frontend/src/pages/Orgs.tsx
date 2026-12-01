import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, currencySymbol, type Org } from "../api";
import { DataTable, type Column } from "../components/DataTable";
import { Button, Card, Empty, Field, Input, Kpi } from "../components/ui";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { num, useMoney } from "../lib/format";
import { useT, useTn } from "../lib/i18n";
import { buildOrgTree, type OrgNode } from "../lib/tenancyTree";
import { useUrlText } from "../lib/urlState";
import { SpendBar } from "./Teams";
import { BudgetPicker, LimitPicker } from "../components/PolicyPickers";

// The org id rule, mirrored from the backend so the form refuses what the
// server would 422 before a round trip: lowercase alphanumerics and hyphens,
// starting with a letter or digit, at most 64 characters. The id is immutable
// once created, so it is validated only here, never in the edit panel.
const ORG_ID = /^[a-z0-9][a-z0-9-]*$/;

function orgIdValid(raw: string): boolean {
  const id = raw.trim();
  return id.length > 0 && id.length <= 64 && ORG_ID.test(id);
}

/** The org-wide non-EU ceiling. A key reaches non-EU providers only when both
 *  the key and its organization allow it, so this is the outer gate. */
function AllowNonEu({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  const t = useT();
  return (
    <label className="flex items-center gap-2 text-xs text-slate-600">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span title={t("orgs.allowNonEuHint")}>{t("orgs.fieldAllowNonEu")}</span>
    </label>
  );
}

/** Create-organization form: tenancy is DB-owned, orgs are created here. */
function CreateOrg({ onDone }: { onDone: () => void }) {
  const t = useT();
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [budgetPolicy, setBudgetPolicy] = useState("");
  const [allowNonEu, setAllowNonEu] = useState(false);
  const [limitPolicy, setLimitPolicy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const valid = orgIdValid(id);
  const create = useMutation({
    mutationFn: () =>
      api.createOrg({
        id: id.trim(),
        name: name.trim() || id.trim(),
        allow_non_eu: allowNonEu,
        budget_policy: budgetPolicy || null,
        limit_policy: limitPolicy || null,
      }),
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <div className="mb-4 grid gap-3 rounded border border-slate-200 p-3 md:grid-cols-4">
      <p className="md:col-span-4 text-xs text-slate-500">{t("orgs.createIntro")}</p>
      <div>
        <Field label={t("orgs.fieldId")}>
          <Input
            placeholder={t("orgs.idPlaceholder")}
            value={id}
            onChange={(e) => setId(e.target.value)}
          />
        </Field>
        {/* The hint sits outside the label so it does not become part of the
            input's accessible name. */}
        <p className="mt-1 text-xs text-slate-400">{t("orgs.idHint")}</p>
      </div>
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
      <AllowNonEu checked={allowNonEu} onChange={setAllowNonEu} />
      <LimitPicker
        value={limitPolicy}
        onChange={setLimitPolicy}
        label={t("orgs.fieldLimitPolicy")}
        noneLabel={t("orgs.noLimitPolicy")}
      />
      <div className="md:col-span-4 flex items-center gap-3">
        <Button
          className="px-3 py-1 text-sm"
          disabled={create.isPending || !valid}
          onClick={() => {
            setError(null);
            create.mutate();
          }}
        >
          {t("orgs.createBtn")}
        </Button>
        {error && <span className="text-xs text-red-600">{error}</span>}
      </div>
    </div>
  );
}

/** Edit panel for one organization: name, budget and the non-EU ceiling. The
 *  id is immutable, so it is named in the intro but never editable. An emptied
 *  budget goes through the API's explicit clear flag (a JSON null is
 *  indistinguishable from absent on PATCH). */
export function EditOrg({ org, onDone }: { org: Org; onDone: () => void }) {
  const t = useT();
  const [name, setName] = useState(org.name);
  const [budgetPolicy, setBudgetPolicy] = useState(org.budget_policy ?? "");
  const [allowNonEu, setAllowNonEu] = useState(org.allow_non_eu);
  // "" = no attachment of its own, else a policy name. The org ceiling bounds
  // the whole deployment, so only a caller holding global policies:write may
  // set it — the API refuses it otherwise.
  const [limitPolicy, setLimitPolicy] = useState(org.limit_policy ?? "");
  const [error, setError] = useState<string | null>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const save = useMutation({
    mutationFn: () => {
      return api.patchOrg(org.id, {
        name: name.trim() || org.name,
        allow_non_eu: allowNonEu,
        ...(budgetPolicy ? { budget_policy: budgetPolicy } : { clear_budget_policy: true }),
        ...(limitPolicy ? { limit_policy: limitPolicy } : { clear_limit_policy: true }),
      });
    },
    onSuccess: onDone,
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  return (
    <div className="grid gap-3 rounded border border-slate-200 bg-slate-50 p-3 md:grid-cols-4">
      <p className="md:col-span-4 text-xs text-slate-500">
        {t("orgs.editIntro", { name: org.name })}
      </p>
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
      <AllowNonEu checked={allowNonEu} onChange={setAllowNonEu} />
      <LimitPicker
        value={limitPolicy}
        onChange={setLimitPolicy}
        label={t("orgs.fieldLimitPolicy")}
        noneLabel={t("orgs.noLimitPolicy")}
      />
      <div className="md:col-span-4 flex items-center gap-3">
        <Button
          className="px-3 py-1 text-sm"
          disabled={save.isPending}
          onClick={() => {
            setError(null);
            save.mutate();
          }}
        >
          {save.isPending ? t("common.loading") : t("orgs.saveBtn")}
        </Button>
        <button className="text-xs text-slate-500 hover:underline" onClick={onDone}>
          {t("teams.closeBtn")}
        </button>
        {error && <span className="text-xs text-red-600">{error}</span>}
      </div>
    </div>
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
      cell: ({ org }) => org.name,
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
      id: "nonEu",
      label: "orgs.th.nonEu",
      value: ({ org }) => (org.allow_non_eu ? 1 : 0),
      cell: ({ org }) =>
        org.allow_non_eu ? (
          <span className="font-medium text-accent2-700">{t("orgs.nonEuAllowed")}</span>
        ) : (
          <span className="text-slate-500">{t("orgs.nonEuBlocked")}</span>
        ),
      csv: ({ org }) => [org.allow_non_eu ? t("orgs.nonEuAllowed") : t("orgs.nonEuBlocked")],
    },
  ];
  return columns.filter((c): c is Column<OrgNode> => c !== false);
}

const DEFAULT_COLUMNS = ["name", "teams", "users", "keys", "spend_budget", "nonEu"];

// Quick filters: what an org review looks for — no money ceiling, traffic
// allowed outside the EU, an org nobody has set up teams in yet.
const QUICK_FILTERS = {
  all: () => true,
  no_budget: ({ org }: OrgNode) => !org.budget_policy,
  non_eu: ({ org }: OrgNode) => org.allow_non_eu,
  no_teams: ({ teams }: OrgNode) => teams.length === 0,
};

export function Orgs() {
  const t = useT();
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
  const nonEu = allOrgs.filter((org) => org.allow_non_eu).length;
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
            value={nonEu > 0 ? tn("orgs.kpi.nonEu", nonEu) : t("orgs.kpi.euOnly")}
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
          />
        )}
        {/* Keyed by id so switching rows remounts the panel with that org's
            values rather than keeping the previous row's in-progress edits. */}
        {canWrite && editingOrg && <EditOrg key={editingOrg.id} org={editingOrg} onDone={doneEditing} />}
        {actionError && <p role="alert" className="mb-2 text-sm text-red-600">{actionError}</p>}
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
              {canWrite && (
                <Button
                  className="px-3 py-1 text-xs"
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
                      className="ml-3 text-xs text-red-600 hover:underline"
                      disabled={deleteOrg.isPending}
                      title={t("orgs.deleteTitle")}
                      onClick={() => {
                        if (confirm(t("orgs.deleteConfirm", { id: org.id }))) deleteOrg.mutate(org.id);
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
          <p key={index} role="alert" className="text-sm text-red-600">{error?.message}</p>
        ))}
        {!orgs.isError && rows.length === 0 &&
          (orgs.isLoading ? (
            <p className="text-sm text-slate-500">{t("common.loading")}</p>
          ) : (
            <Empty title={orgs.data?.length ? t("orgs.noMatch") : t("orgs.none")} />
          ))}
      </Card>
    </>
  );
}