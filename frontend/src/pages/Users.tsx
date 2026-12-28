import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, type User } from "../api";
import { Button, Card, CopyButton, Empty, Field, Input, Kpi, rowCls, rowStaticCls, Seg, Select, Tag, Th, THead, ToggleChip } from "../components/ui";
import { Form, FormActions, FormHeader, RevealOnSubmit, useUnsavedGuard } from "../components/form";
import { QueryStatus } from "../components/QueryStatus";
import { ToolPolicySelect, useToolPolicyNames } from "../components/ToolPolicySelect";
import { useT } from "../lib/i18n";
import { useUrlText } from "../lib/urlState";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { useConfirm } from "../components/confirm";

/** Inline team-membership editor (expanding row) — replaces the old browser
 * prompt()s: add via a select of teams the user is not in, plus an optional
 * per-team role the backend reports as grantable there, remove per team. */
function TeamMembershipEditor({
  user,
  pending,
  onAdd,
  onRemove,
  onClose,
}: {
  user: User;
  pending: boolean;
  onAdd: (team: string, role: string | null) => void;
  onRemove: (team: string) => void;
  onClose: () => void;
}) {
  const t = useT();
  const confirm = useConfirm();
  const [team, setTeam] = useState("");
  const [role, setRole] = useState("");
  const options = useQuery({
    queryKey: ["membership-options", user.id],
    queryFn: () => api.membershipOptions(user.id),
    retry: false,
  });
  const allTeams = (options.data ?? []).map((option) => option.id);
  const blocked = pending || options.isFetching || options.isError;
  const addable = allTeams.filter((tm) => !user.teams.includes(tm));
  // The selected team's grantable roles; a role the caller cannot confer in
  // another team never appears, so switching teams resets the choice.
  const selected = options.data?.find((option) => option.id === team);
  // `role: null` keeps the user's base role there; the backend says whether
  // the caller may confer that, so an ungrantable default is not offered.
  const defaultAllowed = selected?.default_allowed !== false;
  return (
    <div className="flex flex-wrap items-end gap-4">
      <div className="w-full"><QueryStatus query={options} /></div>
      <div className="w-64">
        <Field label={t("users.addToTeam", { id: user.id })}>
          <Select
            value={team}
            onChange={(e) => { setTeam(e.target.value); setRole(""); }}
            disabled={blocked}
          >
            <option value="">{t("users.selectTeam")}</option>
            {addable.map((tm) => (
              <option key={tm}>{tm}</option>
            ))}
          </Select>
        </Field>
      </div>
      <div className="w-48">
        <Field label={t("users.teamRole")}>
          <Select value={role} onChange={(e) => setRole(e.target.value)} disabled={blocked || !selected}>
            <option value="" disabled={!defaultAllowed}>
              {defaultAllowed ? t("users.defaultTeamRole", { role: user.role }) : t("users.selectRole")}
            </option>
            {(selected?.roles ?? []).map((r) => (
              <option key={r}>{r}</option>
            ))}
          </Select>
        </Field>
      </div>
      <Button
        size="sm"
        disabled={!addable.includes(team) || blocked || (!role && !defaultAllowed)}
        onClick={() => {
          onAdd(team, role || null);
          setTeam("");
          setRole("");
        }}
      >
        {t("users.addBtn")}
      </Button>
      {user.teams.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-500">{t("users.memberOf")}</span>
          {user.teams.map((tm) => (
            <span
              key={tm}
              className="inline-flex items-center gap-1.5 rounded-sm bg-slate-100 px-2 py-1"
            >
              {tm}
              <button
                className="text-danger hover:underline disabled:opacity-50"
                disabled={blocked || !allTeams.includes(tm)}
                title={t("users.removeFromTeam", { team: tm })}
                onClick={async () => {
                  if ((await confirm({ title: t("users.removeMembershipConfirm", { id: user.id, team: tm }), confirmLabel: t("confirm.remove"), danger: true }))) onRemove(tm);
                }}
              >
                {t("users.removeBtn")}
              </button>
            </span>
          ))}
        </div>
      )}
      <button className="py-1.5 text-xs text-slate-500 hover:underline" onClick={onClose}>
        {t("users.closeBtn")}
      </button>
    </div>
  );
}

/** Invite link for a local human user (expanding row): the user opens it and
 * sets their own password. The link is shown once — only its hash is stored —
 * and can also go out by email through the gateway's SMTP relay. */
function InvitePanel({ user, onClose }: { user: User; onClose: () => void }) {
  const t = useT();
  const [sendEmail, setSendEmail] = useState(!!user.email);
  const invite = useMutation({
    // Do not retain the one-time invite secret link in React Query's mutation cache.
    gcTime: 0,
    mutationFn: () => api.createInvite(user.id, sendEmail && !!user.email),
  });
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={sendEmail && !!user.email}
            disabled={!user.email || invite.isPending}
            onChange={(e) => setSendEmail(e.target.checked)}
          />
          {user.email ? t("users.invite.sendTo", { email: user.email }) : t("users.invite.noEmail")}
        </label>
        <Button size="sm" disabled={invite.isPending} onClick={() => invite.mutate()}>
          {invite.data ? t("users.invite.again") : t("users.invite.create")}
        </Button>
        <button className="py-1.5 text-xs text-slate-500 hover:underline" onClick={onClose}>
          {t("users.closeBtn")}
        </button>
      </div>
      {invite.isError && (
        <p role="alert" className="text-xs text-danger">
          {invite.error instanceof ApiError ? invite.error.message : String(invite.error)}
        </p>
      )}
      {invite.data && (
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Input
              readOnly
              aria-label={t("users.invite.link")}
              value={invite.data.url}
              onFocus={(e) => e.target.select()}
            />
            <CopyButton text={invite.data.url} />
          </div>
          <p className="text-xs text-slate-500">
            {invite.data.email_sent
              ? t("users.invite.sent", { email: user.email ?? "" })
              : t("users.invite.copyHint")}{" "}
            {t("users.invite.expires", { at: new Date(invite.data.expires_at).toLocaleString() })}
          </p>
        </div>
      )}
    </div>
  );
}

/** A comma-separated list as entered: trimmed, empty entries dropped. */
function splitList(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Who may own an agent: an enabled human user of the agent's org. */
function ownerCandidates(users: User[], org: string): string[] {
  return users
    .filter((u) => u.type === "human" && !u.disabled && u.org_id === org)
    .map((u) => u.id)
    .sort();
}

/** The A2A agents an agent can be linked to, plus its current link even
 *  when the configuration no longer has it. Empty without catalog:read. */
function useA2aChoices(current: string | null): string[] {
  const q = useQuery({ queryKey: ["a2a-catalog"], queryFn: api.a2aCatalog, retry: false });
  const ids = (q.data ?? []).map((a) => a.id);
  if (current && !ids.includes(current)) ids.push(current);
  return ids.sort();
}

/** The A2A link picker: "none" or one configured A2A agent. */
function A2aSelect({
  value,
  onChange,
  choices,
  disabled,
}: {
  value: string;
  onChange: (value: string) => void;
  choices: string[];
  disabled?: boolean;
}) {
  const t = useT();
  return (
    <Field label={t("users.fieldA2aAgent")}>
      <Select value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled}>
        <option value="">{t("users.noA2aAgent")}</option>
        {choices.map((a) => (
          <option key={a}>{a}</option>
        ))}
      </Select>
    </Field>
  );
}

/** Change an agent's owner, A2A link and description (expanding row). */
function AgentEditor({ user, users, onClose }: { user: User; users: User[]; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [owner, setOwner] = useState(user.owner ?? "");
  const [a2a, setA2a] = useState(user.a2a_agent ?? "");
  const [description, setDescription] = useState(user.agent_description ?? "");
  const currentTeams = (user.delegation_teams ?? []).join(", ");
  const [teams, setTeams] = useState(currentTeams);
  const [chainOnly, setChainOnly] = useState(user.chain_only ?? false);
  const a2aChoices = useA2aChoices(user.a2a_agent);
  // Only what changed is sent: an empty field clears its value.
  const body = {
    ...(owner !== (user.owner ?? "") ? { owner } : {}),
    ...(a2a !== (user.a2a_agent ?? "") ? (a2a ? { a2a_agent: a2a } : { clear_a2a_agent: true }) : {}),
    ...(description.trim() !== (user.agent_description ?? "")
      ? description.trim()
        ? { agent_description: description.trim() }
        : { clear_agent_description: true }
      : {}),
    ...(teams.trim() !== currentTeams ? { delegation_teams: splitList(teams) } : {}),
    ...(chainOnly !== (user.chain_only ?? false) ? { chain_only: chainOnly } : {}),
  };
  const save = useMutation({
    mutationFn: () => api.patchUser(user.id, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
  });
  return (
    <div className="flex flex-wrap items-end gap-4">
      <div className="w-64">
        <Field label={t("users.fieldOwner")}>
          <Select value={owner} onChange={(e) => setOwner(e.target.value)} disabled={save.isPending}>
            <option value="">{t("users.selectOwner")}</option>
            {ownerCandidates(users, user.org_id).map((o) => (
              <option key={o}>{o}</option>
            ))}
          </Select>
        </Field>
      </div>
      <div className="w-56">
        <A2aSelect value={a2a} onChange={setA2a} choices={a2aChoices} disabled={save.isPending} />
      </div>
      <div className="w-80">
        <Field label={t("users.fieldAgentDescription")}>
          <Input
            value={description}
            maxLength={1000}
            onChange={(e) => setDescription(e.target.value)}
            disabled={save.isPending}
          />
        </Field>
      </div>
      <div className="w-64">
        <Field label={t("users.fieldDelegationTeams")}>
          <Input
            value={teams}
            placeholder={t("users.delegationTeamsPlaceholder")}
            onChange={(e) => setTeams(e.target.value)}
            disabled={save.isPending}
          />
        </Field>
      </div>
      <label className="flex items-center gap-2 py-1.5 text-sm" title={t("users.chainOnlyHint")}>
        <input
          type="checkbox"
          checked={chainOnly}
          onChange={(e) => setChainOnly(e.target.checked)}
          disabled={save.isPending}
        />
        {t("users.fieldChainOnly")}
      </label>
      <Button
        size="sm"
        disabled={!owner || Object.keys(body).length === 0 || save.isPending}
        onClick={() => save.mutate()}
      >
        {t("users.ownerSave")}
      </Button>
      <button className="py-1.5 text-xs text-slate-500 hover:underline" onClick={onClose}>
        {t("users.closeBtn")}
      </button>
      {save.isError && (
        <span role="alert" className="text-xs text-danger">
          {save.error instanceof ApiError ? save.error.message : String(save.error)}
        </span>
      )}
    </div>
  );
}

// The browser's own rule for <input type="email"> (HTML Living Standard). The
// shared form turns native validation off, so it is checked here.
const EMAIL = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

/** Lower-cased local part of an email, as a suggested user id. */
function idFromEmail(email: string): string {
  return (email.split("@")[0] ?? "").trim().toLowerCase().replace(/\s+/g, "");
}

/** Create-user form: tenancy is DB-owned, people are added here. */
function CreateUser({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const t = useT();
  const [id, setId] = useState("");
  // The id follows the email's local part until the operator types one.
  const [idTouched, setIdTouched] = useState(false);
  const [email, setEmail] = useState("");
  const [org, setOrg] = useState("");
  const [type, setType] = useState<"human" | "service">("human");
  const [role, setRole] = useState("member");
  const [teams, setTeams] = useState<string[]>([]);
  const [otherTeam, setOtherTeam] = useState("");
  const [agent, setAgent] = useState(false);
  const [owner, setOwner] = useState("");
  const [a2a, setA2a] = useState("");
  const [description, setDescription] = useState("");
  const orgsQ = useQuery({ queryKey: ["orgs"], queryFn: api.orgs });
  const orgs = (orgsQ.data ?? []).map((org) => org.id);
  const chosenOrg = org || orgs[0] || "";
  const usersQ = useQuery({ queryKey: ["users"], queryFn: api.users });
  const owners = ownerCandidates(usersQ.data ?? [], chosenOrg);
  const isAgent = type === "service" && agent;
  const a2aChoices = useA2aChoices(null);
  // Teams the caller can read, as suggestions. A team the caller may add
  // members to but not read can still be named by id below: the server
  // decides, the list is only a shortcut.
  const teamsQ = useQuery({ queryKey: ["teams"], queryFn: api.teams, retry: false });
  const orgTeams = (teamsQ.data ?? []).filter((tm) => tm.org_id === chosenOrg).map((tm) => tm.id);
  const teamChoices = [...new Set([...orgTeams, ...teams])].sort();
  // Valid roles come from the access matrix — the same data the Policies page
  // renders — so a typo can no longer mint a role that unlocks nothing.
  const policiesQ = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false });
  const roles = Object.keys(policiesQ.data?.roles ?? {}).sort();
  // Anything the operator changed counts, a team ID typed but not yet added
  // included; an untouched form closes at once.
  const leave = useUnsavedGuard(
    !!(id || email || org || teams.length || otherTeam.trim() || owner || a2a || description || agent) ||
      type !== "human" ||
      role !== "member",
  );

  const errors = {
    email:
      type === "human" && !email.trim()
        ? t("users.errEmail")
        : email.trim() && !EMAIL.test(email.trim())
          ? t("users.errEmailFormat")
          : null,
    id: !id.trim() ? t("form.fieldRequired") : /\s/.test(id.trim()) ? t("users.errIdSpace") : null,
    org: !chosenOrg ? t("form.fieldRequired") : null,
    owner: isAgent && !owner ? t("form.fieldRequired") : null,
    // A team ID typed but not added would be dropped silently: add or clear it.
    otherTeam: otherTeam.trim() ? t("users.errTeamNotAdded") : null,
  };
  const [revealed, setRevealed] = useState(false);
  const valid = Object.values(errors).every((e) => !e);

  const body = () => ({
    id: id.trim(),
    org: chosenOrg,
    type,
    role,
    email: email.trim() || null,
    ...(isAgent ? { agent: true, owner } : {}),
    ...(isAgent && a2a ? { a2a_agent: a2a } : {}),
    ...(isAgent && description.trim() ? { agent_description: description.trim() } : {}),
    teams: Object.fromEntries(teams.map((tm) => [tm, null])),
  });
  const create = useMutation({ mutationFn: () => api.createUser(body()), onSuccess: onDone });
  const toggleTeam = (tm: string) =>
    setTeams((cur) => (cur.includes(tm) ? cur.filter((x) => x !== tm) : [...cur, tm]));
  const addOther = () => {
    const tm = otherTeam.trim();
    if (tm && !teams.includes(tm)) setTeams((cur) => [...cur, tm]);
    setOtherTeam("");
  };

  return (
    <Form
      valid={valid}
      onSubmit={() => create.mutate()}
      className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
      ariaLabel={t("users.createTitle")}
    >
      <FormHeader title={t("users.createTitle")} onClose={() => leave(onCancel)} pending={create.isPending} />
      <RevealOnSubmit onReveal={() => setRevealed(true)} />
      <div className="grid gap-3 p-4 md:grid-cols-3">
        <div className="text-xs font-medium text-slate-600">
          <Seg
            label={t("users.fieldType")}
            value={type}
            options={[
              { id: "human", label: t("users.typeHuman") },
              { id: "service", label: t("users.typeService") },
            ]}
            onChange={(v) => {
              setType(v);
              if (v !== "service") setAgent(false);
            }}
          />
        </div>
        <Field
          label={t("users.fieldEmail")}
          required={type === "human"}
          hint={type === "human" ? undefined : t("users.emailServiceHint")}
          error={errors.email}
        >
          <Input
            type="email"
            autoComplete="off"
            placeholder={t("users.emailPlaceholder")}
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
              if (!idTouched) setId(idFromEmail(e.target.value));
            }}
          />
        </Field>
        <Field label={t("users.fieldId")} required hint={t("users.idHint")} error={errors.id}>
          <Input
            autoComplete="off"
            placeholder={t("users.idPlaceholder")}
            value={id}
            onChange={(e) => {
              setId(e.target.value);
              setIdTouched(e.target.value !== "");
            }}
          />
        </Field>
        <Field label={t("users.fieldOrg")} required error={errors.org}>
          <Select value={chosenOrg} onChange={(e) => setOrg(e.target.value)}>
            {orgs.map((o) => (
              <option key={o}>{o}</option>
            ))}
          </Select>
        </Field>
        <Field label={t("users.fieldRole")} required hint={t("users.roleHint")}>
          {roles.length > 0 ? (
            <Select value={role} onChange={(e) => setRole(e.target.value)}>
              {roles.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </Select>
          ) : (
            // Roles unreadable (no policies:read) — keep the free-text fallback.
            <Input placeholder={t("users.rolePlaceholder")} value={role} onChange={(e) => setRole(e.target.value)} />
          )}
        </Field>
        <div className="md:col-span-3">
          <div className="mb-1 flex items-baseline gap-2 text-xs font-medium text-slate-600">
            <span id="create-user-teams">{t("users.fieldTeams")}</span>
            <Tag>{t("form.optional")}</Tag>
            {teams.length > 0 && (
              <span className="font-normal text-slate-500">{t("users.teamsChosen", { n: teams.length })}</span>
            )}
          </div>
          <div role="group" aria-labelledby="create-user-teams" className="flex max-h-40 flex-wrap gap-1.5 overflow-y-auto">
            {teamChoices.map((tm) => (
              <ToggleChip key={tm} pressed={teams.includes(tm)} onToggle={() => toggleTeam(tm)}>
                {tm}
              </ToggleChip>
            ))}
            {teamChoices.length === 0 && (
              <span className="text-xs text-slate-500">{t("users.noTeamsInOrg")}</span>
            )}
          </div>
          <div className="mt-2 flex max-w-sm items-center gap-2" data-invalid={errors.otherTeam ? "" : undefined}>
            <Input
              aria-label={t("users.otherTeam")}
              aria-invalid={revealed && errors.otherTeam ? true : undefined}
              aria-describedby={revealed && errors.otherTeam ? "create-user-other-team-error" : undefined}
              placeholder={t("users.otherTeamPlaceholder")}
              value={otherTeam}
              onChange={(e) => setOtherTeam(e.target.value)}
              onKeyDown={(e) => {
                // Enter adds the team instead of submitting the form.
                // Not while Enter only confirms an IME composition.
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  addOther();
                }
              }}
            />
            <Button
              variant="secondary"
              size="sm"
              className="shrink-0 whitespace-nowrap"
              onClick={addOther}
              disabled={!otherTeam.trim()}
            >
              {t("users.addTeamBtn")}
            </Button>
          </div>
          {revealed && errors.otherTeam && (
            <p id="create-user-other-team-error" className="mt-1 text-xs text-danger">
              {errors.otherTeam}
            </p>
          )}
        </div>
        {type === "service" && (
          <div className="grid gap-3 md:col-span-3 md:grid-cols-3">
            <label className="flex items-center gap-2 self-end py-1.5 text-sm md:col-span-3">
              <input type="checkbox" className="accent-accent" checked={agent} onChange={(e) => setAgent(e.target.checked)} />
              {t("users.agentCheckbox")}
            </label>
            {agent && (
              <Field label={t("users.fieldOwner")} required error={errors.owner}>
                <Select value={owner} onChange={(e) => setOwner(e.target.value)}>
                  <option value="">{t("users.selectOwner")}</option>
                  {owners.map((o) => (
                    <option key={o}>{o}</option>
                  ))}
                </Select>
              </Field>
            )}
            {agent && <A2aSelect value={a2a} onChange={setA2a} choices={a2aChoices} />}
            {agent && (
              <div className="md:col-span-3">
                <Field label={t("users.fieldAgentDescription")} hint={t("users.agentHint")}>
                  <Input value={description} maxLength={1000} onChange={(e) => setDescription(e.target.value)} />
                </Field>
              </div>
            )}
          </div>
        )}
        {orgsQ.isError && (
          <p role="alert" className="text-xs text-danger md:col-span-3">
            {orgsQ.error.message}
          </p>
        )}
      </div>
      <FormActions
        submitLabel={t("users.createBtn")}
        pendingLabel={t("users.creating")}
        pending={create.isPending}
        onCancel={() => leave(onCancel)}
        curl={() => [{ method: "POST", path: "/admin/api/users", body: body() }]}
        error={create.isError ? (create.error instanceof ApiError ? create.error.message : String(create.error)) : null}
      />
    </Form>
  );
}

// Quick filters over the list. "local" includes users once seeded from YAML:
// they are DB-managed since, exactly like a user created here.
const IDP_SOURCES = ["sso", "scim"];
const QUICK_FILTERS = {
  all: () => true,
  human: (u: User) => u.type === "human",
  service: (u: User) => u.type === "service",
  agents: (u: User) => !!u.agent,
  idp: (u: User) => IDP_SOURCES.includes(u.source),
  local: (u: User) => !IDP_SOURCES.includes(u.source),
  disabled: (u: User) => u.disabled,
} as const;
type QuickFilter = keyof typeof QUICK_FILTERS;

export function Users() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  // Invites set a password: none while access.login.password is off.
  const setup = useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus });
  const passwordLogin = setup.data?.password_login ?? true;
  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [view, setView] = useQuickFilter(QUICK_FILTERS);
  const allUsers = users.data ?? [];
  const q = filter.toLowerCase();
  const matching = allUsers.filter(
    (u) =>
      u.id.toLowerCase().includes(q) ||
      (u.email ?? "").toLowerCase().includes(q) ||
      u.teams.some((team) => team.toLowerCase().includes(q)),
  );
  const shown = matching.filter(QUICK_FILTERS[view]);
  const count = (key: QuickFilter) => allUsers.filter(QUICK_FILTERS[key]).length;

  // users:write at team scope = membership management (team_admin);
  // tenancy:write = full user lifecycle (admin / master).
  const writeReach = session.data?.permission_reach?.["users:write"];
  const canWrite = !!writeReach && (writeReach.everything || writeReach.teams.length > 0);
  const canLifecycle = "tenancy:write" in (session.data?.permissions ?? {});
  const canDisable = !!writeReach?.everything;
  const canAct = canWrite || canLifecycle;
  const [showCreate, setShowCreate] = useState(false);
  const noUsers = users.isSuccess && allUsers.length === 0;
  const addUser = canLifecycle && !showCreate && (
    <Button size="sm" onClick={() => setShowCreate(true)}>
      {t("users.newUserBtn")}
    </Button>
  );
  // Which user's team-membership editor row is open, and the last mutation
  // error — rendered inline next to the header instead of a browser alert().
  const [editingTeams, setEditingTeams] = useState<string | null>(null);
  // Which user's invite panel is open.
  const [inviting, setInviting] = useState<string | null>(null);
  // Which user's tool-policy editor row is open.
  const [editingToolPolicy, setEditingToolPolicy] = useState<string | null>(null);
  // Which agent's owner editor row is open.
  const [editingOwner, setEditingOwner] = useState<string | null>(null);
  const { defaultName: toolPolicyDefault } = useToolPolicyNames();
  const [actionError, setActionError] = useState<string | null>(null);
  const membership = useMutation({
    mutationFn: (
      { id, team, role, add }: { id: string; team: string; role: string | null; add: boolean },
    ) => (add ? api.addMembership(id, team, role) : api.removeMembership(id, team)),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["keys"] });
      qc.invalidateQueries({ queryKey: ["session"] });
      qc.invalidateQueries({ queryKey: ["membership-options"] });
      qc.invalidateQueries({ queryKey: ["key-options"] });
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });
  const deleteUser = useMutation({
    mutationFn: (id: string) => api.deleteUser(id, true),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["keys"] });
    },
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });
  const selfId = session.data?.user_id ?? null;
  const setDisabled = useMutation({
    mutationFn: ({ id, disabled }: { id: string; disabled: boolean }) =>
      disabled ? api.disableUser(id) : api.enableUser(id),
    onMutate: () => setActionError(null),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
    onError: (e) => setActionError(e instanceof ApiError ? e.message : String(e)),
  });

  return (
    <>
      {users.isSuccess && allUsers.length > 0 && (
        <div className="mb-4 grid gap-4 sm:grid-cols-3">
          <Kpi label={t("users.kpi.total")} value={String(allUsers.length)} />
          <Kpi
            label={t("users.kpi.provisioning")}
            value={t("users.kpi.provisioningValue", { idp: count("idp"), local: count("local") })}
          />
          <Kpi
            label={t("users.kpi.types")}
            value={t("users.kpi.typesValue", { human: count("human"), service: count("service") })}
          />
        </div>
      )}
      <Card>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-semibold">{t("users.title")}</h2>
            {users.isSuccess && (
              <span className="text-xs text-slate-500">
                {t("table.count", { shown: shown.length, total: allUsers.length })}
              </span>
            )}
            {actionError && <span className="text-xs text-danger">{actionError}</span>}
          </div>
          <div className="flex items-center gap-2">
            {!noUsers && addUser}
            <div className="w-56">
              <Input
                placeholder={t("users.filterPlaceholder")}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
          </div>
        </div>
        <QuickFilters
          label={t("users.quickFilter")}
          filters={QUICK_FILTERS}
          rows={matching}
          value={view}
          onChange={setView}
          labelFor={(key, n) => t(`users.quick.${key}`, { n })}
        />
        {showCreate && (
          <CreateUser
            onCancel={() => setShowCreate(false)}
            onDone={() => {
              setShowCreate(false);
              qc.invalidateQueries({ queryKey: ["users"] });
            }}
          />
        )}
        <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <THead>
            <Th>{t("users.th.id")}</Th>
            <Th>{t("users.th.email")}</Th>
            <Th>{t("users.th.type")}</Th>
            <Th>{t("users.th.role")}</Th>
            <Th>{t("users.th.source")}</Th>
            <Th>{t("users.th.org")}</Th>
            <Th>{t("users.th.teams")}</Th>
            <Th>{t("users.th.status")}</Th>
            {canAct && <Th />}
          </THead>
          <tbody>
            {shown.map((u) => (
              <Fragment key={u.id}>
              <tr className={rowCls}>
                <td className="py-1.5 font-mono text-xs">{u.id}</td>
                <td className="py-1.5">
                  {u.email ?? (
                    <span className="whitespace-nowrap text-slate-400">
                      {u.type === "service" ? t("users.noEmailService") : "—"}
                    </span>
                  )}
                </td>
                <td className="py-1.5">
                  {u.type}
                  {u.agent && (
                    <>
                      {" "}
                      <Tag color="accent">{t("users.agentTag")}</Tag>
                      <div className="text-xs text-slate-500">
                        {u.owner ? t("users.ownerLabel", { owner: u.owner }) : t("users.ownerHidden")}
                      </div>
                      {u.a2a_agent && (
                        <div className="text-xs text-slate-500">{t("users.a2aLabel", { agent: u.a2a_agent })}</div>
                      )}
                      {u.chain_only && <div className="text-xs text-slate-500">{t("users.chainOnlyLabel")}</div>}
                      {(u.delegation_teams ?? []).length > 0 && (
                        <div className="text-xs text-slate-500">
                          {t("users.delegationLabel", { teams: u.delegation_teams.join(", ") })}
                        </div>
                      )}
                      {u.agent_description && (
                        <div className="max-w-xs truncate text-xs text-slate-500" title={u.agent_description}>
                          {u.agent_description}
                        </div>
                      )}
                    </>
                  )}
                </td>
                <td className="py-1.5">{u.role}</td>
                <td className="py-1.5">
                  {/* sso/scim = managed by the IdP (marked); local is
                      DB-authored (UI/API or the one-time tenancy seed). */}
                  <Tag color={IDP_SOURCES.includes(u.source) ? "accent" : "neutral"}>{u.source || "local"}</Tag>
                </td>
                <td className="py-1.5">{u.org_id}</td>
                <td className="py-1.5 text-slate-500">
                  {/* A team the user holds a different role in is annotated, so
                      the base role in the column left of this is never read as
                      the whole story. */}
                  {u.teams.length === 0 ? (
                    "—"
                  ) : (
                    <span className="flex flex-wrap gap-1">
                      {u.teams.map((team) => (
                        <span
                          key={team}
                          className="whitespace-nowrap rounded-full border border-line-soft px-2 py-0.5 text-xs text-slate-700"
                        >
                          {team}
                          {u.team_roles?.[team] && (
                            <span className="text-accent"> ({u.team_roles[team]})</span>
                          )}
                        </span>
                      ))}
                    </span>
                  )}
                </td>
                <td className="py-1.5">
                  {u.disabled ? (
                    <span className="rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-700">
                      {t("users.disabled")}
                    </span>
                  ) : (
                    <span className="rounded-full bg-green-100 px-2 py-0.5 text-xs font-medium text-green-800">
                      {t("common.active")}
                    </span>
                  )}
                </td>
                {canAct && (
                  <td className="py-1.5 text-right">
                    <div className="flex justify-end gap-2 whitespace-nowrap">
                      {/* Membership edits: local users only — IdP rows are synced
                          from AD/Okta and would be clobbered at the next sync. */}
                      {canWrite && !["sso", "scim"].includes(u.source) && (
                        <button
                          className="text-xs text-accent hover:underline"
                          title={t("users.teamsBtnTitle")}
                          onClick={() => setEditingTeams(editingTeams === u.id ? null : u.id)}
                        >
                          {t("users.teamsBtn")}
                        </button>
                      )}
                      {/* The personal tool-access attachment: team-wide
                          users:write with reach over the user (the backend
                          checks per target; own-scoped callers are refused). */}
                      {canWrite && (
                        <button
                          className="text-xs text-accent hover:underline"
                          title={t("users.toolPolicyBtnTitle")}
                          onClick={() =>
                            setEditingToolPolicy(editingToolPolicy === u.id ? null : u.id)
                          }
                        >
                          {t("users.toolPolicyBtn")}
                        </button>
                      )}
                      {canLifecycle && u.agent && (
                        <button
                          className="text-xs text-accent hover:underline"
                          title={t("users.ownerBtnTitle")}
                          onClick={() => setEditingOwner(editingOwner === u.id ? null : u.id)}
                        >
                          {t("users.ownerBtn")}
                        </button>
                      )}
                      {/* Invites set a local password: local, enabled humans only. */}
                      {canLifecycle && passwordLogin && u.type === "human" && !["sso", "scim"].includes(u.source) && !u.disabled && (
                        <button
                          className="text-xs text-accent hover:underline"
                          title={t("users.inviteBtnTitle")}
                          onClick={() => setInviting(inviting === u.id ? null : u.id)}
                        >
                          {t("users.inviteBtn")}
                        </button>
                      )}
                      {/* No self-disable (the backend rejects it with 400 anyway). */}
                      {canDisable && u.id !== selfId && (
                        <button
                          className="text-xs text-danger hover:underline disabled:opacity-50"
                          disabled={setDisabled.isPending}
                          title={u.disabled ? t("users.enableTitle") : t("users.disableTitle")}
                          onClick={async () => {
                            const msg = u.disabled
                              ? t("users.enableConfirm", { id: u.id })
                              : t("users.disableConfirm", { id: u.id });
                            if ((await confirm({ title: msg, confirmLabel: u.disabled ? t("confirm.enable") : t("confirm.disable"), danger: !u.disabled })))
                              setDisabled.mutate({ id: u.id, disabled: !u.disabled });
                          }}
                        >
                          {u.disabled ? t("users.enableBtn") : t("users.disableBtn")}
                        </button>
                      )}
                      {canLifecycle && u.id !== selfId && u.disabled && (
                        <button
                          className="text-xs text-danger hover:underline"
                          disabled={deleteUser.isPending}
                          title={t("users.deleteTitle")}
                          onClick={async () => {
                            if ((await confirm({ title: t("users.deleteConfirm", { id: u.id }), confirmLabel: t("confirm.delete"), danger: true })))
                              deleteUser.mutate(u.id);
                          }}
                        >
                          {t("users.deleteBtn")}
                        </button>
                      )}
                    </div>
                  </td>
                )}
              </tr>
              {inviting === u.id && (
                <tr className={rowStaticCls + " bg-slate-50"}>
                  <td colSpan={canAct ? 9 : 8} className="px-2 py-3">
                    <InvitePanel user={u} onClose={() => setInviting(null)} />
                  </td>
                </tr>
              )}
              {editingOwner === u.id && (
                <tr className={rowStaticCls + " bg-slate-50"}>
                  <td colSpan={canAct ? 9 : 8} className="px-2 py-3">
                    <AgentEditor user={u} users={users.data ?? []} onClose={() => setEditingOwner(null)} />
                  </td>
                </tr>
              )}
              {editingTeams === u.id && (
                <tr className={rowStaticCls + " bg-slate-50"}>
                  <td colSpan={canAct ? 9 : 8} className="px-2 py-3">
                    <TeamMembershipEditor
                      user={u}
                      pending={membership.isPending}
                      onAdd={(team, role) => membership.mutate({ id: u.id, team, role, add: true })}
                      onRemove={(team) => membership.mutate({ id: u.id, team, role: null, add: false })}
                      onClose={() => setEditingTeams(null)}
                    />
                  </td>
                </tr>
              )}
              {editingToolPolicy === u.id && (
                <tr className={rowStaticCls + " bg-slate-50"}>
                  <td colSpan={canAct ? 9 : 8} className="px-2 py-3">
                    <div className="max-w-sm">
                      <ToolPolicySelect
                        scope="users"
                        id={u.id}
                        value={u.tool_policy}
                        canWrite={canWrite}
                        inherited={toolPolicyDefault}
                      />
                    </div>
                    <button
                      className="mt-2 py-1.5 text-xs text-slate-500 hover:underline"
                      onClick={() => setEditingToolPolicy(null)}
                    >
                      {t("users.closeBtn")}
                    </button>
                  </td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
        </div>
        {users.isError && <p role="alert" className="text-sm text-danger">{users.error.message}</p>}
        {!users.isError && shown.length === 0 &&
          (users.isLoading ? (
            <p className="text-sm text-slate-500">{t("common.loading")}</p>
          ) : noUsers ? (
            <Empty title={t("users.none")} hint={t("users.noneHint")} action={addUser} />
          ) : (
            <Empty title={t("users.noMatch")} />
          ))}
      </Card>
    </>
  );
}
