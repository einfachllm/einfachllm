// The versioned-policy workflow, once, for every policy kind in one list:
// rate limits, budgets, tool access and the response cache.
//
// Every kind is the same record with a different body: a named policy, one
// active version, one mutable draft, entities attaching it by name, and the
// same draft → activate → deactivate → rollback lifecycle. Only the body
// editor, the dims cell and the diff rows genuinely differ, so those come
// from each kind's spec (`PolicyKindSpec`); everything else (the one table,
// the type filter, creation with a kind choice, selection, the re-seed that
// keeps an editor in progress across background refetches, request state,
// the version list) is shared.
import { useEffect, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { DeletePolicyButton } from "./DeletePolicyButton";
import { Button, Card, Empty, Field, Input, rowCls, Select, Th, THead } from "./ui";
import { Form, FormActions, FormHeader } from "./form";
import type { PolicyAttachment, PolicyImpact } from "../api";
import { caseTwin } from "../lib/policyNames";
import { useT, type MessageKey } from "../lib/i18n";

/** One stored version; both kinds satisfy this shape. */
export interface PanelVersion<TBody> {
  version: number;
  status: string;
  body: TBody;
  hash: string;
  created_at: string;
  activated_at: string | null;
}

/** One row of the list: the active version's values and its attachments. The
 * version records are absent (`undefined`) for a team-scoped reader — that is
 * how the editor knows the per-policy reads would be refused. */
export interface PanelRow<TBody> {
  id: string;
  name: string;
  description: string | null;
  attachments: PolicyAttachment[];
  active?: PanelVersion<TBody> | null;
  draft?: PanelVersion<TBody> | null;
}

/** One policy with its history, as the per-policy read returns it. Both
 * kinds' record types satisfy this shape. */
interface PanelRecord<TBody> {
  id: string;
  name: string;
  description: string | null;
  created_by: string;
  active: PanelVersion<TBody> | null;
  draft: PanelVersion<TBody> | null;
}

export interface PanelDetail<TBody> {
  policy: PanelRecord<TBody>;
  versions: PanelVersion<TBody>[];
}

/** The kind-specific requests the panel drives. */
export interface PanelOps<TBody> {
  fetchDetail: (id: string) => Promise<PanelDetail<TBody>>;
  create: (
    name: string,
    description: string | null,
    body: TBody,
  ) => Promise<{ id: string; warnings?: string[] }>;
  saveDraft: (id: string, body: TBody) => Promise<unknown>;
  /** Without a version: activate the draft. With one: roll back to it. */
  activate: (id: string, version?: number) => Promise<unknown>;
  deactivate: (id: string) => Promise<unknown>;
  impact: (id: string) => Promise<PolicyImpact>;
}

export function StatusBadge({ status }: { status: string }) {
  const t = useT();
  const cls =
    status === "active"
      ? "bg-accent-100 text-accent-700"
      : status === "draft"
        ? "bg-amber-100 text-amber-700"
        : "bg-slate-100 text-slate-600";
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${cls}`}>
      {t(`policies.status.${status}` as MessageKey)}
    </span>
  );
}

/** A version timestamp in the viewer's locale; the raw value if unparsable. */
export function formatTs(raw: string): string {
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString();
}

/** The usage preview: which entities name the policy, what they enforce
 * besides it, and their traffic over the last minute. */
export function ImpactPanel({ impact }: { impact: PolicyImpact }) {
  const t = useT();
  return (
    <div className="mt-3 rounded border border-line">
      <p className="border-b border-line-soft px-2 py-1 text-xs text-slate-500">
        {t("policies.impactTitle")}
        {impact.default_for.length > 0 &&
          ` · ${t("policies.defaultFor", {
            scopes: impact.default_for
              .map((scope) => t(`policies.defaults.${scope}` as MessageKey))
              .join(", "),
          })}`}
        {impact.keys_total > 0 && ` · ${t("policies.keysTotal", { n: impact.keys_total })}`}
      </p>
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
          <tr>
            <th className="px-2 py-1 font-normal">{t("policies.attachScope")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.attachId")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.impactCurrent")}</th>
            <th className="px-2 py-1 font-normal">{t("policies.impactLastMinute")}</th>
          </tr>
        </thead>
        <tbody>
          {impact.attachments.map((row, i) => (
            <tr key={`${row.scope}:${row.id}:${i}`} className="border-t border-line-soft">
              <td className="px-2 py-1">{t(`policies.scope.${row.scope}` as MessageKey)}</td>
              <td className="px-2 py-1 font-mono">{row.id}</td>
              <td className="px-2 py-1 text-slate-500">
                {Object.entries(row.current)
                  .filter(([, value]) => value != null)
                  .map(([key, value]) => `${key}: ${value}`)
                  .join(" · ") || "—"}
              </td>
              <td className="px-2 py-1 tabular-nums">{row.requests_last_minute ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Warn when a new name differs from an existing one only in letter case:
 * legal (names are case-sensitive) but almost always a mistake. */
function CaseTwinWarning({ name, names }: { name: string; names: readonly string[] }) {
  const t = useT();
  const twin = caseTwin(name, names);
  if (!twin) return null;
  return (
    <p className="text-xs text-amber-700" role="note">
      {t("policies.caseTwin", { name: twin })}
    </p>
  );
}

/** The page an attachment scope links to, or null when it has none (a key,
 * member, alias, MCP server or A2A agent has no detail page of its own yet).
 * Shared with the policy detail page. */
export function attachmentHref(scope: string, id: string): string | null {
  switch (scope) {
    case "team":
      return `/teams/${encodeURIComponent(id)}`;
    case "org":
      return `/orgs/${encodeURIComponent(id)}`;
    case "model":
      return `/models/${encodeURIComponent(id)}`;
    case "provider":
      return `/providers/${encodeURIComponent(id)}`;
    default:
      return null;
  }
}

/** A badge per entity that names the policy. Scopes with a detail page link
 * there, so "attached to" answers where the policy is actually in effect. */
export function AttachmentBadge({ scope, id }: { scope: string; id: string }) {
  const href = attachmentHref(scope, id);
  const inner = (
    <>
      <span className="text-slate-400">{scope}:</span>{" "}
      <span className="font-medium">{id}</span>
    </>
  );
  return href ? (
    <Link
      to={href}
      className="rounded bg-slate-100 px-2 py-0.5 text-xs hover:bg-slate-200 hover:underline"
    >
      {inner}
    </Link>
  ) : (
    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs">{inner}</span>
  );
}

/** One policy kind in the shared list: its rows, its requests and the three
 * things that genuinely differ between kinds (body editor, dims cell, diff
 * rows). Typed per kind where it is defined; `kindSpec` erases the body type
 * so kinds with different bodies can share one list. */
export interface PolicyKindSpec<TBody, TRow extends PanelRow<TBody>> {
  /** The wire kind: "rate" | "budget" | "tool_access" | "cache". */
  kind: string;
  /** Already-translated name of the kind, for the type column and filter. */
  label: string;
  rows: TRow[];
  ops: PanelOps<TBody>;
  /** The rules cell for one row. Takes the whole row: the row-level values
   * are what a team-scoped reader gets (the version records are omitted for
   * them), so the cell must not read `active`. */
  dims: (row: TRow) => ReactNode;
  /** The same cell for one version body: the draft line under a row. */
  bodyDims: (body: TBody) => ReactNode;
  /** Extra badges after a row's status (e.g. "member default"). */
  badges?: (row: TRow) => ReactNode;
  emptyBody: () => TBody;
  renderEditor: (body: TBody, onChange: (body: TBody) => void, disabled: boolean) => ReactNode;
  renderDiff: (active: TBody | undefined, draft: TBody | undefined) => ReactNode;
  /** Tool-access bodies warn about patterns that match nothing yet. */
  renderWarnings?: (warnings: string[]) => ReactNode;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyKindSpec = PolicyKindSpec<any, any>;

/** Erase a kind's body type once its spec has been checked against it. */
export function kindSpec<TBody, TRow extends PanelRow<TBody>>(
  spec: PolicyKindSpec<TBody, TRow>,
): AnyKindSpec {
  return spec as AnyKindSpec;
}

/** Every versioned policy, whatever its kind, in one list with one editor.
 * `filter` is a kind or "" (all); `canManage` is false for a narrow reader,
 * whose per-policy reads are all-scope only, so the editor stays closed. */
export function VersionedPolicyPanel({
  kinds,
  filter,
  onFilter,
  canManage,
  canWrite,
  intro,
}: {
  kinds: AnyKindSpec[];
  filter: string;
  onFilter: (kind: string) => void;
  canManage: boolean;
  canWrite: boolean;
  intro: ReactNode;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [selected, setSelected] = useState<{ kind: string; id: string } | null>(null);
  const selectedSpec = kinds.find((k) => k.kind === selected?.kind) ?? null;
  const detail = useQuery({
    queryKey: ["policy", selected?.id ?? null],
    queryFn: () => (selectedSpec as AnyKindSpec).ops.fetchDetail(selected?.id as string),
    enabled: !!selected && !!selectedSpec && canManage,
  });
  const [body, setBody] = useState<unknown>(null);
  const [impact, setImpact] = useState<PolicyImpact | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newKind, setNewKind] = useState<string>(filter || kinds[0]?.kind || "");
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const newSpec = kinds.find((k) => k.kind === newKind) ?? kinds[0];
  const [newBody, setNewBody] = useState<unknown>(() => newSpec?.emptyBody());

  const names = kinds.flatMap((k) => k.rows.map((row: PanelRow<unknown>) => row.name));
  const draftKey = detail.data?.policy.draft
    ? `${detail.data.policy.draft.version}:${detail.data.policy.draft.hash}`
    : "";
  const activeKey = detail.data?.policy.active ? `${detail.data.policy.active.version}` : "";
  useEffect(() => {
    const data = detail.data;
    if (!data || !selectedSpec) return;
    const source = data.policy.draft ?? data.policy.active;
    setBody(source ? { ...source.body } : selectedSpec.emptyBody());
    setImpact(null);
    setError(null);
    setWarnings([]);
    // Re-seed when the selected policy, its loaded record or its draft
    // identity changes, not on every background refetch (that would discard
    // an editor in progress). The loaded id matters for a policy with no
    // version at all: its draft and active keys never change.
  }, [selected?.id, detail.data?.policy.id, draftKey, activeKey]);

  const run = async (action: () => Promise<{ warnings?: string[] } | unknown>) => {
    setBusy(true);
    setError(null);
    try {
      const out = await action();
      setWarnings((out as { warnings?: string[] })?.warnings ?? []);
      await qc.invalidateQueries({ queryKey: ["policies"] });
      if (selected) await qc.invalidateQueries({ queryKey: ["policy", selected.id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const chooseNewKind = (kind: string) => {
    const spec = kinds.find((k) => k.kind === kind);
    if (!spec) return;
    setNewKind(kind);
    setNewBody(spec.emptyBody());
  };

  const submitCreate = () =>
    run(async () => {
      if (!newName.trim()) {
        setError(t("policies.nameRequired"));
        return;
      }
      const created = await newSpec.ops.create(
        newName.trim(),
        newDescription.trim() || null,
        newBody,
      );
      setCreating(false);
      setNewName("");
      setNewDescription("");
      setNewBody(newSpec.emptyBody());
      setSelected({ kind: newSpec.kind, id: created.id });
      return created;
    });

  const shown = kinds
    .filter((k) => filter === "" || k.kind === filter)
    .flatMap((spec) => spec.rows.map((row: PanelRow<unknown>) => ({ spec, row })));
  const policy = detail.data?.policy;
  const versions = detail.data?.versions ?? [];
  // From the selected policy's own kind, not the filtered list: the editor
  // stays open when the filter changes to another kind.
  const attachmentCount = (id: string) =>
    (selectedSpec?.rows as PanelRow<unknown>[] | undefined)?.find((row) => row.id === id)
      ?.attachments.length ?? 0;
  const isSelected = (kind: string, id: string) =>
    selected?.kind === kind && selected.id === id;

  const newPolicy = canWrite && (
    <Button
      type="button"
      onClick={() => {
        if (!creating && filter) chooseNewKind(filter);
        setCreating((v) => !v);
      }}
    >
      {creating ? t("policies.cancel") : t("policies.newPolicy")}
    </Button>
  );

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="max-w-3xl text-xs text-slate-500">{intro}</div>
        {(creating || shown.length > 0) && newPolicy}
      </div>
      {creating && newSpec && (
        <Form
          valid={!!newName.trim()}
          onSubmit={() => void submitCreate()}
          className="mb-4 max-w-4xl overflow-x-clip rounded-md border border-line bg-white"
          ariaLabel={t("policies.newPolicy")}
        >
          <FormHeader
            title={t("policies.newPolicy")}
            onClose={() => setCreating(false)}
            pending={busy}
          />
          <div className="space-y-3 p-4">
            <div className="grid gap-3 md:grid-cols-3">
              <Field label={t("policies.kindLabel")} required>
                <Select
                  value={newSpec.kind}
                  onChange={(e) => chooseNewKind(e.target.value)}
                >
                  {kinds.map((k) => (
                    <option key={k.kind} value={k.kind}>
                      {k.label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field
                label={t("policies.name")}
                required
                error={!newName.trim() ? t("policies.nameRequired") : null}
              >
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
              </Field>
              <Field label={t("policies.description")}>
                <Input
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                />
              </Field>
            </div>
            <CaseTwinWarning name={newName} names={names} />
            {newSpec.renderEditor(newBody, setNewBody, busy)}
          </div>
          <FormActions
            submitLabel={t("policies.create")}
            pending={busy || !canWrite}
            onCancel={() => setCreating(false)}
            error={error && !selected ? error : null}
          />
        </Form>
      )}

      <div className="mb-3 flex items-center gap-2">
        <label className="text-xs text-slate-500" htmlFor="policy-kind-filter">
          {t("policies.kindLabel")}
        </label>
        <div className="w-56">
          <Select id="policy-kind-filter" value={filter} onChange={(e) => onFilter(e.target.value)}>
            <option value="">{t("policies.allKinds")}</option>
            {kinds.map((k) => (
              <option key={k.kind} value={k.kind}>
                {k.label} ({k.rows.length})
              </option>
            ))}
          </Select>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1.2fr)]">
        <div className="min-w-0">
          {shown.length === 0 ? (
            <Empty title={t("policies.noPolicies")} hint={t("policies.noPoliciesHint")} action={!creating && newPolicy} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("policies.th.policy")}</Th>
                  <Th>{t("policies.th.kind")}</Th>
                  <Th>{t("policies.th.rules")}</Th>
                  <Th>{t("policies.th.attachedTo")}</Th>
                </THead>
                <tbody>
                  {shown.map(({ spec, row }) => (
                    <tr
                      key={`${spec.kind}:${row.id}`}
                      className={
                        rowCls +
                        " align-top" +
                        (canManage ? " cursor-pointer" : "") +
                        (isSelected(spec.kind, row.id) ? " bg-accent-100 hover:bg-accent-100" : "")
                      }
                      aria-selected={isSelected(spec.kind, row.id)}
                      data-kind={spec.kind}
                      onClick={() => canManage && setSelected({ kind: spec.kind, id: row.id })}
                    >
                      <td className="py-2">
                        <div
                          className={
                            "font-mono text-xs " +
                            (isSelected(spec.kind, row.id) ? "font-semibold" : "")
                          }
                        >
                          {/* The name opens the policy's own page (definition,
                              versions, attachments, impact); clicking it must
                              not also select the editor row. */}
                          <Link
                            to={`/policies/${encodeURIComponent(row.id)}`}
                            className="hover:underline"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {row.name}
                          </Link>
                        </div>
                        {row.description && (
                          <div className="text-xs text-slate-500">{row.description}</div>
                        )}
                        <div className="mt-1 flex flex-wrap gap-1">
                          {row.active === undefined ? null : row.active ? (
                            <StatusBadge status="active" />
                          ) : (
                            <StatusBadge status="inactive" />
                          )}
                          {row.draft ? <StatusBadge status="draft" /> : null}
                          {spec.badges?.(row)}
                        </div>
                      </td>
                      <td className="py-2">
                        <span className="whitespace-nowrap rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                          {spec.label}
                        </span>
                      </td>
                      <td className="py-2">
                        {row.active !== undefined && !row.active ? (
                          <span className="whitespace-nowrap text-xs text-slate-400">
                            {t("policies.enforcesNothing")}
                          </span>
                        ) : (
                          spec.dims(row)
                        )}
                        {row.draft && (
                          <div className="mt-1 text-xs text-amber-700">
                            {t("policies.draftValues")} {spec.bodyDims(row.draft.body)}
                          </div>
                        )}
                      </td>
                      <td className="py-2">
                        {row.attachments.length === 0 ? (
                          <span className="text-xs text-slate-400">{t("policies.unused")}</span>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            {row.active === null && (
                              <p className="w-full text-xs text-amber-700" role="note">
                                {t("policies.inertWarning")}
                              </p>
                            )}
                            {row.attachments.map((a) => (
                              <AttachmentBadge key={`${a.scope}:${a.id}`} scope={a.scope} id={a.id} />
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {canManage && (
          <div className="min-w-0">
            {!selected || !selectedSpec ? (
              <div className="rounded border border-dashed border-line px-4 py-10 text-center">
                <p className="text-sm font-medium">{t("policies.selectPolicy")}</p>
                <p className="mt-1 text-xs text-slate-500">{t("policies.selectPolicyHint")}</p>
              </div>
            ) : detail.isError ? (
              <p className="text-sm text-danger">{(detail.error as Error).message}</p>
            ) : !policy || body == null ? (
              <p className="text-sm text-slate-500">{t("common.loading")}</p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold">{policy.name}</h3>
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                    {selectedSpec.label}
                  </span>
                  {policy.active ? <StatusBadge status="active" /> : null}
                  {policy.draft ? <StatusBadge status="draft" /> : null}
                  <span className="text-xs text-slate-500">
                    {t("policies.createdBy")} {policy.created_by}
                  </span>
                </div>
                <p className="text-xs text-slate-500">{t("policies.editorHint")}</p>
                {selectedSpec.renderEditor(body, setBody, busy || !canWrite)}
                <div className="flex flex-wrap gap-2">
                  {canWrite && (
                    <>
                      <Button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void run(() => selectedSpec.ops.saveDraft(selected.id, body))
                        }
                      >
                        {t("policies.saveDraft")}
                      </Button>
                      <Button
                        type="button"
                        disabled={busy || !policy.draft}
                        title={policy.draft ? undefined : t("policies.activateNeedsDraft")}
                        onClick={() => void run(() => selectedSpec.ops.activate(selected.id))}
                      >
                        {t("policies.activate")}
                      </Button>
                      <Button
                        type="button"
                        disabled={busy || !policy.active}
                        title={policy.active ? undefined : t("policies.deactivateNeedsActive")}
                        onClick={() => void run(() => selectedSpec.ops.deactivate(selected.id))}
                      >
                        {t("policies.deactivate")}
                      </Button>
                      <DeletePolicyButton
                        id={policy.id}
                        name={policy.name}
                        inUse={attachmentCount(policy.id) > 0}
                        disabled={busy}
                        onDeleted={() => setSelected(null)}
                      />
                    </>
                  )}
                  <Button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void run(async () => {
                        const data = await selectedSpec.ops.impact(policy.id);
                        setImpact(data);
                        return data;
                      })
                    }
                  >
                    {t("policies.impact")}
                  </Button>
                </div>
                {error && <p className="text-sm text-danger">{error}</p>}
                {warnings.length > 0 && selectedSpec.renderWarnings?.(warnings)}
                {impact && <ImpactPanel impact={impact} />}
                {selectedSpec.renderDiff(policy.active?.body, policy.draft?.body)}
                {versions.length > 0 && (
                  <div>
                    <p className="mb-1 text-xs font-medium text-slate-500">
                      {t("policies.versions")}
                    </p>
                    <table className="w-full text-xs">
                      <tbody>
                        {[...versions].reverse().map((v) => (
                          <tr key={v.version} className="border-t border-line-soft">
                            <td className="py-1 pr-2 tabular-nums">v{v.version}</td>
                            <td className="py-1 pr-2">
                              <StatusBadge status={v.status} />
                            </td>
                            <td className="py-1 pr-2 text-slate-500">
                              {formatTs(v.activated_at ?? v.created_at)}
                            </td>
                            <td className="py-1 text-right">
                              {canWrite && v.status !== "active" && (
                                <button
                                  type="button"
                                  className="text-xs text-slate-600 underline"
                                  disabled={busy}
                                  onClick={() =>
                                    void run(() => selectedSpec.ops.activate(selected.id, v.version))
                                  }
                                >
                                  {t("policies.activateVersion")}
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}
