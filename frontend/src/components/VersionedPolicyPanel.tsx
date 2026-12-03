// The versioned-policy workflow, once — shared by the rate-limit tab and the
// tool-access tab.
//
// Both kinds are the same record with a different body: a named policy, one
// active version, one mutable draft, entities attaching it by name, and the
// same draft → activate → deactivate → rollback lifecycle. Before this
// component existed the two tabs were two ~340-line copies of that lifecycle
// that had to be edited in lockstep. Only the body editor, the dims cell and
// the diff rows genuinely differ, so those are render slots here; everything
// else (selection, the re-seed that keeps an editor in progress across
// background refetches, request state, the version list) is shared.
//
// The caller passes its kind's requests in `ops`, so this module holds no
// state of its own and either tab can mount independently.
import { useEffect, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { DeletePolicyButton } from "./DeletePolicyButton";
import { Button, Card, Input, rowCls, Th, THead } from "./ui";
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
export interface PanelRecord<TBody> {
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
  /** Every policy name across all kinds, for the case-twin warning. */
  names: () => readonly string[];
}

export function StatusBadge({ status }: { status: string }) {
  const t = useT();
  const cls =
    status === "active"
      ? "bg-emerald-100 text-emerald-700"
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

export function VersionedPolicyPanel<TBody, TRow extends PanelRow<TBody>>({
  rows,
  ops,
  canManage,
  canWrite,
  emptyText,
  dimsHeader,
  intro,
  dims,
  bodyDims,
  emptyBody,
  renderEditor,
  renderDiff,
  renderWarnings,
}: {
  rows: TRow[];
  ops: PanelOps<TBody>;
  /** False for a narrow reader: version records and the per-policy reads are
   * all-scope only, so the editor stays closed. */
  canManage: boolean;
  canWrite: boolean;
  /** Already-translated "no policies yet" line. */
  emptyText: string;
  /** Already-translated header of the dims column ("limits" / "rules"). */
  dimsHeader: string;
  intro: ReactNode;
  /** The dims cell for one policy row. Takes the whole row: the row-level
   * values are what a team-scoped reader gets (the version records are
   * omitted for them), so the cell must not read `active`. */
  dims: (row: TRow) => ReactNode;
  /** The same cell for one version body: the draft line under a row. The
   * row-level values above are always the active version's, so the draft
   * must be rendered from its own body. */
  bodyDims: (body: TBody) => ReactNode;
  emptyBody: () => TBody;
  renderEditor: (body: TBody, onChange: (body: TBody) => void, disabled: boolean) => ReactNode;
  renderDiff: (active: TBody | undefined, draft: TBody | undefined) => ReactNode;
  /** Tool-access bodies warn about patterns that match nothing yet; rate
   * bodies never carry warnings. */
  renderWarnings?: (warnings: string[]) => ReactNode;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [selected, setSelected] = useState<string | null>(null);
  const detail = useQuery({
    queryKey: ["policy", selected],
    queryFn: () => ops.fetchDetail(selected as string),
    enabled: !!selected && canManage,
  });
  const [body, setBody] = useState<TBody>(emptyBody);
  const [impact, setImpact] = useState<PolicyImpact | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newBody, setNewBody] = useState<TBody>(emptyBody);

  const draftKey = detail.data?.policy.draft
    ? `${detail.data.policy.draft.version}:${detail.data.policy.draft.hash}`
    : "";
  const activeKey = detail.data?.policy.active ? `${detail.data.policy.active.version}` : "";
  useEffect(() => {
    const data = detail.data;
    if (!data) return;
    const source = data.policy.draft ?? data.policy.active;
    setBody(source ? { ...source.body } : emptyBody());
    setImpact(null);
    setError(null);
    setWarnings([]);
    // Re-seed when the selected policy or its draft identity changes, not on
    // every background refetch (that would discard an editor in progress).
  }, [selected, draftKey, activeKey]);

  const run = async (action: () => Promise<{ warnings?: string[] } | unknown>) => {
    setBusy(true);
    setError(null);
    try {
      const out = await action();
      setWarnings((out as { warnings?: string[] })?.warnings ?? []);
      await qc.invalidateQueries({ queryKey: ["policies"] });
      if (selected) await qc.invalidateQueries({ queryKey: ["policy", selected] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const submitCreate = () =>
    run(async () => {
      if (!newName.trim()) {
        setError(t("policies.nameRequired"));
        return;
      }
      const created = await ops.create(
        newName.trim(),
        newDescription.trim() || null,
        newBody,
      );
      setCreating(false);
      setNewName("");
      setNewDescription("");
      setNewBody(emptyBody());
      setSelected(created.id);
      return created;
    });

  const policy = detail.data?.policy;
  const versions = detail.data?.versions ?? [];
  const attachmentCount = (id: string) =>
    rows.find((row) => row.id === id)?.attachments.length ?? 0;

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="max-w-3xl text-xs text-slate-500">{intro}</div>
        {canWrite && (
          <Button type="button" onClick={() => setCreating((v) => !v)}>
            {creating ? t("policies.cancel") : t("policies.newPolicy")}
          </Button>
        )}
      </div>
      {creating && (
        <div className="mb-4 space-y-3 rounded border border-line bg-slate-50 p-3">
          <div className="flex flex-wrap gap-3">
            <label className="text-xs text-slate-500">
              {t("policies.name")}
              <Input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className="mt-1 w-64"
              />
            </label>
            <div className="w-full">
              <CaseTwinWarning name={newName} names={ops.names()} />
            </div>
            <label className="text-xs text-slate-500">
              {t("policies.description")}
              <Input
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
                className="mt-1 w-80"
              />
            </label>
          </div>
          {renderEditor(newBody, setNewBody, busy)}
          <Button type="button" disabled={busy || !canWrite} onClick={() => void submitCreate()}>
            {t("policies.create")}
          </Button>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1.2fr)]">
        <div className="min-w-0">
          {rows.length === 0 ? (
            <p className="text-sm text-slate-500">{emptyText}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <THead>
                  <Th>{t("policies.th.policy")}</Th>
                  <Th>{dimsHeader}</Th>
                  <Th>{t("policies.th.attachedTo")}</Th>
                </THead>
                <tbody>
                  {rows.map((row) => (
                    <tr
                      key={row.id}
                      className={
                        rowCls +
                        " align-top" +
                        (canManage ? " cursor-pointer" : "") +
                        (selected === row.id ? " bg-accent-100 hover:bg-accent-100" : "")
                      }
                      aria-selected={selected === row.id}
                      onClick={() => canManage && setSelected(row.id)}
                    >
                      <td className="py-2">
                        <div
                          className={
                            "font-mono text-xs " + (selected === row.id ? "font-semibold" : "")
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
                        <div className="mt-1 flex gap-1">
                          {row.active === undefined ? null : row.active ? (
                            <StatusBadge status="active" />
                          ) : (
                            <StatusBadge status="inactive" />
                          )}
                          {row.draft ? <StatusBadge status="draft" /> : null}
                        </div>
                      </td>
                      <td className="py-2">
                        {row.active !== undefined && !row.active ? (
                          <span className="whitespace-nowrap text-xs text-slate-400">
                            {t("policies.enforcesNothing")}
                          </span>
                        ) : (
                          dims(row)
                        )}
                        {row.draft && (
                          <div className="mt-1 text-xs text-amber-700">
                            {t("policies.draftValues")}{" "}
                            {bodyDims(row.draft.body)}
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
            {!selected ? (
              <div className="rounded border border-dashed border-line px-4 py-10 text-center">
                <p className="text-sm font-medium">{t("policies.selectPolicy")}</p>
                <p className="mt-1 text-xs text-slate-500">{t("policies.selectPolicyHint")}</p>
              </div>
            ) : detail.isError ? (
              <p className="text-sm text-red-600">{(detail.error as Error).message}</p>
            ) : !policy ? (
              <p className="text-sm text-slate-500">{t("common.loading")}</p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold">{policy.name}</h3>
                  {policy.active ? <StatusBadge status="active" /> : null}
                  {policy.draft ? <StatusBadge status="draft" /> : null}
                  <span className="text-xs text-slate-500">
                    {t("policies.createdBy")} {policy.created_by}
                  </span>
                </div>
                <p className="text-xs text-slate-500">{t("policies.editorHint")}</p>
                {renderEditor(body, setBody, busy || !canWrite)}
                <div className="flex flex-wrap gap-2">
                  {canWrite && (
                    <>
                      <Button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            const out = await ops.saveDraft(selected as string, body);
                            return out;
                          })
                        }
                      >
                        {t("policies.saveDraft")}
                      </Button>
                      <Button
                        type="button"
                        disabled={busy || !policy.draft}
                        title={policy.draft ? undefined : t("policies.activateNeedsDraft")}
                        onClick={() => void run(() => ops.activate(selected as string))}
                      >
                        {t("policies.activate")}
                      </Button>
                      <Button
                        type="button"
                        disabled={busy || !policy.active}
                        title={policy.active ? undefined : t("policies.deactivateNeedsActive")}
                        onClick={() => void run(() => ops.deactivate(selected as string))}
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
                        const data = await ops.impact(policy.id);
                        setImpact(data);
                        return data;
                      })
                    }
                  >
                    {t("policies.impact")}
                  </Button>
                </div>
                {error && <p className="text-sm text-red-600">{error}</p>}
                {warnings.length > 0 && renderWarnings?.(warnings)}
                {impact && <ImpactPanel impact={impact} />}
                {renderDiff(policy.active?.body, policy.draft?.body)}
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
                                    void run(() => ops.activate(selected as string, v.version))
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
