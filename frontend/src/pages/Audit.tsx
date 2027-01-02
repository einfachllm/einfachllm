import { Fragment, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { api, type AuditOutcome, type AuditRow } from "../api";
import { AuditAction } from "../components/AuditAction";
import { Button, Card, CopyButton, Empty, Input, rowCls, Seg, Tag, Th, THead } from "../components/ui";
import { chipCls } from "../components/QuickFilters";
import { QueryStatus } from "../components/QueryStatus";
import { RefreshAll } from "../components/RefreshAll";
import { useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { useUrlOffset, useUrlParam, useUrlText } from "../lib/urlState";

const PAGE_SIZE = 50;

// The saved views: every event, or only those whose action says how it ended.
const VIEWS = ["all", "refused", "failed"] as const satisfies readonly ("all" | AuditOutcome)[];
type AuditView = (typeof VIEWS)[number];

// The resolved actor kinds that earn a tag next to the name: the name alone
// does not say whether it is a key, a person or the master key. "unknown"
// carries no information, so it gets none.
const KIND_LABEL: Record<Exclude<AuditRow["actor_kind"], "unknown">, MessageKey> = {
  master: "audit.actorKind.master",
  operator: "audit.actorKind.operator",
  user: "audit.actorKind.user",
  key: "audit.actorKind.key",
  deleted_key: "audit.actorKind.deleted_key",
};

function kindKey(kind: AuditRow["actor_kind"]): MessageKey | null {
  return kind === "unknown" ? null : KIND_LABEL[kind];
}

/** The actor column: the resolved name where there is one (the raw id stays
 * in the title), the raw id otherwise. A live key links to its detail page;
 * a deleted key has none — that page would 404. */
function ActorCell({ row }: { row: AuditRow }) {
  const t = useT();
  const kind = kindKey(row.actor_kind);
  const tag = kind && <Tag color="neutral">{t(kind)}</Tag>;
  if (!row.actor_label) {
    return (
      <span className="inline-flex items-center gap-1.5">
        <span className="font-mono text-xs">{row.actor}</span>
        {tag}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5" title={row.actor}>
      {row.actor_kind === "key" ? (
        <Link to={`/keys/${encodeURIComponent(row.actor)}`} className="text-accent hover:underline">
          {row.actor_label}
        </Link>
      ) : (
        <span>{row.actor_label}</span>
      )}
      {tag}
    </span>
  );
}

/** The rows of an event's `detail`: a new key's name and expiry, what a
 * publication moved. */
function detailFields(row: AuditRow, t: ReturnType<typeof useT>): { label: string; value: ReactNode }[] {
  const detail = row.detail;
  if (!detail) return [];
  const list = (values: string[] | null, none: MessageKey) => (values?.length ? values.join(", ") : t(none));
  const fields: { label: string; value: ReactNode }[] = [];
  if (detail.name !== undefined) fields.push({ label: t("audit.detail.name"), value: detail.name || "—" });
  if (detail.expires_at !== undefined) {
    fields.push({
      label: t("audit.detail.expires"),
      value: detail.expires_at ? new Date(detail.expires_at).toLocaleString() : t("audit.detail.never"),
    });
  }
  for (const moved of detail.addresses ?? []) {
    const to = list(moved.to, "audit.detail.defaultAddress");
    fields.push({
      label: moved.id,
      value: moved.from
        ? t("audit.detail.moved", { from: list(moved.from, "audit.detail.defaultAddress"), to })
        : t("audit.detail.added", { to }),
    });
  }
  if (detail.admin_allowed_ips) {
    fields.push({
      label: t("audit.detail.adminAddresses"),
      value: t("audit.detail.moved", {
        from: list(detail.admin_allowed_ips.from, "audit.detail.everyAddress"),
        to: list(detail.admin_allowed_ips.to, "audit.detail.everyAddress"),
      }),
    });
  }
  return fields;
}

/** One event expanded in place: what the table has no room for, including the
 * request id an operator needs to find the matching log lines. */
function AuditDetail({ row }: { row: AuditRow }) {
  const t = useT();
  const kind = kindKey(row.actor_kind);
  const fields: { label: string; value: ReactNode }[] = [
    { label: t("audit.detail.id"), value: <span className="tabular-nums">{row.id}</span> },
    { label: t("audit.detail.time"), value: new Date(row.ts).toLocaleString() },
    {
      label: t("audit.detail.actor"),
      value: (
        <>
          <span className="font-mono">{row.actor}</span>
          {kind && <span className="ml-1 text-slate-500">({t(kind)})</span>}
        </>
      ),
    },
    { label: t("audit.detail.action"), value: row.action },
    { label: t("audit.detail.team"), value: row.team_id ?? "—" },
    { label: t("audit.detail.target"), value: <span className="break-all">{row.target || "—"}</span> },
    {
      label: t("audit.detail.requestId"),
      value: row.request_id ? (
        <span className="inline-flex items-center gap-1.5">
          <span className="break-all font-mono">{row.request_id}</span>
          <CopyButton text={row.request_id} />
        </span>
      ) : (
        "—"
      ),
    },
    ...(row.client_ip
      ? [{ label: t("audit.detail.clientIp"), value: <span className="font-mono">{row.client_ip}</span> }]
      : []),
    ...detailFields(row, t),
  ];
  return (
    <dl aria-label={t("audit.detail.title")} className="grid gap-x-8 gap-y-1 text-xs sm:grid-cols-2">
      {fields.map(({ label, value }, index) => (
        <div key={index} className="flex gap-2">
          <dt className="w-24 shrink-0 break-words text-slate-500">{label}</dt>
          <dd className="min-w-0 break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** The picker emits local wall-clock time (`YYYY-MM-DDTHH:MM`), but the API
 * reads a naive bound as UTC. Anchor the value to the viewer's offset before
 * sending, so "from 14:00" means 14:00 here, not 14:00 UTC. The URL keeps the
 * picker form; only the request carries the RFC3339 instant. */
function toRfc3339(local: string): string | undefined {
  if (!local) return undefined;
  const at = new Date(local);
  return Number.isNaN(at.getTime()) ? undefined : at.toISOString();
}

function AuditEvents() {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const verification = useMutation({ mutationFn: api.verifyAudit });
  // New filter = new result set, so a filter change also clears the pager.
  const [actorInput, setActorInput, actor] = useUrlText("actor", { delayMs: 300, reset: ["offset"] });
  const [actionInput, setActionInput, action] = useUrlText("action", { delayMs: 300, reset: ["offset"] });
  const [targetInput, setTargetInput, target] = useUrlText("target", { delayMs: 300, reset: ["offset"] });
  // Exact time bounds, not typed text: no debounce, and clearing the field
  // drops the param (empty bounds are ignored server-side anyway).
  const [sinceInput, setSinceInput, since] = useUrlText("since", { reset: ["offset"] });
  const [untilInput, setUntilInput, until] = useUrlText("until", { reset: ["offset"] });
  const [view, setView] = useUrlParam<AuditView>("outcome", "all", { allowed: VIEWS, reset: ["offset"] });
  const outcome = view === "all" ? undefined : view;
  const [offset, setOffset] = useUrlOffset();
  // Rows toggled open; keyed by event id so paging or a refetch keeps the
  // rows the operator opened.
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set());
  const toggle = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const audit = useQuery({
    queryKey: ["audit", actor, action, outcome, target, since, until, offset],
    queryFn: () =>
      api.audit({ actor, action, outcome, target, since: toRfc3339(since), until: toRfc3339(until), limit: PAGE_SIZE, offset }),
    placeholderData: keepPreviousData,
  });

  const total = audit.isPlaceholderData ? 0 : audit.data?.total ?? 0;
  const items = audit.isPlaceholderData ? [] : audit.data?.items ?? [];
  const from = total === 0 ? 0 : offset + 1;
  const to = offset + items.length;

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold">{t("audit.title")}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-44">
            <Input
              placeholder={t("audit.filterActor")}
              aria-label={t("audit.filterActor")}
              value={actorInput}
              onChange={(e) => setActorInput(e.target.value)}
            />
          </div>
          <div className="w-44">
            <Input
              placeholder={t("audit.filterAction")}
              aria-label={t("audit.filterAction")}
              value={actionInput}
              onChange={(e) => setActionInput(e.target.value)}
            />
          </div>
          <div className="w-44">
            <Input
              placeholder={t("audit.filterTarget")}
              aria-label={t("audit.filterTarget")}
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
            />
          </div>
          {/* Inclusive start, exclusive end. The picker value is local time;
              toRfc3339 anchors it to the viewer's offset on the way out (the
              API would read a naive bound as UTC). The pair wraps as one unit
              on narrow screens instead of forcing the card wide. */}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="flex items-center gap-1.5">
              <span className="text-xs text-slate-500">{t("audit.filterSince")}</span>
              <div className="w-52">
                <Input
                  type="datetime-local"
                  aria-label={t("audit.filterSince")}
                  value={sinceInput}
                  onChange={(e) => setSinceInput(e.target.value)}
                />
              </div>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="text-xs text-slate-500">{t("audit.filterUntil")}</span>
              <div className="w-52">
                <Input
                  type="datetime-local"
                  aria-label={t("audit.filterUntil")}
                  value={untilInput}
                  onChange={(e) => setUntilInput(e.target.value)}
                />
              </div>
            </span>
          </div>
          {/* Whole-table compliance archive (filters do not apply); the jsonl
              variant ends with a verifiable {count, sha256} trailer. */}
          <span role="group" aria-label={t("audit.export")} className="flex items-center gap-1.5 text-sm">
            <span className="text-xs text-slate-500">{t("audit.export")}</span>
            <a
              href="/admin/api/audit/export?format=csv"
              className="rounded-sm border border-line px-2.5 py-1 text-slate-600 hover:bg-hover"
              download
            >
              CSV
            </a>
            <a
              href="/admin/api/audit/export"
              className="rounded-sm border border-line px-2.5 py-1 text-slate-600 hover:bg-hover"
              download
            >
              JSONL
            </a>
          </span>
          <RefreshAll />
        </div>
      </div>
      <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label={t("audit.view")}>
        {VIEWS.map((id) => (
          <button key={id} type="button" aria-pressed={view === id} className={chipCls(view === id)} onClick={() => setView(id)}>
            {t(`audit.view.${id}`)}
          </button>
        ))}
      </div>
      {view === "failed" && <p className="mb-3 text-xs text-slate-500">{t("audit.view.hint")}</p>}
      <p className="mb-3 text-xs text-slate-500">{t("audit.exportScope")}</p>
      <QueryStatus query={audit} quiet />
      <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <THead>
          <Th>{t("audit.th.time")}</Th>
          <Th>{t("audit.th.actor")}</Th>
          <Th>{t("audit.th.action")}</Th>
          <Th>{t("audit.th.team")}</Th>
          <Th>{t("audit.th.target")}</Th>
          <Th>
            <span className="sr-only">{t("audit.th.details")}</span>
          </Th>
        </THead>
        <tbody>
          {items.map((r) => {
            const open = expanded.has(r.id);
            return (
            <Fragment key={r.id}>
            <tr className={rowCls}>
              <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-500">
                {new Date(r.ts).toLocaleString()}
              </td>
              <td className="py-1.5">
                <ActorCell row={r} />
              </td>
              <td className="py-1.5">
                <AuditAction row={r} />
              </td>
              {/* Blank for an org-level event — it is about the deployment,
                  not about a tenant. */}
              <td className="py-1.5 text-slate-500">{r.team_id ?? "—"}</td>
              <td className="break-all py-1.5 text-slate-600" title={r.target}>
                {r.target_label ?? (r.target || "—")}
              </td>
              <td className="py-1.5 text-right">
                <button
                  type="button"
                  aria-expanded={open}
                  aria-label={t("audit.detail.toggle", { id: r.id })}
                  className="rounded-sm border border-line px-1.5 py-0.5 text-xs text-slate-500 hover:bg-hover"
                  onClick={() => toggle(r.id)}
                >
                  <span aria-hidden="true">{open ? "▾" : "▸"}</span>
                </button>
              </td>
            </tr>
            {open && (
              <tr className="border-b border-line-soft bg-hover-soft">
                <td colSpan={6} className="px-2 py-2">
                  <AuditDetail row={r} />
                </td>
              </tr>
            )}
            </Fragment>
            );
          })}
        </tbody>
      </table>
      </div>
      {items.length === 0 && !audit.isFetching && !audit.isError && <Empty title={t("audit.noMatch")} />}
      <div className="mt-3 flex items-center justify-between text-[13px] text-slate-500">
        <span>{t("audit.pageInfo", { from, to, total })}</span>
        <span className="flex gap-3">
          <button
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            disabled={offset === 0 || audit.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
          >
            {t("audit.newer")}
          </button>
          <button
            onClick={() => setOffset(offset + PAGE_SIZE)}
            disabled={to >= total || audit.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
          >
            {t("audit.older")}
          </button>
        </span>
      </div>
      {session.data?.permissions?.["audit:read"] === "all" && (
        <div className="mt-4 border-t border-line pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">{t("audit.integrity")}</h3>
            <Button onClick={() => verification.mutate()} disabled={verification.isPending}>
              {verification.isPending ? t("common.loading") : t("audit.verify")}
            </Button>
          </div>
          <p className="mt-2 text-xs text-slate-500">{t("audit.integrityHint")}</p>
          {verification.isError && <p role="alert" className="mt-2 text-sm text-danger">{verification.error.message}</p>}
          {verification.data && (
            <div className="mt-2 space-y-1 text-sm" role="status">
              <p className={verification.data.ok ? "" : "text-danger"}>
                {verification.data.ok
                  ? t("audit.verified", { n: verification.data.checked })
                  : verification.data.first_break
                    ? t("audit.broken", { id: verification.data.first_break.id })
                    : t("audit.unverifiable")}
              </p>
              {verification.data.first_break && <p className="text-danger">{verification.data.first_break.reason}</p>}
              {verification.data.pre_chain > 0 && <p>{t("audit.preChain", { n: verification.data.pre_chain })}</p>}
              {verification.data.head && <div className="flex items-center gap-2 text-xs">
                <span className="min-w-0 break-all font-mono">{verification.data.head}</span>
                <CopyButton text={verification.data.head} />
              </div>}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}


/** Deleted keys / teams: what an id in a retained usage or audit row used to
 * mean. Read-only — a tombstone is never turned back into a live entity. */
function DeletedList({ kind }: { kind: "key" | "team" }) {
  const t = useT();
  const money = useMoney();
  // Switching tabs clears the offset (see Audit), so it never carries over.
  const [offset, setOffset] = useUrlOffset();

  const deleted = useQuery({
    queryKey: ["deleted", kind, offset],
    queryFn: () => api.deletedEntities({ kind, limit: PAGE_SIZE, offset }),
    placeholderData: keepPreviousData,
  });

  const total = deleted.isPlaceholderData ? 0 : deleted.data?.total ?? 0;
  const items = deleted.isPlaceholderData ? [] : deleted.data?.items ?? [];
  const from = total === 0 ? 0 : offset + 1;
  const to = offset + items.length;

  return (
    <>
      <p className="mb-3 text-xs text-slate-500">{t(`deleted.intro.${kind}`)}</p>
      <QueryStatus query={deleted} quiet />
      <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <THead>
          <Th>{t("deleted.th.deletedAt")}</Th>
          <Th>{t("deleted.th.name")}</Th>
          <Th>{t("deleted.th.id")}</Th>
          {kind === "key" && <Th>{t("deleted.th.owner")}</Th>}
          <Th>{t("deleted.th.team")}</Th>
          <Th right>{t("deleted.th.spend")}</Th>
          <Th>{t("deleted.th.by")}</Th>
        </THead>
        <tbody>
          {items.map((r) => (
            <tr key={r.id} className={rowCls}>
              <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-500">
                {new Date(r.deleted_at).toLocaleString()}
              </td>
              <td className="py-1.5">{r.name}</td>
              <td className="py-1.5 font-mono text-xs">
                {r.entity_id}
                {r.prefix && <span className="ml-1 text-slate-400">({r.prefix}…)</span>}
              </td>
              {kind === "key" && <td className="py-1.5 text-slate-600">{r.user_id ?? "—"}</td>}
              <td className="py-1.5 text-slate-500">{r.team_id ?? "—"}</td>
              <td className="py-1.5 text-right tabular-nums">{money(r.spend)}</td>
              <td className="py-1.5 font-mono text-xs text-slate-500">{r.deleted_by || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      {items.length === 0 && !deleted.isFetching && !deleted.isError && (
        <Empty title={t(`deleted.none.${kind}`)} />
      )}
      <div className="mt-3 flex items-center justify-between text-[13px] text-slate-500">
        <span>{t("audit.pageInfo", { from, to, total })}</span>
        <span className="flex gap-3">
          <button
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            disabled={offset === 0 || deleted.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
          >
            {t("audit.newer")}
          </button>
          <button
            onClick={() => setOffset(offset + PAGE_SIZE)}
            disabled={to >= total || deleted.isFetching}
            className="text-accent hover:underline disabled:text-slate-400 disabled:no-underline"
          >
            {t("audit.older")}
          </button>
        </span>
      </div>
    </>
  );
}

type AuditTab = "events" | "keys" | "teams";

export function Audit() {
  const t = useT();
  const [tab, setTab] = useUrlParam<AuditTab>("tab", "events", {
    allowed: ["events", "keys", "teams"],
    reset: ["offset", "actor", "action", "outcome", "target", "since", "until"],
  });
  const tabs: { id: AuditTab; label: string }[] = [
    { id: "events", label: t("audit.tab.events") },
    { id: "keys", label: t("audit.tab.deletedKeys") },
    { id: "teams", label: t("audit.tab.deletedTeams") },
  ];

  if (tab === "events") {
    return (
      <>
        <div className="mb-3">
          <Seg options={tabs} value={tab} onChange={setTab} />
        </div>
        <AuditEvents />
      </>
    );
  }
  return (
    <>
      <div className="mb-3">
        <Seg options={tabs} value={tab} onChange={setTab} />
      </div>
      <Card>
        <h2 className="mb-1 text-sm font-semibold">
          {tab === "keys" ? t("audit.tab.deletedKeys") : t("audit.tab.deletedTeams")}
        </h2>
        <DeletedList kind={tab === "keys" ? "key" : "team"} />
      </Card>
    </>
  );
}
