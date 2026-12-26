import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type McpToolRow } from "../api";
import { Select, Th, THead, rowCls } from "./ui";
import { useT } from "../lib/i18n";

// The Tools tab of one MCP server: the deployment-wide catalog with its
// approval state. Descriptions and schemas are live (a fresh tools/list),
// never stored — the table keeps only their fingerprint. "new" marks a tool
// nobody decided on yet; "changed" marks one whose fingerprint moved since
// the last approval (the diff hint).

const STATUS_CHIP: Record<McpToolRow["status"], string> = {
  pending: "bg-amber-100 text-amber-700",
  approved: "bg-green-100 text-green-700",
  blocked: "bg-red-100 text-red-700",
};

function StatusChip({ status }: { status: McpToolRow["status"] }) {
  const t = useT();
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_CHIP[status]}`}>
      {t(`mcp.tools.status.${status}`)}
    </span>
  );
}

export function McpToolsPanel({
  serverId,
  canEdit,
  embedded = true,
}: {
  serverId: string;
  canEdit: boolean;
  embedded?: boolean;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [filter, setFilter] = useState<"all" | McpToolRow["status"]>("all");
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const tools = useQuery({
    queryKey: ["mcp-tools", serverId],
    queryFn: () => api.mcpTools(serverId),
  });
  const invalidate = () => qc.invalidateQueries({ queryKey: ["mcp-tools", serverId] });

  const refresh = useMutation({
    mutationFn: () => api.mcpToolsRefresh(serverId),
    onSuccess: invalidate,
  });
  const patch = useMutation({
    mutationFn: ({ name, status, note }: { name: string; status: McpToolRow["status"]; note?: string }) =>
      api.mcpToolPatch(serverId, name, status, note),
    onSuccess: invalidate,
  });
  // A hint for the agent, not a gate: blocking stays the way to forbid.
  const risk = useMutation({
    mutationFn: ({ name, highRisk }: { name: string; highRisk: boolean }) =>
      api.mcpToolRisk(serverId, name, highRisk),
    onSuccess: invalidate,
  });
  const bulk = useMutation({
    mutationFn: ({ names, status }: { names: string[]; status: McpToolRow["status"] }) =>
      api.mcpToolsBulk(serverId, names, status),
    onSuccess: () => {
      setSelected(new Set());
      invalidate();
    },
  });

  const rows = useMemo(() => {
    const all = tools.data?.tools ?? [];
    return filter === "all" ? all : all.filter((row) => row.status === filter);
  }, [tools.data, filter]);

  const toggle = (name: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  const allShownSelected = rows.length > 0 && rows.every((row) => selected.has(row.name));
  const toggleAll = () =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (allShownSelected) rows.forEach((row) => next.delete(row.name));
      else rows.forEach((row) => next.add(row.name));
      return next;
    });

  const blockOne = (name: string) => {
    const note = window.prompt(t("mcp.tools.blockReason", { name }));
    // Cancel returns null; only an answered prompt blocks the tool.
    if (note === null) return;
    patch.mutate({ name, status: "blocked", note: note || undefined });
  };
  const busy = patch.isPending || bulk.isPending || refresh.isPending || risk.isPending;
  const writeError = patch.isError || bulk.isError || risk.isError;

  return (
    <div
      className={
        embedded
          ? "space-y-2 border-t border-line bg-slate-50/60 px-3 py-3"
          : "space-y-3"
      }
    >
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={filter}
          onChange={(e) => setFilter(e.target.value as typeof filter)}
          className="w-auto px-2 py-0.5 text-xs"
        >
          <option value="all">{t("mcp.tools.filter.all")}</option>
          <option value="pending">{t("mcp.tools.filter.pending")}</option>
          <option value="approved">{t("mcp.tools.filter.approved")}</option>
          <option value="blocked">{t("mcp.tools.filter.blocked")}</option>
        </Select>
        {canEdit && (
          <>
            <button
              type="button"
              className="rounded-sm border border-line px-2 py-0.5 text-xs text-slate-600 hover:bg-hover disabled:opacity-45"
              onClick={() => refresh.mutate()}
              disabled={busy}
            >
              {refresh.isPending ? t("mcp.tools.refreshing") : t("mcp.tools.refresh")}
            </button>
            <button
              type="button"
              className="rounded-sm border border-green-300 px-2 py-0.5 text-xs text-green-700 hover:bg-green-50 disabled:opacity-45"
              onClick={() => bulk.mutate({ names: [...selected], status: "approved" })}
              disabled={busy || selected.size === 0}
            >
              {t("mcp.tools.bulkApprove")}
            </button>
            <button
              type="button"
              className="rounded-sm border border-danger px-2 py-0.5 text-xs text-red-700 hover:bg-red-50 disabled:opacity-45"
              onClick={() => bulk.mutate({ names: [...selected], status: "blocked" })}
              disabled={busy || selected.size === 0}
            >
              {t("mcp.tools.bulkBlock")}
            </button>
            {selected.size > 0 && (
              <span className="text-xs text-slate-500">
                {t("mcp.tools.selected", { count: selected.size })}
              </span>
            )}
          </>
        )}
      </div>
      {tools.data?.upstream === "unavailable" && (
        <p className="text-xs text-amber-700">{t("mcp.tools.upstreamDown")}</p>
      )}
      {refresh.isError && <p className="text-xs text-danger">{t("mcp.tools.refreshFailed")}</p>}
      {writeError && <p className="text-xs text-danger">{t("mcp.tools.writeFailed")}</p>}
      {tools.isLoading ? (
        <p className="text-xs text-slate-500">{t("common.loading")}</p>
      ) : rows.length === 0 ? (
        <p className="text-xs text-slate-500">
          {(tools.data?.tools.length ?? 0) === 0 ? t("mcp.tools.empty") : t("ui.emptyFiltered")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              {canEdit && (
                <Th>
                  <input
                    type="checkbox"
                    checked={allShownSelected}
                    onChange={toggleAll}
                    aria-label={t("mcp.tools.tab")}
                  />
                </Th>
              )}
              <Th>{t("mcp.tools.th.name")}</Th>
              <Th>{t("mcp.tools.th.status")}</Th>
              <Th>{t("mcp.tools.th.description")}</Th>
              <Th>{t("mcp.tools.th.seen")}</Th>
              <Th>{t("mcp.tools.th.note")}</Th>
              {canEdit && <Th />}
            </THead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.name} className={rowCls}>
                  {canEdit && (
                    <td className="py-1.5">
                      <input
                        type="checkbox"
                        checked={selected.has(row.name)}
                        onChange={() => toggle(row.name)}
                        aria-label={row.name}
                      />
                    </td>
                  )}
                  <td className="py-1.5 font-medium">
                    {row.name}
                    {row.status === "pending" && row.decided_at == null && (
                      <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-xs font-medium text-slate-700">
                        {t("mcp.tools.new")}
                      </span>
                    )}
                    {row.changed && (
                      <span
                        className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-700"
                        title={t("mcp.tools.changedHint")}
                      >
                        {t("mcp.tools.changed")}
                      </span>
                    )}
                    {row.high_risk && (
                      <span
                        className="ml-2 rounded bg-red-100 px-1.5 py-0.5 text-xs font-medium text-red-700"
                        title={t("mcp.tools.highRiskHint")}
                      >
                        {t("mcp.tools.highRisk")}
                      </span>
                    )}
                  </td>
                  <td className="py-1.5">
                    <StatusChip status={row.status} />
                  </td>
                  <td className="max-w-md py-1.5 text-slate-500">
                    <span className="line-clamp-2" title={row.description ?? ""}>
                      {row.description ?? "—"}
                    </span>
                  </td>
                  <td className="whitespace-nowrap py-1.5 text-xs text-slate-500">
                    {new Date(row.last_seen_at).toLocaleString()}
                  </td>
                  <td className="max-w-xs py-1.5 text-xs text-slate-500" title={row.note ?? ""}>
                    {row.note ?? "—"}
                  </td>
                  {canEdit && (
                    <td className="whitespace-nowrap py-1.5 text-right">
                      <span className="inline-flex gap-2">
                        {row.status !== "approved" && (
                          <button
                            type="button"
                            className="text-xs text-green-700 hover:underline disabled:opacity-45"
                            onClick={() => patch.mutate({ name: row.name, status: "approved" })}
                            disabled={busy}
                          >
                            {t("mcp.tools.approve")}
                          </button>
                        )}
                        {row.status !== "pending" && (
                          <button
                            type="button"
                            className="text-xs text-amber-700 hover:underline disabled:opacity-45"
                            onClick={() => patch.mutate({ name: row.name, status: "pending" })}
                            disabled={busy}
                          >
                            {t("mcp.tools.toPending")}
                          </button>
                        )}
                        {row.status !== "blocked" && (
                          <button
                            type="button"
                            className="text-xs text-red-700 hover:underline disabled:opacity-45"
                            onClick={() => blockOne(row.name)}
                            disabled={busy}
                          >
                            {t("mcp.tools.block")}
                          </button>
                        )}
                        <button
                          type="button"
                          className="text-xs text-slate-600 hover:underline disabled:opacity-45"
                          title={t("mcp.tools.highRiskHint")}
                          onClick={() => risk.mutate({ name: row.name, highRisk: !row.high_risk })}
                          disabled={busy}
                        >
                          {row.high_risk ? t("mcp.tools.clearHighRisk") : t("mcp.tools.markHighRisk")}
                        </button>
                      </span>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
