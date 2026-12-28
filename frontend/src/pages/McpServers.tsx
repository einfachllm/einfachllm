import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, currencySymbol, type ConfigItem, type McpServerRow } from "../api";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { McpServerForm } from "../components/McpServerForm";
import { McpToolsPanel } from "../components/McpToolsPanel";
import { SkillsPanel } from "../components/SkillsPanel";
import {
  AUTH_KEYS,
  ConnectionBadge,
  formatMcpPricing,
  McpCardStatus,
  McpMonogram,
  mcpHost,
  needsConnect,
  ReachableBadge,
  UserConnectionBadge,
} from "../components/mcpUi";
import { Button, Card, Empty, Input, Kpi, rowCls, Seg, Th, THead } from "../components/ui";
import { RegionBadge } from "../components/RegionPicker";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { useUrlParam, useUrlText } from "../lib/urlState";
import { useT, useTn } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { MCP_TEMPLATES, type McpTemplate } from "../lib/mcpTemplates";
import { useConfirm } from "../components/confirm";

// Quick filters: the two ways a server is in the list but not usable.
const QUICK_FILTERS = {
  all: () => true,
  unreachable: (s: McpServerRow) => s.reachable === false,
  not_connected: needsConnect,
};

const LAYOUTS = ["grid", "table"] as const;
type Layout = (typeof LAYOUTS)[number];

export function McpServers() {
  const t = useT();
  const confirm = useConfirm();
  const tn = useTn();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const pricing = (s: McpServerRow) => formatMcpPricing(s, symbol, t, tn);
  const queryClient = useQueryClient();
  // One load probes reachability (bounded server-side); "re-probe" refetches.
  const servers = useQuery({ queryKey: ["mcp-servers"], queryFn: () => api.mcpServers(true) });
  const disconnect = useMutation({
    mutationFn: api.mcpDisconnect,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["mcp-servers"] }),
  });
  const userDisconnect = useMutation({
    mutationFn: api.mcpUserDisconnect,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["mcp-servers"] }),
  });
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canEdit = "config:write" in perms;
  const canReload = "reload:write" in perms;
  // null = adding, an entry = editing it, undefined = form closed.
  const [editing, setEditing] = useState<ConfigItem | null | undefined>(undefined);
  const [template, setTemplate] = useState<McpTemplate | null>(null);
  // The server whose Tools tab is open in Table layout (one at a time), null = none.
  const [toolsFor, setToolsFor] = useState<string | null>(null);
  // The draft entries: the form round-trips their secret references.
  const entries = useQuery({
    queryKey: ["config-items", "mcp_servers"],
    queryFn: () => api.configItems("mcp_servers"),
    enabled: canEdit,
  });
  const byId = new Map((entries.data?.items ?? []).map((e) => [String(e.id), e]));
  const remove = useMutation({
    mutationFn: async (id: string) => {
      await api.deleteConfigItem("mcp_servers", id, entries.data?.revision);
      await publish(canReload);
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
      queryClient.invalidateQueries({ queryKey: ["config-items", "mcp_servers"] });
      queryClient.invalidateQueries({ queryKey: ["config-files"] });
      queryClient.invalidateQueries({ queryKey: ["config-export"] });
    },
  });

  // The connect flow is a top-level navigation (302 to the IdP), not a fetch —
  // like the SSO logout redirect.
  const connect = (id: string) => {
    window.location.href = `/admin/mcp/${encodeURIComponent(id)}/oauth/authorize`;
  };
  // The per-user flow: the session user connects their own account. Any
  // signed-in user may; only the backend decides what a principal may mint.
  const isUser = session.data?.kind === "user";
  const connectUser = (id: string) => {
    window.location.href = `/admin/mcp/${encodeURIComponent(id)}/oauth/user/authorize`;
  };

  const [filter, setFilter] = useUrlText("q", { delayMs: 200 });
  const [view, setView] = useQuickFilter(QUICK_FILTERS);
  const [layout, setLayout] = useUrlParam<Layout>("layout", "grid", { allowed: LAYOUTS });
  const all = servers.data ?? [];
  const q = filter.toLowerCase();
  const matching = all.filter(
    (s) => s.id.toLowerCase().includes(q) || s.base_url.toLowerCase().includes(q),
  );
  const rows = matching.filter(QUICK_FILTERS[view]);
  const probed = all.filter((s) => s.reachable !== null);
  const reachable = probed.filter((s) => s.reachable).length;
  const unconnected = all.filter(needsConnect).length;
  const writable = canEdit && entries.data?.writable !== false;
  const noServers = servers.isSuccess && all.length === 0;
  const addServer = writable && editing === undefined && (
    <Button
      size="sm"
      onClick={() => {
        setTemplate(null);
        setEditing(null);
      }}
    >
      {t("mcp.add")}
    </Button>
  );

  return (
    <div className="space-y-6">
      {canEdit && editing !== undefined && (
        <McpServerForm
          // A fresh form per target: its state is seeded from the entry/template once.
          key={editing ? String(editing.id) : `new:${template?.id ?? ""}`}
          existing={editing}
          initialTemplate={editing ? null : template}
          revision={entries.data?.revision}
          canReload={canReload}
          onClose={() => {
            setEditing(undefined);
            setTemplate(null);
          }}
        />
      )}
      {servers.isSuccess && all.length > 0 && (
        <div className="grid gap-4 sm:grid-cols-3">
          <Kpi label={t("mcp.kpi.servers")} value={String(all.length)} />
          <Kpi
            label={t("mcp.kpi.reachable")}
            value={probed.length ? t("mcp.kpi.reachableValue", { ok: reachable, total: probed.length }) : "—"}
          />
          <Kpi
            label={t("mcp.kpi.connections")}
            value={unconnected > 0 ? t("mcp.kpi.notConnected", { n: unconnected }) : t("mcp.kpi.allConnected")}
          />
        </div>
      )}
      <Card>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-semibold">{t("mcp.title")}</h2>
            {servers.isSuccess && (
              <span className="text-xs text-slate-500">
                {t("table.count", { shown: rows.length, total: all.length })}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => servers.refetch()}
              disabled={servers.isFetching}
            >
              {servers.isFetching ? t("mcp.probing") : t("mcp.reprobe")}
            </Button>
            {!noServers && addServer}
            <div className="w-56">
              <Input
                placeholder={t("mcp.filterPlaceholder")}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
            {all.length > 0 && (
              <Seg
                options={[
                  { id: "grid", label: t("mcp.view.grid") },
                  { id: "table", label: t("mcp.view.table") },
                ]}
                value={layout}
                onChange={setLayout}
              />
            )}
          </div>
        </div>
        {all.length > 0 && (
          <QuickFilters
            label={t("mcp.quickFilter")}
            filters={QUICK_FILTERS}
            rows={matching}
            value={view}
            onChange={setView}
            labelFor={(key, n) => t(`mcp.quick.${key}`, { n })}
          />
        )}
        {canEdit && <ConfigWriteNotice reason={entries.data?.reason} />}
        {remove.isError && (
          <p className="mb-2 text-sm text-danger">
            {writeErrorMessage(remove.error, t, "mcp.deleteFailed")}
          </p>
        )}
        {rows.length === 0 && !servers.isLoading ? (
          <div className="space-y-4">
            {noServers ? (
              <Empty title={t("mcp.none")} hint={t("mcp.noneHint")} action={addServer} />
            ) : (
              // A failed read says so below; the list is not known to be empty.
              servers.isSuccess && <Empty title={t("mcp.noMatch")} />
            )}
            {all.length === 0 && writable && editing === undefined && (
              <div className="space-y-2 border-t border-line-soft pt-4">
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
                    {t("mcp.templates.title")}
                  </h3>
                  <p className="text-xs text-slate-500">{t("mcp.templates.hint")}</p>
                </div>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  {MCP_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.id}
                      type="button"
                      onClick={() => {
                        setTemplate(tpl);
                        setEditing(null);
                      }}
                      className="group flex flex-col justify-between rounded-md border border-line bg-slate-50/50 p-3 text-left transition hover:border-line-strong hover:bg-hover-soft"
                    >
                      <div className="flex items-start gap-2.5">
                        <McpMonogram id={tpl.id} size="sm" />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate text-sm font-medium text-slate-900 group-hover:text-accent">
                              {tpl.name}
                            </span>
                            <RegionBadge region={tpl.region} />
                          </div>
                          <p className="mt-1 text-xs text-slate-500">{tpl.summary}</p>
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : layout === "grid" ? (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {rows.map((s) => (
              <Link
                key={s.id}
                to={`/mcp/${encodeURIComponent(s.id)}`}
                className="group flex min-h-[124px] flex-col justify-between rounded-md border border-line bg-slate-50/50 p-4 transition hover:border-line-strong hover:bg-hover-soft"
              >
                <div className="flex items-start gap-3">
                  <McpMonogram id={s.id} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-slate-900 group-hover:text-accent">
                        {s.id}
                      </span>
                      <span
                        aria-hidden="true"
                        className="shrink-0 text-sm text-slate-400 transition group-hover:translate-x-0.5 group-hover:text-accent"
                      >
                        →
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-2">
                      <span className="truncate font-mono text-xs text-slate-500" title={s.base_url}>
                        {mcpHost(s.base_url)}
                      </span>
                      <RegionBadge region={s.region} />
                    </div>
                  </div>
                </div>
                <div className="mt-4 flex items-center justify-between gap-2 border-t border-line-soft pt-2.5">
                  <McpCardStatus s={s} pricingLabel={pricing(s)} />
                </div>
              </Link>
            ))}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <THead>
                <Th>{t("mcp.th.id")}</Th>
                <Th>{t("mcp.th.region")}</Th>
                <Th>{t("mcp.th.baseUrl")}</Th>
                <Th>{t("mcp.th.auth")}</Th>
                <Th>{t("mcp.th.tools")}</Th>
                <Th>{t("mcp.th.pricing")}</Th>
                <Th>{t("mcp.th.health")}</Th>
                <Th>{t("mcp.th.connection")}</Th>
                <Th />
              </THead>
              <tbody>
                {rows.map((s) => (
                  <Fragment key={s.id}>
                    <tr className={rowCls}>
                      <td className="py-1.5 font-medium">
                        <Link
                          to={`/mcp/${encodeURIComponent(s.id)}`}
                          className="inline-flex items-center gap-2 text-slate-900 hover:text-accent hover:underline"
                        >
                          <McpMonogram id={s.id} size="sm" />
                          <span>{s.id}</span>
                        </Link>
                      </td>
                      <td className="py-1.5">
                        <RegionBadge region={s.region} />
                      </td>
                      <td className="py-1.5 font-mono text-xs text-slate-500">{s.base_url}</td>
                      <td className="py-1.5">
                        <span className={s.auth_mode === "none" ? "text-slate-400" : undefined}>
                          {t(AUTH_KEYS[s.auth_mode])}
                        </span>
                      </td>
                      <td
                        className="py-1.5"
                        title={s.allowed_tools.length ? s.allowed_tools.join(", ") : ""}
                      >
                        {s.allowed_tools.length
                          ? t("mcp.toolsAllowed", { count: s.allowed_tools.length })
                          : t("mcp.toolsAll")}
                      </td>
                      <td className="py-1.5" title={JSON.stringify(s.tool_prices)}>
                        {pricing(s)}
                      </td>
                      <td className="py-1.5">
                        <ReachableBadge reachable={s.reachable} />
                      </td>
                      <td className="py-1.5">
                        <div className="flex flex-col items-start gap-1">
                          <ConnectionBadge s={s} />
                          <UserConnectionBadge s={s} />
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-1.5 text-right">
                        {canEdit && (
                          <button
                            type="button"
                            className="text-xs text-accent hover:underline"
                            onClick={() => setToolsFor(toolsFor === s.id ? null : s.id)}
                          >
                            {t("mcp.tools.tab")} {toolsFor === s.id ? "▾" : "▸"}
                          </button>
                        )}
                        {s.auth_mode === "oauth_authorization_code" && (
                          <span className="ml-2 inline-flex gap-2">
                            <button
                              type="button"
                              className="text-xs text-accent hover:underline"
                              onClick={() => connect(s.id)}
                            >
                              {s.connected ? t("mcp.reconnect") : t("mcp.connect")}
                            </button>
                            {s.connected && (
                              <button
                                type="button"
                                className="text-xs text-red-700 hover:underline"
                                onClick={() => disconnect.mutate(s.id)}
                                disabled={disconnect.isPending}
                              >
                                {t("mcp.disconnect")}
                              </button>
                            )}
                            {isUser && (
                              <>
                                <button
                                  type="button"
                                  className="text-xs text-accent hover:underline"
                                  onClick={() => connectUser(s.id)}
                                >
                                  {s.user_connected ? t("mcp.userReconnect") : t("mcp.userConnect")}
                                </button>
                                {s.user_connected && (
                                  <button
                                    type="button"
                                    className="text-xs text-red-700 hover:underline"
                                    onClick={() => userDisconnect.mutate(s.id)}
                                    disabled={userDisconnect.isPending}
                                  >
                                    {t("mcp.userDisconnect")}
                                  </button>
                                )}
                              </>
                            )}
                          </span>
                        )}
                        {canEdit && entries.data?.writable !== false && (
                          <span className="ml-3 inline-flex gap-3">
                            <button
                              type="button"
                              className="text-xs text-accent hover:underline disabled:opacity-45"
                              onClick={() => setEditing(byId.get(s.id) ?? null)}
                              disabled={!byId.has(s.id)}
                            >
                              {t("mcp.edit")}
                            </button>
                            <button
                              type="button"
                              className="text-xs text-danger hover:underline"
                              onClick={async () => {
                                if ((await confirm({ title: t("mcp.confirmDelete", { id: s.id }), confirmLabel: t("confirm.remove"), danger: true })))
                                  remove.mutate(s.id);
                              }}
                              disabled={remove.isPending}
                            >
                              {t("mcp.delete")}
                            </button>
                          </span>
                        )}
                      </td>
                    </tr>
                    {toolsFor === s.id && (
                      <tr>
                        <td colSpan={9} className="p-0">
                          <McpToolsPanel serverId={s.id} canEdit={canEdit} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {disconnect.isError && (
          <p className="mt-2 text-xs text-red-700">
            {disconnect.error instanceof Error
              ? disconnect.error.message
              : t("mcp.disconnectFailed")}
          </p>
        )}
        {userDisconnect.isError && (
          <p className="mt-2 text-xs text-red-700">
            {userDisconnect.error instanceof Error
              ? userDisconnect.error.message
              : t("mcp.userDisconnectFailed")}
          </p>
        )}
        <p className="mt-3 text-xs text-slate-500">{t("mcp.footer")}</p>
      </Card>
      {canEdit && <SkillsPanel />}
    </div>
  );
}
