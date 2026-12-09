import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, currencySymbol, type ConfigItem, type McpServerRow } from "../api";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { McpServerForm } from "../components/McpServerForm";
import { McpToolsPanel } from "../components/McpToolsPanel";
import { Button, Card, Input, Kpi, rowCls, Th, THead } from "../components/ui";
import { RegionBadge } from "../components/RegionPicker";
import { QuickFilters, useQuickFilter } from "../components/QuickFilters";
import { useUrlText } from "../lib/urlState";
import { useT, useTn, type MessageKey } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";

// Human labels for McpServerRow.auth_mode — message keys, translated at render
// (hooks stay inside components).
const AUTH_KEYS: Record<McpServerRow["auth_mode"], MessageKey> = {
  none: "mcp.auth.none",
  api_key: "mcp.auth.apiKey",
  oauth_client_credentials: "mcp.auth.m2m",
  oauth_authorization_code: "mcp.auth.delegated",
};

function ReachableBadge({ reachable }: { reachable: boolean | null }) {
  const t = useT();
  if (reachable == null) return <span className="text-slate-400">…</span>;
  return (
    <span
      className={
        "rounded px-2 py-0.5 text-xs font-medium " +
        (reachable ? "bg-green-100 text-green-700" : "bg-red-100 text-red-700")
      }
    >
      {reachable ? t("mcp.reachable") : t("mcp.unreachable")}
    </span>
  );
}

function ConnectionBadge({ s }: { s: McpServerRow }) {
  const t = useT();
  if (s.connected == null) return <span className="text-slate-400">—</span>;
  if (!s.connected) {
    return (
      <span className="rounded bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-700">
        {t("mcp.notConnected")}
      </span>
    );
  }
  return (
    <span
      className="rounded bg-green-100 px-2 py-0.5 text-xs font-medium text-green-700"
      title={
        s.token_updated_at
          ? t("mcp.updatedAt", { date: new Date(s.token_updated_at).toLocaleString() })
          : ""
      }
    >
      {s.token_expires_at
        ? t("mcp.connectedExpires", { date: new Date(s.token_expires_at).toLocaleString() })
        : t("mcp.connected")}
    </span>
  );
}

// The requesting user's own account, under the deployment-wide badge: keys
// of this user resolve their calls through this credential first.
function UserConnectionBadge({ s }: { s: McpServerRow }) {
  const t = useT();
  if (s.user_connected == null) return null;
  if (!s.user_connected) {
    return (
      <span className="rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600">
        {t("mcp.userNotConnected")}
      </span>
    );
  }
  return (
    <span className="rounded bg-blue-100 px-2 py-0.5 text-xs font-medium text-blue-700">
      {s.user_token_expires_at
        ? t("mcp.userConnectedExpires", { date: new Date(s.user_token_expires_at).toLocaleString() })
        : t("mcp.userConnected")}
    </span>
  );
}

/** A delegated server nobody has connected yet: its tools cannot be called. */
const needsConnect = (s: McpServerRow) =>
  s.auth_mode === "oauth_authorization_code" && !s.connected;

// Quick filters: the two ways a server is in the list but not usable.
const QUICK_FILTERS = {
  all: () => true,
  unreachable: (s: McpServerRow) => s.reachable === false,
  not_connected: needsConnect,
};

export function McpServers() {
  const t = useT();
  const tn = useTn();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  // Per-call prices are fractions of a cent — show up to 6 decimals, trimmed,
  // instead of the 2-decimal money format that would round 0.001 to 0.00.
  const price = (n: number) => symbol + n.toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
  const pricing = (s: McpServerRow): string => {
    const overrides = Object.keys(s.tool_prices).length;
    if (s.tool_call_price == null && overrides === 0) return t("mcp.free");
    const parts: string[] = [];
    if (s.tool_call_price != null)
      parts.push(t("mcp.perCall", { price: price(s.tool_call_price) }));
    if (overrides) parts.push(tn("mcp.overrides", overrides));
    return parts.join(" · ");
  };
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
  // The server whose Tools tab is open (one at a time), null = none.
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
  const all = servers.data ?? [];
  const q = filter.toLowerCase();
  const matching = all.filter(
    (s) => s.id.toLowerCase().includes(q) || s.base_url.toLowerCase().includes(q),
  );
  const rows = matching.filter(QUICK_FILTERS[view]);
  const probed = all.filter((s) => s.reachable !== null);
  const reachable = probed.filter((s) => s.reachable).length;
  const unconnected = all.filter(needsConnect).length;
  return (
    <div className="space-y-6">
      {canEdit && editing !== undefined && (
        <McpServerForm
          // A fresh form per target: its state is seeded from the entry once.
          key={editing ? String(editing.id) : "new"}
          existing={editing}
          revision={entries.data?.revision}
          canReload={canReload}
          onClose={() => setEditing(undefined)}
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
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="rounded-sm border border-line px-2 py-0.5 text-xs text-slate-600 hover:bg-hover"
              onClick={() => servers.refetch()}
              disabled={servers.isFetching}
            >
              {servers.isFetching ? t("mcp.probing") : t("mcp.reprobe")}
            </button>
            {canEdit && entries.data?.writable !== false && (
              <Button className="px-3 py-1 text-xs" onClick={() => setEditing(null)}>
                {t("mcp.add")}
              </Button>
            )}
            <div className="w-56">
              <Input
                placeholder={t("mcp.filterPlaceholder")}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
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
          <p className="mb-2 text-sm text-red-600">
            {writeErrorMessage(remove.error, t, "mcp.deleteFailed")}
          </p>
        )}
        {rows.length === 0 && !servers.isLoading ? (
          <p className="text-sm text-slate-500">{all.length ? t("mcp.noMatch") : t("mcp.none")}</p>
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
                  <td className="py-1.5 font-medium">{s.id}</td>
                  <td className="py-1.5"><RegionBadge region={s.region} /></td>
                  <td className="py-1.5 text-slate-500">{s.base_url}</td>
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
                    <button
                      type="button"
                      className="text-xs text-accent hover:underline"
                      onClick={() => setToolsFor(toolsFor === s.id ? null : s.id)}
                    >
                      {t("mcp.tools.tab")} {toolsFor === s.id ? "▾" : "▸"}
                    </button>
                    {s.auth_mode === "oauth_authorization_code" && (
                      <span className="inline-flex gap-2">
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
                          className="text-xs text-red-600 hover:underline"
                          onClick={() => {
                            if (window.confirm(t("mcp.confirmDelete", { id: s.id })))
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
    </div>
  );
}
