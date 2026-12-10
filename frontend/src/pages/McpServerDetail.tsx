import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, currencySymbol } from "../api";
import { ConfigWriteNotice } from "../components/ConfigWriteNotice";
import { McpServerForm } from "../components/McpServerForm";
import { McpToolsPanel } from "../components/McpToolsPanel";
import {
  AUTH_KEYS,
  ConnectionBadge,
  formatMcpPricing,
  McpMonogram,
  ReachableBadge,
  UserConnectionBadge,
} from "../components/mcpUi";
import { RegionTag } from "../components/RegionPicker";
import { Card, CopyButton, Tag } from "../components/ui";
import { useT, useTn } from "../lib/i18n";
import { publish, writeErrorMessage } from "../lib/publish";
import { useConfirm } from "../components/confirm";

// One MCP server at a glance: endpoint & reachability, OAuth connections
// (deployment-wide and per-user), governance/pricing settings, and its live
// tool catalog. Like ProviderDetail, the row comes from the shared list query.

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-line-soft py-2 last:border-b-0">
      <span className="text-slate-500">{label}</span>
      <span className="min-w-0 break-all text-right tabular-nums">{children}</span>
    </div>
  );
}

export function McpServerDetail() {
  const t = useT();
  const confirm = useConfirm();
  const tn = useTn();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { id = "" } = useParams();
  const [editing, setEditing] = useState(false);

  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canEdit = "config:write" in perms;
  const canReload = "reload:write" in perms;
  const isUser = session.data?.kind === "user";

  const servers = useQuery({ queryKey: ["mcp-servers"], queryFn: () => api.mcpServers(true) });
  const entries = useQuery({
    queryKey: ["config-items", "mcp_servers"],
    queryFn: () => api.configItems("mcp_servers"),
    enabled: canEdit,
  });

  const disconnect = useMutation({
    mutationFn: api.mcpDisconnect,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["mcp-servers"] }),
  });
  const userDisconnect = useMutation({
    mutationFn: api.mcpUserDisconnect,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["mcp-servers"] }),
  });
  const remove = useMutation({
    mutationFn: async () => {
      await api.deleteConfigItem("mcp_servers", id, entries.data?.revision);
      await publish(canReload);
    },
    onSuccess: () => navigate("/mcp"),
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ["mcp-servers"] });
      qc.invalidateQueries({ queryKey: ["config-items", "mcp_servers"] });
      qc.invalidateQueries({ queryKey: ["config-files"] });
      qc.invalidateQueries({ queryKey: ["config-export"] });
    },
  });

  if (servers.isLoading) return <p className="text-sm text-slate-500">{t("common.loading")}</p>;
  const s = (servers.data ?? []).find((x) => x.id === id);
  if (servers.isError || !s) {
    return (
      <Card>
        <p role="alert" className="text-sm text-red-600">
          {servers.error instanceof Error ? servers.error.message : t("mcpDetail.notFound", { id })}
        </p>
        <Link to="/mcp" className="mt-2 inline-block text-sm text-accent hover:underline">
          {t("mcpDetail.back")}
        </Link>
      </Card>
    );
  }

  const raw = (entries.data?.items ?? []).find((e) => String(e.id) === id);
  const writable = canEdit && entries.data?.writable !== false;
  const pricingLabel = formatMcpPricing(s, symbol, t, tn);
  const connect = () => {
    window.location.href = `/admin/mcp/${encodeURIComponent(s.id)}/oauth/authorize`;
  };
  const connectUser = () => {
    window.location.href = `/admin/mcp/${encodeURIComponent(s.id)}/oauth/user/authorize`;
  };

  return (
    <div className="space-y-6">
      <div>
        <Link to="/mcp" className="text-sm text-accent hover:underline">
          {t("mcpDetail.back")}
        </Link>
      </div>

      <Card>
        <div className="flex flex-wrap items-start gap-4">
          <McpMonogram id={s.id} size="lg" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-xl font-semibold tracking-tight">{s.id}</h2>
              <RegionTag region={s.region} />
              <ReachableBadge reachable={s.reachable} />
              <Tag>{s.transport}</Tag>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="break-all font-mono">{s.base_url}</span>
              <CopyButton text={s.base_url} />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="rounded-sm border border-line px-2.5 py-1 text-xs text-slate-600 hover:bg-hover disabled:opacity-45"
              onClick={() => servers.refetch()}
              disabled={servers.isFetching}
            >
              {servers.isFetching ? t("mcp.probing") : t("mcp.reprobe")}
            </button>
            {writable && !editing && (
              <button
                type="button"
                className="rounded-sm bg-accent px-3 py-1 text-xs font-semibold text-slate-50 hover:bg-accent-600 disabled:opacity-45"
                onClick={() => setEditing(true)}
                disabled={!raw}
              >
                {t("mcp.edit")}
              </button>
            )}
            {writable && (
              <button
                type="button"
                className="px-2 py-1 text-xs text-red-600 hover:underline disabled:opacity-45"
                disabled={remove.isPending}
                onClick={async () => {
                  if ((await confirm({ title: t("mcp.confirmDelete", { id: s.id }), confirmLabel: t("confirm.remove"), danger: true }))) remove.mutate();
                }}
              >
                {t("mcp.delete")}
              </button>
            )}
          </div>
        </div>
        {canEdit && <ConfigWriteNotice reason={entries.data?.reason} />}
        {remove.isError && (
          <p role="alert" className="mt-3 text-sm text-red-600">
            {writeErrorMessage(remove.error, t, "mcp.deleteFailed")}
          </p>
        )}
      </Card>

      {writable && editing && raw && (
        <McpServerForm
          key={s.id}
          existing={raw}
          revision={entries.data?.revision}
          canReload={canReload}
          onClose={() => setEditing(false)}
        />
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <h3 className="mb-2 text-sm font-semibold">{t("mcpDetail.authSection")}</h3>
          <div className="text-sm">
            <Meta label={t("mcp.th.auth")}>
              <span className={s.auth_mode === "none" ? "text-slate-500" : undefined}>
                {t(AUTH_KEYS[s.auth_mode])}
              </span>
            </Meta>
            {s.auth_mode === "oauth_authorization_code" && (
              <Meta label={t("mcpDetail.deploymentConnection")}>
                <span className="inline-flex flex-wrap items-center justify-end gap-2">
                  <ConnectionBadge s={s} />
                  <button
                    type="button"
                    className="text-xs text-accent hover:underline"
                    onClick={connect}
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
                </span>
              </Meta>
            )}
            {s.auth_mode === "oauth_authorization_code" && isUser && (
              <Meta label={t("mcpDetail.userConnection")}>
                <span className="inline-flex flex-wrap items-center justify-end gap-2">
                  <UserConnectionBadge s={s} />
                  <button
                    type="button"
                    className="text-xs text-accent hover:underline"
                    onClick={connectUser}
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
                </span>
              </Meta>
            )}
          </div>
          {disconnect.isError && (
            <p className="mt-2 text-xs text-red-700">
              {disconnect.error instanceof Error ? disconnect.error.message : t("mcp.disconnectFailed")}
            </p>
          )}
          {userDisconnect.isError && (
            <p className="mt-2 text-xs text-red-700">
              {userDisconnect.error instanceof Error
                ? userDisconnect.error.message
                : t("mcp.userDisconnectFailed")}
            </p>
          )}
        </Card>

        <Card>
          <h3 className="mb-2 text-sm font-semibold">{t("mcpDetail.governanceSection")}</h3>
          <div className="text-sm">
            <Meta label={t("mcp.th.tools")}>
              <span title={s.allowed_tools.length ? s.allowed_tools.join(", ") : ""}>
                {s.allowed_tools.length
                  ? t("mcp.toolsAllowed", { count: s.allowed_tools.length })
                  : t("mcp.toolsAll")}
              </span>
            </Meta>
            {s.new_tools && (
              <Meta label={t("mcpDetail.newTools")}>
                <Tag>{s.new_tools}</Tag>
              </Meta>
            )}
            {s.on_tool_change && (
              <Meta label={t("mcpDetail.onToolChange")}>
                <Tag>{s.on_tool_change}</Tag>
              </Meta>
            )}
            <Meta label={t("mcp.th.pricing")}>
              <span title={JSON.stringify(s.tool_prices)}>{pricingLabel}</span>
            </Meta>
          </div>
        </Card>
      </div>

      {canEdit && (
        <Card>
          <h3 className="mb-3 text-sm font-semibold">{t("mcpDetail.toolsSection")}</h3>
          <McpToolsPanel serverId={s.id} canEdit={canEdit} embedded={false} />
        </Card>
      )}
    </div>
  );
}
