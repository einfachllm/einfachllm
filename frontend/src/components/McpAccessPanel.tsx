import { useQuery } from "@tanstack/react-query";
import { api, type McpAccessTool, type ToolAccessLayer } from "../api";
import { useT } from "../lib/i18n";
import { Card, rowCls, Th, THead } from "./ui";

// The effective-access view: every catalog tool with allowed/denied and WHICH
// LAYER decided — the answer to "why can't my agent see tool X" without
// reading four screens. Backed by GET /admin/api/keys/{id}/mcp-access, the
// same resolution ladder and per-policy verdicts the MCP gate runs.
//
// Pending and blocked catalog rows are deployment configuration: the backend
// hides them from readers without config:write, so the table here simply
// renders what the reader is allowed to see.

// Literal keys, so `useT`'s union type still checks them.
const SOURCE_LABEL = {
  attached: "mcpAccess.source.attached",
  none: "mcpAccess.source.none",
  key: "mcpAccess.source.key",
  user: "mcpAccess.source.user",
  default: "mcpAccess.source.default",
  unlimited: "mcpAccess.source.unlimited",
} as const;

function LayerLine({ label, layer }: { label: string; layer: ToolAccessLayer }) {
  const t = useT();
  const source = t(SOURCE_LABEL[layer.source]);
  return (
    <div className="flex justify-between gap-4 py-1">
      <span className="text-slate-500">{label}</span>
      <span className="text-right">
        {layer.name ? (
          <span className="font-mono text-xs">{layer.name}</span>
        ) : (
          <span className="text-xs text-slate-400">{t("mcpAccess.noPolicy")}</span>
        )}
        <span className="ml-1.5 text-xs text-slate-400">({source})</span>
      </span>
    </div>
  );
}

function StatusChip({ status }: { status: McpAccessTool["status"] }) {
  const cls =
    status === "approved"
      ? "bg-emerald-100 text-emerald-700"
      : status === "pending"
        ? "bg-amber-100 text-amber-700"
        : "bg-red-100 text-red-700";
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${cls}`}>{status}</span>
  );
}

export function McpAccessPanel({ keyId }: { keyId: string }) {
  const t = useT();
  const access = useQuery({
    queryKey: ["key-mcp-access", keyId],
    queryFn: () => api.keyMcpAccess(keyId),
    retry: false,
  });
  if (access.isLoading) {
    return (
      <Card>
        <p className="text-sm text-slate-500">{t("common.loading")}</p>
      </Card>
    );
  }
  if (access.isError || !access.data) {
    return (
      <Card>
        <p role="alert" className="text-sm text-red-600">
          {access.error?.message ?? t("common.failed")}
        </p>
      </Card>
    );
  }
  const { layers, tools } = access.data;
  return (
    <Card>
      <h3 className="mb-1 text-sm font-semibold">{t("mcpAccess.title")}</h3>
      <p className="mb-3 text-xs text-slate-500">{t("mcpAccess.intro")}</p>
      <div className="mb-3 text-sm">
        <LayerLine label={t("mcpAccess.layer.org")} layer={layers.org} />
        <LayerLine label={t("mcpAccess.layer.team")} layer={layers.team} />
        <LayerLine label={t("mcpAccess.layer.personal")} layer={layers.personal} />
      </div>
      {tools.length === 0 ? (
        <p className="text-sm text-slate-500">{t("mcpAccess.noTools")}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th>{t("mcpAccess.th.tool")}</Th>
              <Th>{t("mcpAccess.th.status")}</Th>
              <Th>{t("mcpAccess.th.verdict")}</Th>
              <Th>{t("mcpAccess.th.decidedBy")}</Th>
            </THead>
            <tbody>
              {tools.map((tool) => (
                <tr key={tool.tool} className={rowCls}>
                  <td className="py-1.5 font-mono text-xs">{tool.tool}</td>
                  <td className="py-1.5">
                    <StatusChip status={tool.status} />
                  </td>
                  <td className="py-1.5">
                    {tool.allowed ? (
                      <span className="text-xs font-medium text-emerald-700">
                        {t("mcpAccess.allowed")}
                      </span>
                    ) : (
                      <span className="text-xs font-medium text-red-700">
                        {t("mcpAccess.denied")}
                      </span>
                    )}
                  </td>
                  <td className="py-1.5 text-xs text-slate-500">
                    {tool.layer ? `${tool.layer}${tool.reason ? ` · ${tool.reason}` : ""}` : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
