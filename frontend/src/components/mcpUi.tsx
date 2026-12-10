import type { McpServerRow } from "../api";
import { useT, useTn, type MessageKey } from "../lib/i18n";

// Human labels for McpServerRow.auth_mode — message keys, translated at render
// (hooks stay inside components).
export const AUTH_KEYS: Record<McpServerRow["auth_mode"], MessageKey> = {
  none: "mcp.auth.none",
  api_key: "mcp.auth.apiKey",
  oauth_client_credentials: "mcp.auth.m2m",
  oauth_authorization_code: "mcp.auth.delegated",
};

/** A delegated server nobody has connected yet: its tools cannot be called. */
export const needsConnect = (s: McpServerRow) =>
  s.auth_mode === "oauth_authorization_code" && !s.connected;

// Deterministic editorial ink swatches for server monograms — zero external
// requests and zero persisted config fields, legible across all themes.
const MONOGRAM_SWATCHES = [
  "#006786", // deep cyan
  "#3b4a6b", // slate indigo
  "#2f6f68", // muted teal
  "#6d4478", // plum ink
  "#8c4a2f", // rust sienna
  "#44583c", // forest olive
  "#5a4a82", // violet slate
  "#2d2b2b", // charcoal ink
] as const;

function hashId(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** Two-character uppercase monogram derived from a server id (e.g. "jira-internal" -> "JI"). */
export function mcpInitials(id: string): string {
  const parts = id
    .trim()
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  const clean = parts[0] ?? id.trim();
  return clean.slice(0, 2).toUpperCase() || "MC";
}

/** Hostname (with port if non-default) from base_url, falling back to the raw string. */
export function mcpHost(baseUrl: string): string {
  try {
    const u = new URL(baseUrl);
    return u.host || baseUrl;
  } catch {
    return baseUrl;
  }
}

export function McpMonogram({
  id,
  size = "md",
}: {
  id: string;
  size?: "sm" | "md" | "lg";
}) {
  const bg = MONOGRAM_SWATCHES[hashId(id) % MONOGRAM_SWATCHES.length];
  const dims =
    size === "sm"
      ? "h-6 w-6 text-[10px]"
      : size === "lg"
        ? "h-10 w-10 text-sm"
        : "h-8 w-8 text-xs";
  return (
    <span
      aria-hidden="true"
      style={{ backgroundColor: bg, color: "#f8f8f8" }}
      className={
        "inline-flex shrink-0 items-center justify-center rounded-md font-mono font-semibold tracking-tight " +
        dims
      }
    >
      {mcpInitials(id)}
    </span>
  );
}

/** Format per-call pricing with up to 6 trimmed decimals so sub-cent prices don't round to 0.00. */
export function formatMcpPricing(
  s: McpServerRow,
  symbol: string,
  t: ReturnType<typeof useT>,
  tn: ReturnType<typeof useTn>,
): string {
  const overrides = Object.keys(s.tool_prices).length;
  if (s.tool_call_price == null && overrides === 0) return t("mcp.free");
  const price = (n: number) => symbol + n.toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
  const parts: string[] = [];
  if (s.tool_call_price != null) parts.push(t("mcp.perCall", { price: price(s.tool_call_price) }));
  if (overrides) parts.push(tn("mcp.overrides", overrides));
  return parts.join(" · ");
}

export function ReachableBadge({ reachable }: { reachable: boolean | null }) {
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

export function ConnectionBadge({ s }: { s: McpServerRow }) {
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
export function UserConnectionBadge({ s }: { s: McpServerRow }) {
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

/** Single-line card footer status: surfaces the most urgent operational signal first. */
export function McpCardStatus({
  s,
  pricingLabel,
}: {
  s: McpServerRow;
  pricingLabel: string;
}) {
  const t = useT();
  const isFree = s.tool_call_price == null && Object.keys(s.tool_prices).length === 0;
  const toolsHint = s.allowed_tools.length
    ? t("mcp.toolsAllowed", { count: s.allowed_tools.length })
    : t("mcp.toolsAll");
  const trailing = !isFree ? pricingLabel : toolsHint;

  if (s.reachable === false) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-red-700">
        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-red-600" />
        <span>{t("mcp.unreachable")}</span>
      </span>
    );
  }
  if (needsConnect(s)) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-amber-700">
        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-amber-500" />
        <span>{t("mcp.notConnected")}</span>
      </span>
    );
  }
  if (s.auth_mode === "oauth_authorization_code" && s.connected) {
    return (
      <span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-slate-600">
        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-green-600" />
        <span className="truncate">
          {s.user_connected
            ? `${t("mcp.connected")} · ${t("mcp.userConnected")}`
            : `${t("mcp.connected")} · ${trailing}`}
        </span>
      </span>
    );
  }
  if (s.auth_mode === "none") {
    return (
      <span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-slate-500">
        <span
          aria-hidden="true"
          className={
            "h-2 w-2 shrink-0 rounded-full " +
            (s.reachable ? "bg-green-600" : "bg-slate-400")
          }
        />
        <span className="truncate">
          {t("mcp.auth.none")} · {trailing}
        </span>
      </span>
    );
  }
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-slate-600">
      <span
        aria-hidden="true"
        className={
          "h-2 w-2 shrink-0 rounded-full " +
          (s.reachable ? "bg-green-600" : "bg-slate-400")
        }
      />
      <span className="truncate">
        {t(AUTH_KEYS[s.auth_mode])} · {trailing}
      </span>
    </span>
  );
}
