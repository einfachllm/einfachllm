import { type QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Component, lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { api } from "./api";
import { BrandMark } from "./components/BrandMark";
import { extensionRegistry } from "./lib/extensionRegistry";
import type { ExtensionNavGroup } from "./lib/extensions";
import { clearPlaygroundKey } from "./lib/playgroundKey";
import { clearConversations } from "./lib/playgroundStorage";
import {
  applyTheme,
  LANGS,
  loadTheme,
  setupDismissed,
  subscribeSetupDismissed,
  THEMES,
  type Lang,
  type Theme,
} from "./lib/prefs";
import { useLang, useT, type MessageKey } from "./lib/i18n";
import { hiddenFor, hiddenPages, type PageId } from "./lib/pages";
import { Invite } from "./pages/Invite";
import { Login } from "./pages/Login";
import { SkillsPanel } from "./components/SkillsPanel";
import { confirmLeave } from "./components/form";
import { Tag } from "./components/ui";

const Audit = lazy(() => import("./pages/Audit").then(module => ({ default: module.Audit })));
const ConfigEditor = lazy(() => import("./pages/ConfigEditor").then(module => ({ default: module.ConfigEditor })));
const Settings = lazy(() => import("./pages/Settings").then(module => ({ default: module.Settings })));
const Dashboard = lazy(() => import("./pages/Dashboard").then(module => ({ default: module.Dashboard })));
const KeyDetail = lazy(() => import("./pages/KeyDetail").then(module => ({ default: module.KeyDetail })));
const Keys = lazy(() => import("./pages/Keys").then(module => ({ default: module.Keys })));
const Hardware = lazy(() => import("./pages/Hardware").then(module => ({ default: module.Hardware })));
const McpServerDetail = lazy(() => import("./pages/McpServerDetail").then(module => ({ default: module.McpServerDetail })));
const McpServers = lazy(() => import("./pages/McpServers").then(module => ({ default: module.McpServers })));
const ModelDetail = lazy(() => import("./pages/ModelDetail").then(module => ({ default: module.ModelDetail })));
const Models = lazy(() => import("./pages/Models").then(module => ({ default: module.Models })));
const OrgDetail = lazy(() => import("./pages/OrgDetail").then(module => ({ default: module.OrgDetail })));
const Orgs = lazy(() => import("./pages/Orgs").then(module => ({ default: module.Orgs })));
const Performance = lazy(() => import("./pages/Performance").then(module => ({ default: module.Performance })));
const Compliance = lazy(() => import("./pages/Compliance").then(module => ({ default: module.Compliance })));
const Governance = lazy(() => import("./pages/Governance").then(module => ({ default: module.Governance })));
const Policies = lazy(() => import("./pages/Policies").then(module => ({ default: module.Policies })));
const PolicyDetail = lazy(() => import("./pages/PolicyDetail").then(module => ({ default: module.PolicyDetail })));
const ProviderDetail = lazy(() => import("./pages/ProviderDetail").then(module => ({ default: module.ProviderDetail })));
const Providers = lazy(() => import("./pages/Providers").then(module => ({ default: module.Providers })));
const Requests = lazy(() => import("./pages/Requests").then(module => ({ default: module.Requests })));
const Sessions = lazy(() => import("./pages/Sessions").then(module => ({ default: module.Sessions })));
const Setup = lazy(() => import("./pages/Setup").then(module => ({ default: module.Setup })));
const TeamDetail = lazy(() => import("./pages/TeamDetail").then(module => ({ default: module.TeamDetail })));
const Teams = lazy(() => import("./pages/Teams").then(module => ({ default: module.Teams })));
const Security = lazy(() => import("./pages/Security").then(module => ({ default: module.Security })));
const Usage = lazy(() => import("./pages/Usage").then(module => ({ default: module.Usage })));
const Users = lazy(() => import("./pages/Users").then(module => ({ default: module.Users })));
const Playground = lazy(() => import("./pages/Playground").then(module => ({ default: module.Playground })));

class RouteErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div role="alert">
          <p>The page could not be loaded.</p>
          <button type="button" onClick={() => window.location.reload()}>
            Reload
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

// Each area names the permission that unlocks it. The server enforces the same
// permission on its endpoints (403), so hiding here is UX, not security.
// Five task-oriented areas keep protocol details out of the primary navigation.
// Labels/descriptions are message keys, translated at render; desc becomes the
// nav link's title tooltip.
type NavItem = {
  // The page id `access.admin_ui.hidden_pages` names (lib/pages.ts).
  id: PageId;
  to: string;
  icon: NavIconName;
  labelKey: MessageKey;
  // One permission, or a list of which any one unlocks the item (an overview
  // page whose cards are each gated by their own permission).
  perm: string | string[];
  descKey: MessageKey;
  /** Marked in the navigation and next to the page title. */
  experimental?: boolean;
};
// Any of these unlocks the governance overview; each of its cards checks its own.
const GOVERNANCE_PERMS = ["tenancy:read", "keys:read", "policies:read", "audit:read"];
const NAV_GROUPS: { titleKey: MessageKey; items: NavItem[] }[] = [
  {
    titleKey: "nav.group.overview",
    items: [
      { id: "dashboard", to: "/", icon: "dashboard", labelKey: "nav.dashboard", perm: "analytics:read", descKey: "nav.dashboard.desc" },
      {
        id: "performance",
        to: "/performance",
        icon: "performance",
        labelKey: "nav.performance",
        perm: "analytics:read",
        descKey: "nav.performance.desc",
      },
    ],
  },
  {
    titleKey: "nav.group.traffic",
    items: [
      { id: "usage", to: "/usage", icon: "usage", labelKey: "nav.usage", perm: "costs:read", descKey: "nav.usage.desc" },
      { id: "requests", to: "/requests", icon: "requests", labelKey: "nav.requests", perm: "costs:read", descKey: "nav.requests.desc" },
      { id: "sessions", to: "/sessions", icon: "sessions", labelKey: "nav.sessions", perm: "costs:read", descKey: "nav.sessions.desc" },
    ],
  },
  {
    titleKey: "nav.group.gateway",
    items: [
      { id: "models", to: "/models", icon: "models", labelKey: "nav.models", perm: "catalog:read", descKey: "nav.models.desc" },
      {
        id: "providers",
        to: "/providers",
        icon: "providers",
        labelKey: "nav.providers",
        perm: "providers:read",
        descKey: "nav.providers.desc",
      },
      {
        id: "hardware",
        to: "/hardware",
        icon: "hardware",
        labelKey: "nav.hardware",
        perm: "providers:read",
        descKey: "nav.hardware.desc",
        experimental: true,
      },
      { id: "mcp", to: "/mcp", icon: "mcp", labelKey: "nav.mcp", perm: "providers:read", descKey: "nav.mcp.desc" },
      {
        id: "playground",
        to: "/playground",
        icon: "playground",
        labelKey: "nav.playground",
        perm: "playground:use",
        descKey: "nav.playground.desc",
      },
    ],
  },
  {
    // Who can do what, and what happened: every access and governance page in
    // one group, led by the overview that counts what needs attention.
    titleKey: "nav.group.access",
    items: [
      {
        id: "governance",
        to: "/governance",
        icon: "governance",
        labelKey: "nav.governance",
        perm: GOVERNANCE_PERMS,
        descKey: "nav.governance.desc",
      },
      { id: "orgs", to: "/orgs", icon: "orgs", labelKey: "nav.orgs", perm: "tenancy:read", descKey: "nav.orgs.desc" },
      { id: "users", to: "/users", icon: "users", labelKey: "nav.users", perm: "tenancy:read", descKey: "nav.users.desc" },
      { id: "teams", to: "/teams", icon: "teams", labelKey: "nav.teams", perm: "tenancy:read", descKey: "nav.teams.desc" },
      { id: "keys", to: "/keys", icon: "keys", labelKey: "nav.keys", perm: "keys:read", descKey: "nav.keys.desc" },
      {
        id: "policies",
        to: "/policies",
        icon: "policies",
        labelKey: "nav.policies",
        perm: "policies:read",
        descKey: "nav.policies.desc",
      },
      { id: "audit", to: "/audit", icon: "audit", labelKey: "nav.audit", perm: "audit:read", descKey: "nav.audit.desc" },
      { id: "compliance", to: "/compliance", icon: "compliance", labelKey: "nav.compliance", perm: "tenancy:read", descKey: "nav.compliance.desc" },
    ],
  },
  {
    titleKey: "nav.group.settings",
    items: [
      { id: "setup", to: "/setup", icon: "setup", labelKey: "nav.setup", perm: "reload:write", descKey: "nav.setup.desc" },
      { id: "skills", to: "/skills", icon: "mcp", labelKey: "nav.skills", perm: "config:write", descKey: "nav.skills.desc" },
      { id: "settings", to: "/settings", icon: "settings", labelKey: "nav.settings", perm: "config:write", descKey: "nav.settings.desc" },
      { id: "config", to: "/config", icon: "config", labelKey: "nav.config", perm: "config:write", descKey: "nav.config.desc" },
    ],
  },
];
const ALL_NAV = NAV_GROUPS.flatMap((g) => g.items);

// One 15px line glyph per destination: a rail of nineteen labels is read, a
// rail with a mark per row is scanned. Keys are the `icon` fields in NAV_GROUPS.
const NAV_ICON_PATHS = {
  dashboard: "M2.6 2.6h4.1v4.1H2.6zM9.3 2.6h4.1v4.1H9.3zM2.6 9.3h4.1v4.1H2.6zM9.3 9.3h4.1v4.1H9.3z",
  performance: "M1.8 10.6h3l2-6.2 2.4 8 2-4.6h3.2",
  usage: "M2.8 4.4h9.2a1.2 1.2 0 0 1 1.2 1.2v4.8a1.2 1.2 0 0 1-1.2 1.2H2.8zM2.8 6.9h10.4M10.6 9.3h.01",
  requests: "M2.6 4.2h10.8M2.6 8h10.8M2.6 11.8h6.4",
  sessions: "M8 2.6 2.7 5.3 8 8l5.3-2.7M2.7 8.3 8 11l5.3-2.7",
  audit: "M4.2 2.6h6.2a1 1 0 0 1 1 1v9.8l-4.1-2.3-4.1 2.3V3.6a1 1 0 0 1 1-1z",
  models: "M8 2.3 13.2 5v6L8 13.7 2.8 11V5zM2.8 5 8 7.7 13.2 5M8 7.7v6",
  providers: "M5.6 2.6v3.2M10.4 2.6v3.2M4.2 5.8h7.6v2.1a3.8 3.8 0 0 1-7.6 0zM8 11.7v1.7",
  hardware:
    "M5.8 5.8h4.4v4.4H5.8zM7 2.6v3.2M9 2.6v3.2M7 10.2v3.2M9 10.2v3.2M2.6 7h3.2M2.6 9h3.2M10.2 7h3.2M10.2 9h3.2",
  mcp: "M8 2.7a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6zM3.6 10.7a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6zM12.4 10.7a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6zM7.2 5.3 4.4 10.3M8.8 5.3l2.8 5",
  policies: "M8 3.1v9.9M4.3 5.3h7.4M4.3 5.3 2.5 9.3h3.6zM11.7 5.3 9.9 9.3h3.6zM5.7 13h4.6",
  playground: "M8 1.9a6.1 6.1 0 1 0 0 12.2A6.1 6.1 0 0 0 8 1.9zM6.7 5.6 10.2 8l-3.5 2.4z",
  keys: "M10 2.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4zM7.6 7.6 3.4 11.8M5.6 9.8l1.1 1.1M4.2 11.2l1.1 1.1",
  teams:
    "M5.7 7.1a2.1 2.1 0 1 0 0-4.2 2.1 2.1 0 0 0 0 4.2zM2 13c0-2.1 1.6-3.4 3.7-3.4S9.4 10.9 9.4 13M11 3.3a1.9 1.9 0 0 1 0 3.6M11.6 9.6c1.4.4 2.3 1.5 2.3 3.4",
  users: "M8 7.3a2.4 2.4 0 1 0 0-4.8 2.4 2.4 0 0 0 0 4.8zM3.4 13.5c0-2.4 2-4.1 4.6-4.1s4.6 1.7 4.6 4.1",
  setup: "M8 2.4 9.5 5.7l3.5.4-2.6 2.4.7 3.4L8 10.2l-3.1 1.7.7-3.4L3 6.1l3.5-.4z",
  settings: "M2.6 5.2h10.8M2.6 10.8h10.8M5.9 3.6v3.2M10.1 9.2v3.2",
  governance: "M2.6 2.6h10.8v10.8H2.6zM2.6 6.2h10.8M6.2 6.2v7.2",
  orgs: "M3.4 13.4V4.4L8 2.4l4.6 2v9M1.8 13.4h12.4M5.6 6.4h1.1M9.3 6.4h1.1M5.6 8.8h1.1M9.3 8.8h1.1M6.9 13.4v-2.5h2.2v2.5",
  compliance: "M8 2.3 3.3 4.1v4c0 2.9 1.9 5 4.7 6 2.8-1 4.7-3.1 4.7-6v-4zM6.1 7.9l1.5 1.5 2.5-2.7",
  config: "M4.2 2.6h5.1L11.7 5v8.4H4.2zM9.3 2.6v2.6h2.4M6.2 8h3.6M6.2 10.3h3.6",
} as const;
type NavIconName = keyof typeof NAV_ICON_PATHS;

function NavIcon({ name, className = "" }: { name: NavIconName; className?: string }) {
  return (
    <svg
      width="15"
      height="15"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={"shrink-0 " + className}
    >
      <path d={NAV_ICON_PATHS[name]} />
    </svg>
  );
}

/** The group's styling hook (`overview`, `traffic`, …): a scheme may give
 * each navigation group its own ink; none does today. */
function groupInk(titleKey: MessageKey): string {
  return titleKey.slice(titleKey.lastIndexOf(".") + 1);
}

/** A nav item owns its own path and every detail path under it
 * (`/keys/:id`, `/teams/:id`), so the sidebar and the page title still say
 * where a detail view belongs. */
function navMatches(to: string, pathname: string): boolean {
  return pathname === to || pathname.startsWith(to + "/");
}

function allowed(perms: Record<string, string> | null | undefined, perm: string | string[]): boolean {
  return !!perms && (typeof perm === "string" ? [perm] : perm).some((p) => p in perms);
}

/** Collapse control of the rail: the panel glyph, not a hamburger — the button
 * folds the rail away, it does not open a menu. */
function MenuIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <rect x="2.2" y="3.2" width="11.6" height="9.6" rx="1" stroke="currentColor" strokeWidth="1.3" />
      <path d="M6.4 3.2v9.6" stroke="currentColor" strokeWidth="1.3" />
    </svg>
  );
}

function SignOutIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M10.2 3.4H4.6v9.2h5.6M7.8 8h5.4M11.4 6.1 13.2 8l-1.8 1.9" />
    </svg>
  );
}

/** Each language in its own words, so it is found whatever the UI speaks. */
const LANG_NAMES: Record<Lang, { short: string; name: string }> = {
  en: { short: "EN", name: "English" },
  de: { short: "DE", name: "Deutsch" },
  zh: { short: "中", name: "简体中文" },
};

/** Sidebar preference block: color scheme (pure CSS via data-theme, no context
 * needed) and UI language (context — switching rerenders the tree). */
function PrefsPicker() {
  const t = useT();
  const { lang, setLang } = useLang();
  const [theme, setTheme] = useState<Theme>(loadTheme);
  // One row, two compact controls: the footer is the height budget the
  // destination list spends, so the preferences do not get captions.
  return (
    <div className="mt-2 flex items-center gap-1.5 px-0.5">
      <label
        title={t("shell.theme")}
        className="relative flex min-w-0 items-center gap-1 rounded-sm border border-line px-1.5 py-1 text-[10.5px] text-slate-500 hover:bg-hover"
      >
        <svg
          width="11"
          height="11"
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
        >
          <path d="M8 3.1a4.9 4.9 0 1 0 0 9.8 4.9 4.9 0 0 0 0-9.8zM8 1.4v1.1M8 13.5v1.1M1.4 8h1.1M13.5 8h1.1M3.2 3.2l.8.8M12 12l.8.8M12.8 3.2 12 4M4 12l-.8.8" />
        </svg>
        <select
          aria-label={t("shell.theme")}
          value={theme}
          onChange={(e) => {
            const next = e.target.value as Theme;
            setTheme(next);
            applyTheme(next);
          }}
          className="w-[66px] cursor-pointer appearance-none bg-transparent text-[10.5px] text-slate-600 outline-none"
        >
          {THEMES.map((id) => (
            <option key={id} value={id}>
              {t(`theme.${id}` as MessageKey)}
            </option>
          ))}
        </select>
        <svg
          width="8"
          height="8"
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
          className="pointer-events-none"
        >
          <path d="M4.5 6.5 8 10l3.5-3.5" />
        </svg>
      </label>
      <span
        role="group"
        aria-label={t("shell.language")}
        className="ml-auto inline-flex shrink-0 overflow-hidden rounded-sm border border-line text-[10.5px]"
      >
        {LANGS.map((id, i) => (
          <button
            key={id}
            type="button"
            aria-pressed={lang === id}
            aria-label={LANG_NAMES[id].name}
            title={LANG_NAMES[id].name}
            onClick={() => setLang(id)}
            className={
              (i > 0 ? "border-l border-line " : "") +
              "px-1.5 py-[3px] " +
              (lang === id ? "bg-selected font-semibold text-on-selected" : "text-slate-600 hover:bg-hover")
            }
          >
            {LANG_NAMES[id].short}
          </button>
        ))}
      </span>
    </div>
  );
}

const SIDEBAR_STORAGE_KEY = "sidebar-open";
const NAV_COLLAPSED_KEY = "nav-collapsed";

/** Groups the user folded away. Every group starts open: a function hidden
 * behind a closed group is a function nobody finds. */
function readCollapsed(): Set<string> {
  try {
    const raw = localStorage.getItem(NAV_COLLAPSED_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    if (Array.isArray(parsed)) return new Set(parsed.filter((v) => typeof v === "string"));
  } catch {
    // Storage is optional (private mode, disabled storage, a corrupt value).
  }
  return new Set();
}

function writeCollapsed(collapsed: Set<string>) {
  try {
    localStorage.setItem(NAV_COLLAPSED_KEY, JSON.stringify([...collapsed]));
  } catch {
    // ignore write failures
  }
}

/** Case- and accent-insensitive, so "Schlussel" finds "Schlüssel". */
function fold(text: string): string {
  return text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

/** True while focus is in a text field, where "/" must type a slash. */
function typingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName);
}

function readSidebarOpen(): boolean {
  try {
    const stored = localStorage.getItem(SIDEBAR_STORAGE_KEY);
    if (stored !== null) return stored !== "closed";
  } catch {
    // fall through to the width heuristic
  }
  // No stored preference: open on desktop, closed on small screens (where the
  // rail renders as an overlay and would cover the content).
  return window.matchMedia("(min-width: 1024px)").matches;
}

/** True while the sidebar renders as a mobile overlay (below lg). */
function isOverlayViewport(): boolean {
  return window.matchMedia("(max-width: 1023.98px)").matches;
}

function Sidebar({
  perms,
  hidden,
  kind,
  userId,
  role,
  teamRoles,
  sso,
  onClose,
  searchRef,
}: {
  perms: Record<string, string>;
  /** Pages the admin hid for the instance: left out like a missing permission. */
  hidden: ReadonlySet<PageId>;
  kind: "master" | "user";
  userId: string | null;
  role: string | null;
  teamRoles: Record<string, string>;
  sso: boolean;
  onClose: () => void;
  /** Owned by Shell, whose shortcut listener outlives a closed sidebar. */
  searchRef: React.RefObject<HTMLInputElement | null>;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState<Set<string>>(readCollapsed);
  const [query, setQuery] = useState("");
  const navRef = useRef<HTMLElement | null>(null);
  // Keep the current page's entry in view: on a short window the last group
  // (Settings, Config) sits below the rail's fold, and a highlighted entry
  // nobody can see does not say where you are.
  useEffect(() => {
    navRef.current
      ?.querySelector<HTMLElement>('[aria-current="page"]')
      ?.scrollIntoView({ block: "nearest" });
  }, [pathname]);
  const toggleGroup = (key: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      writeCollapsed(next);
      return next;
    });
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      clearPlaygroundKey();
      clearConversations();
      clearCachedUserData(queryClient);
    },
  });

  // SSO sessions log out via POST /admin/sso/logout (CSRF-protected) and
  // follow the returned RP-initiated IdP logout URL.
  const signOut = () => {
    if (sso) {
      clearPlaygroundKey();
      clearConversations();
      void api
        .ssoLogout()
        .then((res) => {
          window.location.assign(res.redirect_url || "/admin/app");
        })
        .catch(() => {
          window.location.assign("/admin/app");
        });
    } else {
      logout.mutate();
    }
  };

  // A search matches the page name and its one-line description, so "budget"
  // finds Policies and Teams even though neither is called that.
  const needle = fold(query.trim());
  const matches = (n: NavItem) =>
    !needle || fold(`${t(n.labelKey)} ${t(n.descKey)}`).includes(needle);
  const activeFeatures = meta.data?.features;
  const groups = NAV_GROUPS.map((g) => ({
    ...g,
    items: g.items.filter((n) => allowed(perms, n.perm) && !hidden.has(n.id) && matches(n)),
    extItems: extensionRegistry
      .navItemsFor(g.titleKey as ExtensionNavGroup, activeFeatures)
      .filter(
        (n) =>
          allowed(perms, n.perm) &&
          (!needle || fold(`${n.label} ${n.description ?? ""}`).includes(needle)),
      ),
  })).filter((g) => g.items.length > 0 || g.extItems.length > 0);
  const firstMatch = groups[0]?.items[0] ?? groups[0]?.extItems[0];

  const perTeam = Object.entries(teamRoles)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([team, r]) => `${team}: ${r}`);

  // Identity footer: the rail carries who you are and how you leave. `master`
  // is the master-key mode, which has no user record behind it.
  const name = kind === "master" ? "master" : (userId ?? "?");
  const initials =
    name
      .split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean)
      .map((part) => part[0])
      .slice(0, 2)
      .join("")
      .toUpperCase() || "?";

  return (
    <aside className="rail flex w-[214px] shrink-0 flex-col overflow-hidden bg-rail max-lg:fixed max-lg:inset-y-0 max-lg:left-0 max-lg:z-40 lg:sticky lg:top-0 lg:h-screen">
      <div className="flex items-center gap-2 px-3 pb-2.5 pt-4">
        <BrandMark size={20} />
        <span className="text-[19px] font-semibold tracking-tight [font-family:var(--font-display)]">
          einfach<span className="text-accent">llm</span>
        </span>
        <span className="text-[10px] text-slate-500">v{meta.data?.version ?? "…"}</span>
        <button
          onClick={onClose}
          aria-label={t("shell.collapseMenu")}
          title={t("shell.collapseMenu")}
          className="ml-auto shrink-0 rounded-sm p-1 text-slate-500 hover:bg-hover hover:text-slate-900"
        >
          <MenuIcon />
        </button>
      </div>
      <div className="px-3 pb-3">
        <div className="relative">
          <input
            ref={searchRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && firstMatch && !e.nativeEvent.isComposing) {
                const to = firstMatch.to;
                setQuery("");
                searchRef.current?.blur();
                if (isOverlayViewport()) onClose();
                // Programmatic, so the forms' link guard does not see it:
                // ask here before a form's unsaved input is thrown away.
                void confirmLeave().then((ok) => ok && navigate(to));
              } else if (e.key === "Escape") {
                setQuery("");
                searchRef.current?.blur();
              }
            }}
            placeholder={t("shell.searchPlaceholder")}
            aria-label={t("shell.search")}
            aria-keyshortcuts="/ Control+K"
            className="w-full rounded-sm bg-hover-soft px-2.5 py-1.5 pr-7 text-[12.5px] outline-none placeholder:text-ink-65 hover:bg-hover focus:bg-hover"
          />
          {/* The shortcut the Shell listener binds; a hint, not a control. */}
          <kbd
            aria-hidden="true"
            className="pointer-events-none absolute right-1.5 top-1/2 -translate-y-1/2 rounded-sm border border-line-soft px-1 text-[10px] leading-4 text-slate-400"
          >
            /
          </kbd>
        </div>
      </div>
      {/* Only the destinations scroll: the mark, the search and the identity
          block stay put. The bar is suppressed; the fade marks the cut when the
          window is too short for every group. */}
      <div className="relative min-h-0 flex-1">
        <nav
          ref={navRef}
          className="nav-scroll h-full space-y-2 overflow-y-auto px-3 pb-6"
          aria-label={t("shell.navigation")}
        >
          {groups.length === 0 && (
            <p className="px-2 text-[13px] text-slate-500">{t("shell.searchNoMatch")}</p>
          )}
          {groups.map((g) => {
            // A search shows every match, whatever was folded away before.
            const expanded = needle !== "" || !collapsed.has(g.titleKey);
            return (
              <div key={g.titleKey} data-group-ink={groupInk(g.titleKey)}>
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => toggleGroup(g.titleKey)}
                  className="nav-group-title flex w-full items-center gap-1 px-2 pb-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500 hover:text-slate-900"
                >
                  <svg
                    width="9"
                    height="9"
                    viewBox="0 0 16 16"
                    fill="none"
                    aria-hidden="true"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    className={"shrink-0 transition-transform " + (expanded ? "rotate-90" : "")}
                  >
                    <path d="M5.5 3.5 10.5 8l-5 4.5" />
                  </svg>
                  {t(g.titleKey)}
                </button>
                {expanded &&
                  g.items.map((n) => {
                    const active = navMatches(n.to, pathname);
                    return (
                      <Link
                        key={n.to}
                        to={n.to}
                        title={t(n.descKey)}
                        aria-current={active ? "page" : undefined}
                        onClick={() => {
                          setQuery("");
                          if (isOverlayViewport()) onClose();
                        }}
                        className={
                          "nav-link flex h-7 scroll-my-8 items-center gap-2 rounded-sm px-2 text-[13.5px] " +
                          (active
                            ? "bg-selected font-semibold text-on-selected"
                            : "hover:bg-hover")
                        }
                      >
                        <NavIcon
                          name={n.icon}
                          className={active ? "text-accent" : "text-slate-400"}
                        />
                        <span className="truncate">{t(n.labelKey)}</span>
                        {n.experimental && (
                          <span className="ml-auto shrink-0 text-[10px] font-normal text-slate-500">
                            {t("common.experimental")}
                          </span>
                        )}
                      </Link>
                    );
                  })}
                {expanded &&
                  g.extItems.map((n) => {
                    const active = navMatches(n.to, pathname);
                    return (
                      <Link
                        key={n.to}
                        to={n.to}
                        title={n.description}
                        aria-current={active ? "page" : undefined}
                        onClick={() => {
                          setQuery("");
                          if (isOverlayViewport()) onClose();
                        }}
                        className={
                          "nav-link flex h-7 scroll-my-8 items-center gap-2 rounded-sm px-2 text-[13.5px] " +
                          (active
                            ? "bg-selected font-semibold text-on-selected"
                            : "hover:bg-hover")
                        }
                      >
                        <NavIcon
                          name={n.icon ?? "usage"}
                          className={active ? "text-accent" : "text-slate-400"}
                        />
                        <span className="truncate">{n.label}</span>
                        {n.badge && (
                          <span className="ml-auto shrink-0 text-[10px] font-normal text-slate-500">
                            {n.badge}
                          </span>
                        )}
                      </Link>
                    );
                  })}
              </div>
            );
          })}
        </nav>
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-6 bg-gradient-to-t from-rail to-transparent" />
      </div>
      <div className="shrink-0 border-t border-line-soft px-3 pb-2 pt-2.5">
        <div className="flex items-center gap-2 px-0.5">
          <span
            aria-hidden="true"
            className="grid h-[26px] w-[26px] shrink-0 place-items-center rounded-full bg-accent text-[11px] font-semibold text-slate-50 [font-family:var(--font-display)]"
          >
            {initials}
          </span>
          <div className="min-w-0 leading-tight">
            <div className="truncate text-[12.5px] font-semibold" title={name}>
              {name}
            </div>
            <div className="flex items-center gap-1 text-[10.5px] text-slate-500">
              {role && <span className="truncate">{role} ·</span>}
              <Link to="/security" className="truncate text-accent hover:underline">
                {t("nav.security")}
              </Link>
            </div>
          </div>
          <button
            onClick={signOut}
            aria-label={t("shell.signOut")}
            title={t("shell.signOut")}
            className="ml-auto shrink-0 rounded-sm p-1 text-slate-400 hover:bg-hover hover:text-slate-900"
          >
            <SignOutIcon />
          </button>
        </div>
        {/* A role held in one team only (#7) — without this line a per-team
            team_admin reads their session as a plain "member". */}
        {perTeam.length > 0 && (
          <div className="truncate px-0.5 pt-1 text-[10px] text-slate-500" title={perTeam.join(", ")}>
            {perTeam.join(", ")}
          </div>
        )}
        <PrefsPicker />
        {/* Attribution and source offer the NOTICE's AGPL section 7(b) term
            requires every distributed or network-facing version to keep. */}
        <p className="px-0.5 pt-2 text-[10px] leading-tight text-slate-500">
          einfachllm ·{" "}
          <a
            href="https://www.gnu.org/licenses/agpl-3.0.html"
            target="_blank"
            rel="noreferrer"
            className="hover:underline"
          >
            AGPL-3.0
          </a>{" "}
          ·{" "}
          <a
            href="https://github.com/einfachllm/einfachllm"
            target="_blank"
            rel="noreferrer"
            className="text-accent hover:underline"
          >
            {t("shell.sourceCode")}
          </a>
        </p>
      </div>
    </aside>
  );
}

/** Drop cached queries and mutations an account could have populated while
 * keeping the root session/setup reads mounted and refetched. */
function clearCachedUserData(queryClient: QueryClient) {
  queryClient.removeQueries({
    predicate: (q) => q.queryKey[0] !== "session" && q.queryKey[0] !== "setup-status",
  });
  queryClient.getMutationCache().clear();
  queryClient.invalidateQueries({ queryKey: ["session"] });
  queryClient.invalidateQueries({ queryKey: ["setup-status"] });
}

function NoAccess({
  userId,
  role,
  sso,
}: {
  userId: string | null;
  role: string | null;
  sso: boolean;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      clearPlaygroundKey();
      clearConversations();
      clearCachedUserData(queryClient);
    },
  });
  const signOut = () => {
    if (sso) {
      clearPlaygroundKey();
      clearConversations();
      void api
        .ssoLogout()
        .then((res) => {
          window.location.assign(res.redirect_url || "/admin/app");
        })
        .catch(() => {
          window.location.assign("/admin/app");
        });
    } else {
      logout.mutate();
    }
  };

  // Whole-sentence variants instead of spliced fragments — German word order
  // does not survive mid-sentence conditionals.
  const body =
    userId && role
      ? t("noaccess.bodyUserRole", { user: userId, role })
      : userId
        ? t("noaccess.bodyUser", { user: userId })
        : t("noaccess.body");

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 px-6 text-slate-900">
      <div className="max-w-md text-center">
        <h1 className="text-[23px] font-semibold">{t("noaccess.title")}</h1>
        <p className="mt-3 text-sm text-slate-600">{body}</p>
        <button onClick={signOut} className="mt-6 text-sm text-accent hover:underline">
          {t("shell.signOut")}
        </button>
      </div>
    </div>
  );
}

function Shell({
  perms,
  hidden,
  kind,
  userId,
  role,
  teamRoles,
  sso,
  children,
}: {
  perms: Record<string, string>;
  hidden: ReadonlySet<PageId>;
  kind: "master" | "user";
  userId: string | null;
  role: string | null;
  teamRoles: Record<string, string>;
  sso: boolean;
  children: React.ReactNode;
}) {
  const t = useT();
  const { pathname } = useLocation();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const matchedBuiltIn = ALL_NAV.find((n) => navMatches(n.to, pathname));
  const matchedExt = extensionRegistry
    .allNavItems(meta.data?.features)
    .filter((n) => navMatches(n.to, pathname))
    .sort((a, b) => b.to.length - a.to.length)[0];
  // Prefer the more specific path prefix so an extension under `/usage/...`
  // wins over built-in `/usage`.
  const preferExt =
    matchedExt !== undefined &&
    (matchedBuiltIn === undefined || matchedExt.to.length > matchedBuiltIn.to.length);
  const current = preferExt ? undefined : matchedBuiltIn;
  const currentExt = preferExt ? matchedExt : undefined;
  const titleKey = current?.labelKey;
  const title = titleKey
    ? t(titleKey)
    : currentExt
      ? currentExt.label
      : pathname === "/security"
        ? t("nav.security")
        : t("shell.admin");
  // The section kicker provides location without decorative masthead chrome.
  const groupTitleKey = current
    ? NAV_GROUPS.find((g) => g.items.some((n) => n.id === current.id))?.titleKey
    : currentExt?.group;
  const [sidebarOpen, setSidebarOpen] = useState(readSidebarOpen);

  const setOpen = (open: boolean) => {
    setSidebarOpen(open);
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, open ? "open" : "closed");
    } catch {
      // ignore write failures (private mode, disabled storage)
    }
  };

  // "/" and Ctrl/Cmd+K jump to the page search from anywhere in the app. The
  // listener lives here, not in Sidebar, so it also works while the sidebar is
  // closed: it opens the sidebar and focuses the field once it has mounted.
  const searchRef = useRef<HTMLInputElement>(null);
  const focusPending = useRef(false);
  const focusSearch = () => {
    searchRef.current?.focus();
    searchRef.current?.select();
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const slash = e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !typingTarget(e.target);
      const palette = e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey);
      if (!slash && !palette) return;
      e.preventDefault();
      if (searchRef.current) {
        focusSearch();
      } else {
        focusPending.current = true;
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (sidebarOpen && focusPending.current) {
      focusPending.current = false;
      focusSearch();
    }
  }, [sidebarOpen]);

  return (
    <div className="app-shell flex min-h-screen bg-slate-50 text-slate-900">
      {sidebarOpen && (
        <>
          {/* Backdrop for the mobile overlay rail; inert on desktop. */}
          <div
            className="fixed inset-0 z-30 bg-slate-950/40 lg:hidden"
            onClick={() => setOpen(false)}
            aria-hidden="true"
          />
          <Sidebar
            perms={perms}
            hidden={hidden}
            kind={kind}
            userId={userId}
            role={role}
            teamRoles={teamRoles}
            sso={sso}
            onClose={() => setOpen(false)}
            searchRef={searchRef}
          />
        </>
      )}
      <main className="min-w-0 flex-1 overflow-x-hidden px-6 py-6 lg:px-10">
        <header className="page-head mb-8 border-b border-line pb-4">
          <div className="flex items-end justify-between gap-3">
            <div className="flex items-center gap-3">
              {!sidebarOpen && (
                <button
                  onClick={() => setOpen(true)}
                  aria-label={t("shell.openMenu")}
                  title={t("shell.openMenu")}
                  className="shrink-0 rounded-sm p-1.5 text-slate-500 hover:bg-hover hover:text-slate-900"
                >
                  <MenuIcon />
                </button>
              )}
              <div>
                {groupTitleKey && (
                  <div data-group-ink={groupInk(groupTitleKey)}
                    className="nav-group-title text-[10px] uppercase tracking-[0.15em] text-accent">
                    {t(groupTitleKey)}
                  </div>
                )}
                <div className="flex items-center gap-2.5">
                  <h1 className="text-[23px] font-semibold">{title}</h1>
                  {current?.experimental && <Tag color="accent2">{t("common.experimental")}</Tag>}
                  {currentExt?.badge && <Tag color="accent2">{currentExt.badge}</Tag>}
                </div>
                {/* The one-line purpose, visible rather than a hover tooltip. */}
                {current && <p className="mt-0.5 text-sm text-slate-500">{t(current.descKey)}</p>}
                {currentExt?.description && (
                  <p className="mt-0.5 text-sm text-slate-500">{currentExt.description}</p>
                )}
              </div>
            </div>
          </div>
        </header>
        <div key={pathname} className="animate-page">
          {children}
        </div>
      </main>
    </div>
  );
}

export function App() {
  const t = useT();
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const meta = useQuery({
    queryKey: ["meta"],
    queryFn: api.meta,
    staleTime: Infinity,
    enabled: Boolean(session.data?.authenticated),
  });
  // First-run signal: drives the login-page banner and, on a fresh
  // install, redirects the index route into the setup wizard.
  const setup = useQuery({ queryKey: ["setup-status"], queryFn: api.setupStatus });
  // The wizard's "Close": the index route stops redirecting into it.
  const setupClosed = useSyncExternalStore(subscribeSetupDismissed, setupDismissed);
  const { pathname } = useLocation();

  // An invite link is opened without a session: its token is the credential.
  if (pathname === "/invite") return <Invite />;

  // Wait for both so neither the login banner nor the dashboard flashes.
  if (session.isLoading || setup.isLoading) {
    return <div className="p-6 text-sm text-slate-500">{t("common.loading")}</div>;
  }
  if (!session.data?.authenticated) {
    return (
      <Login
        firstRun={setup.data?.first_run ?? false}
        masterKeyConfigured={setup.data?.master_key_configured ?? true}
        ssoEnabled={setup.data?.sso_enabled ?? false}
        passwordLogin={setup.data?.password_login ?? true}
        masterKeyLogin={setup.data?.master_key_login ?? true}
        webauthnEnabled={setup.data?.webauthn_enabled ?? false}
        modelCatalog={setup.data?.model_catalog ?? false}
        showProviders={setup.data?.show_providers ?? false}
      />
    );
  }

  // Wait for `/admin/api/meta` before mounting `<Routes>` when UI extensions
  // are bundled, so a browser refresh on a feature-gated extension URL does
  // not hit the catch-all `<Navigate to={home} />` while features are loading.
  if (extensionRegistry.hasExtensions() && meta.isPending) {
    return <div className="p-6 text-sm text-slate-500">{t("common.loading")}</div>;
  }

  const perms = session.data.permissions ?? {};
  // The governance overview is reachable, never a landing page: a key-only
  // member still lands on Keys as before.
  const landable = ALL_NAV.filter((n) => n.to !== "/governance" && allowed(perms, n.perm));
  // Pages the admin hid for the whole instance (display only), unless they
  // would leave this principal no page at all.
  const hidden = hiddenFor(
    hiddenPages(session.data.hidden_pages),
    landable.map((n) => n.id),
  );
  // Land on the first area this principal may see (a member has no Dashboard).
  const home = landable.find((n) => !hidden.has(n.id))?.to;
  if (home === undefined) {
    // No area at all: a role that was removed from the config, or one whose
    // permissions unlock no page. Without this the guard below would redirect
    // to a page the principal also may not see, and bounce forever.
    return (
      <NoAccess
        userId={session.data.user_id ?? null}
        role={session.data.role ?? null}
        sso={session.data.sso ?? false}
      />
    );
  }
  // A hidden page's URL lands on the first visible page, like a missing permission.
  const guarded = (page: PageId, perm: string | string[], el: React.ReactNode) =>
    allowed(perms, perm) && !hidden.has(page) ? el : <Navigate to={home} replace />;

  // Derived purely from data (no render side effects, StrictMode-safe): while
  // the install is fresh (no keys yet), the index route redirects an admin to
  // the wizard. Only "/" redirects, so deliberate navigation elsewhere is never
  // hijacked, and the condition self-clears once a successful request is recorded
  // (Setup.tsx polls setup-status until the usage write is visible) or the admin
  // closes the wizard.
  const autoSetup = Boolean(
    setup.data?.first_run && !setupClosed && allowed(perms, "reload:write") && !hidden.has("setup"),
  );

  return (
    <Shell
      perms={perms}
      hidden={hidden}
      kind={session.data.kind === "master" ? "master" : "user"}
      userId={session.data.user_id ?? null}
      role={session.data.role ?? null}
      teamRoles={session.data.team_roles ?? {}}
      sso={session.data.sso ?? false}
    >
      <RouteErrorBoundary>
      <Suspense fallback={<p role="status">{t("common.loading")}</p>}>
      <Routes>
        <Route
          path="/"
          element={
            autoSetup ? <Navigate to="/setup" replace /> : guarded("dashboard", "analytics:read", <Dashboard />)
          }
        />
        <Route path="/performance" element={guarded("performance", "analytics:read", <Performance />)} />
        <Route path="/usage" element={guarded("usage", "costs:read", <Usage />)} />
        <Route path="/requests" element={guarded("requests", "costs:read", <Requests />)} />
        <Route path="/sessions" element={guarded("sessions", "costs:read", <Sessions />)} />
        <Route path="/models" element={guarded("models", "catalog:read", <Models />)} />
        <Route path="/models/:name" element={guarded("models", "catalog:read", <ModelDetail />)} />
        <Route path="/providers" element={guarded("providers", "providers:read", <Providers />)} />
        <Route path="/providers/:id" element={guarded("providers", "providers:read", <ProviderDetail />)} />
        <Route path="/hardware" element={guarded("hardware", "providers:read", <Hardware />)} />
        <Route path="/mcp" element={guarded("mcp", "providers:read", <McpServers />)} />
        <Route path="/mcp/:id" element={guarded("mcp", "providers:read", <McpServerDetail />)} />
        <Route path="/skills" element={guarded("skills", "config:write", <SkillsPanel />)} />
        <Route path="/keys" element={guarded("keys", "keys:read", <Keys />)} />
        <Route path="/keys/:id" element={guarded("keys", "keys:read", <KeyDetail />)} />
        <Route path="/policies" element={guarded("policies", "policies:read", <Policies />)} />
        <Route path="/policies/:id" element={guarded("policies", "policies:read", <PolicyDetail />)} />
        <Route path="/audit" element={guarded("audit", "audit:read", <Audit />)} />
        <Route path="/teams" element={guarded("teams", "tenancy:read", <Teams />)} />
        <Route path="/teams/:id" element={guarded("teams", "tenancy:read", <TeamDetail />)} />
        <Route path="/orgs" element={guarded("orgs", "tenancy:read", <Orgs />)} />
        <Route path="/orgs/:id" element={guarded("orgs", "tenancy:read", <OrgDetail />)} />
        <Route path="/users" element={guarded("users", "tenancy:read", <Users />)} />
        <Route path="/governance" element={guarded("governance", GOVERNANCE_PERMS, <Governance />)} />
        <Route path="/compliance" element={guarded("compliance", "tenancy:read", <Compliance />)} />
        <Route path="/playground" element={guarded("playground", "playground:use", <Playground />)} />
        <Route path="/settings" element={guarded("settings", "config:write", <Settings />)} />
        <Route path="/config" element={guarded("config", "config:write", <ConfigEditor />)} />
        <Route path="/setup" element={guarded("setup", "reload:write", <Setup />)} />
        {/* Own login credentials: users manage password/TOTP/passkeys;
            a master session manages the optional TOTP on the master key. */}
        <Route path="/security" element={<Security />} />
        {extensionRegistry.routesFor(meta.data?.features).map((extRoute) => (
          <Route
            key={extRoute.path}
            path={extRoute.path}
            element={
              allowed(perms, extRoute.perm) ? extRoute.render() : <Navigate to={home} replace />
            }
          />
        ))}
        <Route path="*" element={<Navigate to={home} replace />} />
      </Routes>
      </Suspense>
      </RouteErrorBoundary>
    </Shell>
  );
}
