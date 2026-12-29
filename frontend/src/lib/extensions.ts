// UI extension registry for out-of-tree and enterprise editions.
//
// OSS builds resolve `@einfachllm-extensions` to `./extensions.oss.ts` (empty).
// Enterprise builds point `EINFACHLLM_EXTENSIONS_ENTRY` at their own entry
// module exporting `uiExtensions: UiExtension[]`.
//
// Hiding or showing UI surfaces via `feature` or `perm` is UX only; the backend
// enforces both permissions and entitlements on every extension endpoint.
import type { ReactNode } from "react";

export type ExtensionNavGroup =
  | "nav.group.overview"
  | "nav.group.traffic"
  | "nav.group.gateway"
  | "nav.group.access"
  | "nav.group.settings";

export type ExtensionNavIcon =
  | "dashboard"
  | "performance"
  | "usage"
  | "requests"
  | "sessions"
  | "audit"
  | "models"
  | "providers"
  | "hardware"
  | "mcp"
  | "policies"
  | "playground"
  | "keys"
  | "teams"
  | "users"
  | "setup"
  | "settings"
  | "governance"
  | "orgs"
  | "compliance"
  | "config";

export interface ExtensionNavItem {
  id: string;
  group: ExtensionNavGroup;
  to: string;
  label: string;
  description?: string;
  icon?: ExtensionNavIcon;
  perm: string | string[];
  /** Only shown when `/admin/api/meta` advertises this feature id. */
  feature?: string;
  /** Optional short badge rendered on the right of the nav row (e.g. "EE"). */
  badge?: string;
}

export interface ExtensionRoute {
  path: string;
  perm: string | string[];
  /** Only mounted when `/admin/api/meta` advertises this feature id. */
  feature?: string;
  render: () => ReactNode;
}

export interface ExtensionSlotEntry {
  /** Optional stable React key within the slot. */
  id?: string;
  slot: string;
  /** Optional permission (or any-of list) required to render this slot entry. */
  perm?: string | string[];
  /** Only rendered when `/admin/api/meta` advertises this feature id. */
  feature?: string;
  render: (props: Record<string, unknown>) => ReactNode;
}

export interface UiExtension {
  id: string;
  navItems?: ExtensionNavItem[];
  routes?: ExtensionRoute[];
  slots?: ExtensionSlotEntry[];
}

export function featureEnabled(
  activeFeatures: readonly string[] | undefined,
  required?: string,
): boolean {
  if (!required) return true;
  return Boolean(activeFeatures?.includes(required));
}

export function permAllowed(
  perms: Record<string, string> | null | undefined,
  required?: string | string[],
): boolean {
  if (!required) return true;
  if (!perms) return false;
  return Array.isArray(required) ? required.some((p) => p in perms) : required in perms;
}

/** Resolve `EINFACHLLM_EXTENSIONS_ENTRY` (empty, relative to `configDir`, or
 *  absolute) into a normalized absolute filesystem path and its parent
 *  directory for Vite's `resolve.alias` and `server.fs.allow`. */
export function resolveExtensionsEntry(
  configDir: string,
  raw?: string,
): { entry: string; entryDir: string } {
  const base = configDir.replace(/\\/g, "/").replace(/\/+$/, "");
  const trimmed = raw?.trim();
  let entry: string;
  if (!trimmed) {
    entry = `${base}/src/lib/extensions.oss.ts`;
  } else {
    const normalized = trimmed.replace(/\\/g, "/");
    if (normalized.startsWith("/") || /^[A-Za-z]:\//.test(normalized)) {
      entry = normalized;
    } else {
      // Anchor relative paths to `configDir` via URL normalization so `..`
      // segments collapse predictably without requiring Node's `path` types.
      const baseUrl = new URL(`file://${base.startsWith("/") ? "" : "/"}${base}/`);
      let resolved = decodeURIComponent(new URL(normalized, baseUrl).pathname);
      if (/^\/[A-Za-z]:\//.test(resolved)) resolved = resolved.slice(1);
      entry = resolved;
    }
  }
  const slash = entry.lastIndexOf("/");
  const entryDir = slash > 0 ? entry.slice(0, slash) : base;
  return { entry, entryDir };
}

export class ExtensionRegistry {
  private readonly items: UiExtension[] = [];

  constructor(initial: readonly UiExtension[] = []) {
    for (const ext of initial) {
      this.register(ext);
    }
  }

  register(extension: UiExtension): void {
    if (this.items.some((existing) => existing.id === extension.id)) {
      throw new Error(`Duplicate UI extension id: ${extension.id}`);
    }
    this.items.push(extension);
  }

  hasExtensions(): boolean {
    return this.items.length > 0;
  }

  ids(): string[] {
    return this.items.map((ext) => ext.id);
  }

  allNavItems(activeFeatures?: readonly string[]): ExtensionNavItem[] {
    return this.items.flatMap((ext) =>
      (ext.navItems ?? []).filter((item) => featureEnabled(activeFeatures, item.feature)),
    );
  }

  navItemsFor(
    group: ExtensionNavGroup,
    activeFeatures?: readonly string[],
  ): ExtensionNavItem[] {
    return this.allNavItems(activeFeatures).filter((item) => item.group === group);
  }

  routesFor(activeFeatures?: readonly string[]): ExtensionRoute[] {
    return this.items.flatMap((ext) =>
      (ext.routes ?? []).filter((route) => featureEnabled(activeFeatures, route.feature)),
    );
  }

  slotsFor(
    slot: string,
    activeFeatures?: readonly string[],
    perms?: Record<string, string> | null,
  ): ExtensionSlotEntry[] {
    return this.items.flatMap((ext) =>
      (ext.slots ?? []).filter(
        (entry) =>
          entry.slot === slot &&
          featureEnabled(activeFeatures, entry.feature) &&
          permAllowed(perms, entry.perm),
      ),
    );
  }
}
