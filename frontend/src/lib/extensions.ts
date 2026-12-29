// UI extension registry for out-of-tree and enterprise editions.
//
// OSS builds resolve `@einfachllm-extensions` to `./extensions.oss.ts` (empty).
// Enterprise builds point `EINFACHLLM_EXTENSIONS_ENTRY` at their own entry
// module exporting `uiExtensions: UiExtension[]`, and override tsconfig
// `paths["@einfachllm-extensions"]` to the same file so `tsc` checks it too.
//
// Hiding or showing UI surfaces via `feature` is UX only; the backend enforces
// both permissions and entitlements on every extension endpoint.
import type { ReactNode } from "react";

export type ExtensionNavGroup =
  | "nav.group.overview"
  | "nav.group.traffic"
  | "nav.group.gateway"
  | "nav.group.access"
  | "nav.group.settings";

export interface ExtensionNavItem {
  id: string;
  group: ExtensionNavGroup;
  to: string;
  label: string;
  description?: string;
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
  slot: string;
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

  slotsFor(slot: string, activeFeatures?: readonly string[]): ExtensionSlotEntry[] {
    return this.items.flatMap((ext) =>
      (ext.slots ?? []).filter(
        (entry) => entry.slot === slot && featureEnabled(activeFeatures, entry.feature),
      ),
    );
  }
}
