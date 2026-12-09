// Where a provider, MCP server or A2A agent runs (core/src/region.rs). An
// organization reaches a region only if it is open to it: the org's own list
// (`allowed_regions`), or the deployment default (`governance.open_regions`)
// when the org has none. `unassigned` is never open.

/** The regions an organization or the deployment can open, in display order. */
export const OPENABLE_REGIONS = [
  "local",
  "eu",
  "north_america",
  "south_america",
  "asia",
  "oceania",
  "africa",
] as const;

/** Every region an upstream can be tagged with. */
export const REGIONS = [...OPENABLE_REGIONS, "unassigned"] as const;

export type Region = (typeof REGIONS)[number];

/** The pre-continent `other` reads as `unassigned`, as the gateway does. */
export function normalizeRegion(region: string | null | undefined): string {
  if (!region || region === "other") return "unassigned";
  return region;
}

/** The regions open to an org: its own list, or the default it follows. */
export function effectiveRegions(
  allowed: string[] | null | undefined,
  defaults: readonly string[],
): string[] {
  const set = new Set(allowed ?? defaults);
  return OPENABLE_REGIONS.filter((r) => set.has(r));
}

/** Whether an upstream in `region` is reachable for an org. */
export function regionOpen(
  region: string | null | undefined,
  allowed: string[] | null | undefined,
  defaults: readonly string[],
): boolean {
  return effectiveRegions(allowed, defaults).includes(normalizeRegion(region));
}

/** A list in display order without duplicates or unknown names. */
export function canonicalRegions(names: readonly string[]): string[] {
  const set = new Set(names);
  return OPENABLE_REGIONS.filter((r) => set.has(r));
}

/** The message key of a region's label (`region.eu`, …); `mixed` for a
 * model served from several, `unassigned` for anything unknown. */
export function regionLabelKey(region: string | null | undefined): `region.${Region | "mixed"}` {
  const r = normalizeRegion(region);
  if (r === "mixed") return "region.mixed";
  return (REGIONS as readonly string[]).includes(r) ? (`region.${r}` as `region.${Region}`) : "region.unassigned";
}
