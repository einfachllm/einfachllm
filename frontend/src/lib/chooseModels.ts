// Pure selection/filter logic for the "Choose models" picker (components/
// ChooseModels.tsx). Kept React-free so the node unit tests can import it
// directly (--experimental-strip-types), like lib/computeCost.ts.
//
// A provider can list hundreds of ids (the discovery probe follows up to 20
// pages). The picker therefore never renders the whole list at once: it
// filters by search, renders only a capped slice, and lets "select all"
// operate on the FULL filtered set — not just the rendered slice — so a large
// catalog stays usable without a virtual-scroll dependency.

/** Max rows rendered at once; the rest are reachable by refining the search. */
export const RENDER_CAP = 200;

/** Case-insensitive substring filter over the provider's model ids. */
export function filterModelIds(models: string[], query: string): string[] {
  const q = query.trim().toLowerCase();
  if (q === "") return models;
  return models.filter((id) => id.toLowerCase().includes(q));
}

/** The filtered ids that are not already configured as a model. */
export function selectableIds(filtered: string[], existing: ReadonlySet<string>): string[] {
  return filtered.filter((id) => !existing.has(id));
}

/** Add or remove every selectable id from the selection, returning a new Set. */
export function applySelectAll(
  selected: ReadonlySet<string>,
  selectable: string[],
  on: boolean,
): Set<string> {
  const next = new Set(selected);
  for (const id of selectable) {
    if (on) next.add(id);
    else next.delete(id);
  }
  return next;
}

/** The capped slice to render plus how many filtered rows are hidden. */
export function visibleSlice<T>(list: T[], cap: number = RENDER_CAP): { shown: T[]; hidden: number } {
  return { shown: list.slice(0, cap), hidden: Math.max(0, list.length - cap) };
}
