// The admin UI's navigation pages, by id, and the ones an administrator may
// hide for the whole instance (`access.admin_ui.hidden_pages`). The server
// validates the setting against the same lists (`ADMIN_PAGES` and
// `LOCKED_ADMIN_PAGES` in core/src/config/schema.rs); tests/pages.test.mjs
// fails when the two drift apart.
//
// Hiding is display only: permissions still decide what a role may use, and
// every page's API checks its own permission whether the page shows or not.

export const ADMIN_PAGES = [
  "dashboard",
  "performance",
  "usage",
  "requests",
  "sessions",
  "models",
  "providers",
  "hardware",
  "mcp",
  "playground",
  "governance",
  "orgs",
  "users",
  "teams",
  "keys",
  "policies",
  "audit",
  "compliance",
  "setup",
  "skills",
  "settings",
  "config",
] as const;

export type PageId = (typeof ADMIN_PAGES)[number];

/** Always shown: the gateway's core, and Settings, where the switch lives. */
export const LOCKED_PAGES: readonly PageId[] = ["models", "providers", "keys", "settings"];

/** The pages the instance hides, from the session's `hidden_pages`. A locked
 * or unknown id is ignored, so a stale or hand-made list can never hide the
 * way back to the switch. */
export function hiddenPages(list: readonly string[] | null | undefined): ReadonlySet<PageId> {
  return new Set(
    (list ?? []).filter(
      (id): id is PageId =>
        (ADMIN_PAGES as readonly string[]).includes(id) && !LOCKED_PAGES.includes(id as PageId),
    ),
  );
}

/** The hidden pages as they apply to one principal, given the pages it may
 * land on (its permitted pages, in navigation order). When the list would
 * leave none of them, it does not apply: hiding never locks anyone out of
 * what their role grants. */
export function hiddenFor(
  hidden: ReadonlySet<PageId>,
  landable: readonly PageId[],
): ReadonlySet<PageId> {
  return landable.some((id) => !hidden.has(id)) ? hidden : new Set();
}
