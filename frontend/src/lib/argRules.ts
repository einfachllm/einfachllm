// Argument-rule editor logic: the ordered draft list the MCP server form
// edits, and the property-path suggestions from a tool's live inputSchema.
// A matching block rule wins wherever it sits; among rules of one action the
// first match is the one reported, so the order is kept as edited: every
// reorder here is a plain array move, never a sort. Pure functions,
// unit-tested without a browser (tests/argRules.test.mjs).

export interface ArgRuleDraft {
  /** fnmatch pattern over the bare upstream tool name. */
  tool: string;
  /** Dotted path into the call's arguments object. */
  argument: string;
  /** Regex (server-side fancy-regex flavour) the string value must match. */
  pattern: string;
  action: "block" | "log";
}

export const ARG_RULE_ACTIONS = ["block", "log"] as const;

export function emptyRule(): ArgRuleDraft {
  return { tool: "", argument: "", pattern: "", action: "block" };
}

/** Read a config entry's `arg_rules` defensively: anything malformed is
 * dropped, an unknown action falls back to the config default (`block`). */
export function parseArgRules(value: unknown): ArgRuleDraft[] {
  if (!Array.isArray(value)) return [];
  const rules: ArgRuleDraft[] = [];
  for (const item of value) {
    if (item == null || typeof item !== "object" || Array.isArray(item)) continue;
    const row = item as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === "string" ? v : "");
    rules.push({
      tool: str(row.tool),
      argument: str(row.argument),
      pattern: str(row.pattern),
      action: row.action === "log" ? "log" : "block",
    });
  }
  return rules;
}

/** The entry field to write: tool/argument trimmed, order kept. The regex
 * is written VERBATIM — leading/trailing whitespace can be intentional and
 * publish does not trim it either. An empty list means the field is removed
 * (the caller pushes it onto `remove`). */
export function argRulesToEntry(rules: ArgRuleDraft[]): ArgRuleDraft[] {
  return rules.map((rule) => ({
    tool: rule.tool.trim(),
    argument: rule.argument.trim(),
    pattern: rule.pattern,
    action: rule.action,
  }));
}

/** A row is publishable when its required fields are present; the pattern
 * may be empty (it compiles, and matches any string). The server's metadata
 * validation is the authority — this only keeps the Save button honest. */
export function ruleComplete(rule: ArgRuleDraft): boolean {
  return rule.tool.trim() !== "" && rule.argument.trim() !== "";
}

/** Move the item at `from` to `to` (indices in the ORIGINAL list). Out of
 * range or no-op moves return a copy, never the same reference. */
export function moveRule<T>(rules: T[], from: number, to: number): T[] {
  const next = rules.slice();
  if (
    from === to ||
    from < 0 ||
    to < 0 ||
    from >= next.length ||
    to >= next.length
  ) {
    return next;
  }
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item);
  return next;
}

const PATH_DEPTH_CAP = 6;
const PATH_COUNT_CAP = 200;

/** Dotted property paths from a JSON Schema's `properties`, recursively.
 * The matcher resolves object keys only — array indices are not a path
 * segment — so `items` is not descended. Sorted and deduplicated; bounded
 * so a hostile schema cannot blow up the picker. */
export function schemaPaths(schema: unknown): string[] {
  const out = new Set<string>();
  const walk = (node: unknown, prefix: string, depth: number) => {
    if (out.size >= PATH_COUNT_CAP || depth > PATH_DEPTH_CAP) return;
    if (node == null || typeof node !== "object" || Array.isArray(node)) return;
    const properties = (node as Record<string, unknown>).properties;
    if (properties == null || typeof properties !== "object" || Array.isArray(properties)) {
      return;
    }
    for (const [name, child] of Object.entries(properties as Record<string, unknown>)) {
      if (out.size >= PATH_COUNT_CAP) return;
      const path = prefix ? `${prefix}.${name}` : name;
      out.add(path);
      walk(child, path, depth + 1);
    }
  };
  walk(schema, "", 1);
  return [...out].sort();
}

/** The argument suggestions for one rule row: the paths of the tool whose
 * name equals the row's tool pattern exactly. A free pattern (`run_*`) has
 * no live schema to offer — free text stays possible. */
export function pathsForTool(
  tools: { name: string; inputSchema?: unknown }[],
  tool: string,
): string[] {
  const row = tools.find((t) => t.name === tool);
  return row ? schemaPaths(row.inputSchema) : [];
}
