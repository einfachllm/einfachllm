// "Copy as curl": the admin requests a form sends, as one shell command.
// Plain TypeScript (no JSX) so the unit tests can run it.

/** One admin API request, as the form is about to send it. */
export interface RequestSpec {
  method: "POST" | "PATCH" | "PUT" | "DELETE";
  path: string;
  body?: unknown;
}

/** Shell-quote for a single-quoted argument. */
function sq(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/** The requests as one shell command. Each curl fails on an HTTP error
 * (`--fail-with-body`) and the next runs only after it succeeded (`&&`):
 * a refused write must never be followed by the publish, which would apply
 * whatever else is staged in the draft. */
export function toCurl(specs: RequestSpec[]): string {
  return specs
    .map((spec) => {
      const lines = [
        `curl --fail-with-body -sS -X ${spec.method} "$EINFACHLLM_URL${spec.path}"`,
        `  -H "Authorization: Bearer $EINFACHLLM_ADMIN_TOKEN"`,
      ];
      if (spec.body !== undefined) {
        lines.push(`  -H 'Content-Type: application/json'`);
        // A secret stand-in leaves the single quotes for a moment and lets
        // jq encode `$NAME` as a JSON string at run time, so a value with
        // quotes or backslashes (a service-account JSON) stays valid JSON.
        const data = sq(JSON.stringify(spec.body, null, 2)).replace(
          /"__ENV:([A-Z0-9_]+)__"/g,
          (_, name: string) => `'"$(jq -n --arg v "$${name}" '$v')"'`,
        );
        lines.push(`  -d ${data}`);
      }
      return lines.join(" \\\n");
    })
    .join(" &&\n");
}

/** The stand-in the copied curl gets for a secret the form stages: it prints
 * as a shell-expanded `$NAME`, never as the secret that was typed. */
export function secretVar(name: string): string {
  return `__ENV:${name.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}__`;
}

/** Create/update of one structured metadata entry, then the publish that
 * applies it — the same two requests every metadata form sends. */
export function metadataSpecs(
  section: string,
  key: string | null,
  payload: Record<string, unknown>,
  revision: string | undefined,
): RequestSpec[] {
  // The revision the form was filled from: a draft changed meanwhile is a
  // conflict, as in the live form, never a silent merge over the change.
  const body = revision === undefined ? payload : { ...payload, revision };
  const write: RequestSpec =
    key === null
      ? { method: "POST", path: `/admin/api/config/items/${section}`, body }
      : { method: "PATCH", path: `/admin/api/config/items/${section}/${encodeURIComponent(key)}`, body };
  return [write, { method: "POST", path: "/admin/reload" }];
}
