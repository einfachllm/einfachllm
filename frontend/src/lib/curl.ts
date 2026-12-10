// "Copy as curl": the admin requests a form sends, as one shell command.
// Plain TypeScript (no JSX) so the unit tests can run it.

/** One admin API request, as the form is about to send it. */
export interface RequestSpec {
  method: "POST" | "PATCH" | "PUT" | "DELETE";
  path: string;
  body?: unknown;
  /** The response carries a secret (a minted key): it goes to this file,
   * never to standard output, where a CI job would keep it in its log. The
   * file is reserved new and owner-only before the request is sent; if it
   * already exists (an earlier key's only copy) nothing is sent. */
  saveAs?: string;
}

// A secret is marked by the form that stages it (`secretVar`), never guessed
// from the text: the marker carries a token drawn when this module loads, so
// a literal value an operator typed — even one shaped like a marker — is
// sent as typed.
const TOKEN = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
const MARKER = new RegExp(`"__SECRET_${TOKEN}:([A-Z_][A-Z0-9_]*)__"`, "g");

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
        `${spec.saveAs ? `(umask 077 && set -C && : > ${sq(spec.saveAs)} && ` : ""}curl --fail-with-body -sS -X ${spec.method} "$EINFACHLLM_URL${spec.path}"`,
        `  -H "Authorization: Bearer $EINFACHLLM_ADMIN_TOKEN"`,
      ];
      if (spec.body !== undefined) {
        lines.push(`  -H 'Content-Type: application/json'`);
        // A secret stand-in leaves the single quotes for a moment and lets
        // jq encode `$NAME` as a JSON string at run time, so a value with
        // quotes or backslashes (a service-account JSON) stays valid JSON.
        const data = sq(JSON.stringify(spec.body, null, 2)).replace(
          MARKER,
          (_, name: string) => `'"$(jq -n --arg v "$${name}" '$v')"'`,
        );
        lines.push(`  -d ${data}`);
      }
      if (spec.saveAs) lines.push(`  -o ${sq(spec.saveAs)})`);
      return lines.join(" \\\n");
    })
    .join(" &&\n");
}

/** The shell variable a staged secret is read from: letters, digits and
 * `_`, never starting with a digit (`$1…` would be a positional argument). */
export function secretVarName(name: string): string {
  const upper = name.replace(/[^A-Za-z0-9]/g, "_").toUpperCase();
  return /^[0-9]/.test(upper) ? `_${upper}` : upper;
}

/** The stand-in the copied curl gets for a secret the form stages: it prints
 * as a shell-expanded `$NAME`, never as the secret that was typed. */
export function secretVar(name: string): string {
  return `__SECRET_${TOKEN}:${secretVarName(name)}__`;
}

/** Create/update of one structured metadata entry, then the publish that
 * applies it — the same requests the form sends: without `reload:write` the
 * form stores the draft only, and so does the command. */
export function metadataSpecs(
  section: string,
  key: string | null,
  payload: Record<string, unknown>,
  revision: string | undefined,
  publish: boolean,
): RequestSpec[] {
  // The revision the form was filled from: a draft changed meanwhile is a
  // conflict, as in the live form, never a silent merge over the change.
  const body = revision === undefined ? payload : { ...payload, revision };
  const write: RequestSpec =
    key === null
      ? { method: "POST", path: `/admin/api/config/items/${section}`, body }
      : { method: "PATCH", path: `/admin/api/config/items/${section}/${encodeURIComponent(key)}`, body };
  return publish ? [write, { method: "POST", path: "/admin/reload" }] : [write];
}
