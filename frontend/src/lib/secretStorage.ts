import type { SetupChecks } from "../api";

// Where the server stores a credential pasted into a form, as the setup
// checks report it: the private local store (SQLite with a secret directory)
// or encrypted into the record under the master key (shared PostgreSQL).
// null = neither, so the forms offer references only.
export type SecretStorage = "local" | "encrypted";

export function secretStorage(checks: SetupChecks | undefined): SecretStorage | null {
  const storage = checks?.secret_storage;
  return storage === "local" || storage === "encrypted" ? storage : null;
}

/** A `${…}` secret reference (`${ENV}`, `${local:…}`, `${vault:path#field}`),
 * by the server's own rule for an entry credential; anything else in a
 * credential field is a literal secret. */
export function isSecretReference(value: string): boolean {
  const inner = /^\$\{(.*)\}$/s.exec(value)?.[1];
  if (!inner || /[{}]/.test(inner)) return false;
  const hash = inner.indexOf("#");
  return hash === -1 || (hash > 0 && hash < inner.length - 1);
}

/** A reference the server wrote for a pasted credential (`${local:…}` or
 * `${enc:…}`), as opposed to one an operator typed. Such a value means "a key
 * is stored": the form offers to replace it, never shows its text. */
export function isStoredReference(value: unknown): boolean {
  return typeof value === "string" && /^\$\{(local|enc):[^{}]+\}$/.test(value);
}
