/** A name that differs from an existing policy's only in letter case: legal
 * (names are case-sensitive) but almost always a mistake. Names are unique
 * across kinds, so callers pass every kind's names. An exact match is not a
 * twin: the server refuses that one itself. */
export function caseTwin(name: string, existing: readonly string[]): string | null {
  const wanted = name.trim();
  if (!wanted) return null;
  return existing.find((n) => n !== wanted && n.toLowerCase() === wanted.toLowerCase()) ?? null;
}
