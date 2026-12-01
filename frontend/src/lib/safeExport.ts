/** Quote a value for POSIX shells using single quotes (`'` -> `'\''`). */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * Format one CSV cell safely. Neutralizes leading spreadsheet formula triggers
 * (`=`, `+`, `-`, `@`, tab, CR, or leading whitespace before them) with a
 * leading apostrophe before applying RFC 4180 quoting.
 */
export function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]|^\s+[=+\-@]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}
