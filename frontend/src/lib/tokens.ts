/** 128000 → "128k", 1048576 → "1M": a context window is read at a glance. */
export function tokenCount(n: number): string {
  if (n >= 1_000) {
    const k = +(n / 1_000).toFixed(n >= 10_000 ? 0 : 1);
    // 999,999 rounds to 1000k: that is a million, said as one.
    if (k < 1_000) return `${k}k`;
  }
  if (n >= 1_000) return `${+(n / 1_000_000).toFixed(1)}M`;
  return String(n);
}
