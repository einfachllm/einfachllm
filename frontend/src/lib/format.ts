import { useQuery } from "@tanstack/react-query";
import { api, currencySymbol } from "../api";
import { formatMoney } from "./money";

export const num = new Intl.NumberFormat();

/** Large counts as "4.23B"; pair it with the exact `num` figure as a title. */
export const compactNum = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 2 });

/** Format a duration in ms: "123 ms" under a second, "1.2 s" above. */
export function ms(x: number | null | undefined): string {
  if (x == null || x <= 0) return "—";
  return x >= 1000 ? `${(x / 1000).toFixed(1)} s` : `${Math.round(x)} ms`;
}

/** A latency that may be unmeasured (null → dash) or legitimately under a
 * millisecond — the gateway's own overhead usually is — which `ms` would
 * render as a dash or as a misleading "0 ms". */
export function msMeasured(x: number | null | undefined): string {
  if (x == null) return "—";
  if (x < 1) return "<1 ms";
  return ms(x);
}

/** Money formatter that respects the gateway's configured display currency. */
export function useMoney(): (n: number | null | undefined) => string {
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  const symbol = currencySymbol(meta.data?.currency ?? "EUR");
  return (n) => (n == null ? "—" : formatMoney(symbol, n));
}

/**
 * Trim a canonical bucket label ("2026-09-03 14:00" / "2026-09-03") down to what
 * the axis actually needs. The window is stated above every chart, so repeating
 * the full date on each of 24 hourly bars is noise that forces the axis to drop
 * most of its labels to avoid overlapping.
 *
 * The date is kept only where it changes, so a multi-day hourly window still
 * says which day each run of bars belongs to.
 */
export function bucketLabels(buckets: string[], bucket: string): string[] {
  if (bucket === "day") return buckets.map((b) => b.slice(5)); // MM-DD
  return buckets.map((b, i) => {
    const [date, time] = b.split(" ");
    if (!time) return b;
    const prevDate = i > 0 ? buckets[i - 1].split(" ")[0] : null;
    return date === prevDate ? time : `${date.slice(5)} ${time}`;
  });
}
