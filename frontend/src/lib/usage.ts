import { useQuery } from "@tanstack/react-query";
import { api, type PerformanceRow, type TopRow } from "../api";

// Usage figures for the Providers and Models views, from the existing stats
// endpoints (both `analytics:read`, scoped server-side like the dashboard).
// A row that is absent means no traffic in the window, but only when the
// server returned fewer rows than the limit; at the limit an absent name is
// unknown, not zero.

export const USAGE_WINDOWS = ["24h", "7d", "30d"] as const;
export type UsageWindow = (typeof USAGE_WINDOWS)[number];

const TOP_LIMIT = 100;

export interface UsageLookup {
  /** The row for `name`, a zero row when the window had none, or null when unknown. */
  get: (name: string) => TopRow | null;
  isLoading: boolean;
  isError: boolean;
}

const ZERO: TopRow = {
  requests: 0,
  tokens: 0,
  tokens_in: 0,
  tokens_out: 0,
  cached_tokens: 0,
  cache_write_tokens: 0,
  reasoning_tokens: 0,
  cost: 0,
  avg_latency_ms: 0,
  avg_ttft_ms: 0,
};

/** Per-model or per-provider totals over `window`. */
export function useTopUsage(
  dimension: "models" | "providers",
  window: UsageWindow,
  enabled: boolean,
): UsageLookup {
  const q = useQuery({
    queryKey: ["stats-top", dimension, window, TOP_LIMIT],
    queryFn: () => api.top(dimension, { window }, TOP_LIMIT),
    enabled,
    retry: false,
  });
  const key = dimension === "models" ? "model" : "provider_id";
  const items = q.data?.items ?? [];
  const complete = items.length < TOP_LIMIT;
  const byName = new Map(items.map((row) => [String(row[key]), row]));
  return {
    get: (name) => {
      if (!q.isSuccess) return null;
      return byName.get(name) ?? (complete ? ZERO : null);
    },
    isLoading: enabled && q.isLoading,
    isError: q.isError,
  };
}

/** Latency percentiles and error rate for one provider or one model. */
export function usePerformanceRow(
  window: UsageWindow,
  filter: { provider?: string; model?: string },
  enabled: boolean,
): { row: PerformanceRow | null; isLoading: boolean; isError: boolean } {
  const q = useQuery({
    queryKey: ["performance", window, filter.provider ?? "", filter.model ?? ""],
    queryFn: () => api.performance(window, filter),
    enabled,
    retry: false,
  });
  // Narrowed to the filter, the matching grouping holds that entity's row.
  const rows = filter.provider ? q.data?.providers : q.data?.models;
  const id = filter.provider ?? filter.model;
  const row =
    rows?.find((r) => String(r[filter.provider ? "provider_id" : "model"]) === id) ?? null;
  return { row, isLoading: enabled && q.isLoading, isError: q.isError };
}
