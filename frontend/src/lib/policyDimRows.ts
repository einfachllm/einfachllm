// The dimensions of a limit-policy body, as one source of truth shared by the
// policy editor (which renders a field per rate dimension) and the
// draft-vs-active diff (which must show every dimension the backend validates).
// Keeping them apart is how `successful_rpm` went missing from the diff while
// the editor set it (issue #155): a draft changing only that dimension looked
// identical to the active version, yet activating it changed enforcement.
// Derive both lists from RATE_DIM_KEYS here rather than writing a second one.
// Pure data — node unit tests import it directly.
import type { MessageKey } from "../locales/en";

/** Per-minute rate dimensions, in editor and diff order.
 *
 * One counter: `rpm` counts `/v1` requests, MCP `tools/call` and A2A sends
 * together, so the per-surface counters (`mcp_rpm`, `a2a_rpm`) are gone. A
 * cap on one MCP server or A2A agent is a policy whose `rpm` means "calls to
 * this upstream, across all callers". */
export const RATE_DIM_KEYS = ["rpm", "tpm", "successful_rpm"] as const;

export type RateDimKey = (typeof RATE_DIM_KEYS)[number];

/** One editor field per rate dimension; labels are the i18n keys. */
export const RATE_DIM_ROWS: { key: RateDimKey; label: MessageKey }[] = RATE_DIM_KEYS.map(
  (key) => ({ key, label: `policies.field.${key}` }),
);

/** A blank value per rate dimension, for a fresh policy body. Derived from
 * RATE_DIM_KEYS so a dimension added there is blank here too. */
export function emptyRateDims(): Record<RateDimKey, number | null> {
  return Object.fromEntries(RATE_DIM_KEYS.map((key) => [key, null])) as Record<
    RateDimKey,
    number | null
  >;
}

/** Every dimension of a rate policy body the backend validates. Money is
 * not one of them: it lives in `budget` policies, so a rate body carries the
 * rate dimensions alone. */
export type DiffRowKey = RateDimKey;

export function diffRows(): { key: DiffRowKey; label: MessageKey }[] {
  return [...RATE_DIM_ROWS];
}
