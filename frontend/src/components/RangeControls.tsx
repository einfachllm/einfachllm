import { useEffect, useState } from "react";
import type { RangeParams } from "../api";
import { useT } from "../lib/i18n";
import { Seg } from "./ui";

// Shared time-range picker: the named-window segmented control every stats
// page already had, plus a "Custom" mode with two datetime-local inputs that
// emits explicit ISO since/until bounds (which win server-side).

export interface TimeRange extends RangeParams {
  // "1h" | "24h" | "7d" | "30d" | "all" | "custom" — drives the UI state;
  // since/until are set only in custom mode.
  window: string;
}

export const NAMED_WINDOWS: { id: string; label: string; minutes: number | null }[] = [
  { id: "1h", label: "1h", minutes: 60 },
  { id: "24h", label: "24h", minutes: 1440 },
  { id: "7d", label: "7d", minutes: 10080 },
  { id: "30d", label: "30d", minutes: 43200 },
  { id: "all", label: "All", minutes: null },
];

/** Minutes spanned by the range: named-window length, custom-span, or null
 * for the unbounded all-time window (rate KPIs render as em-dash then). */
export function rangeMinutes(range: TimeRange): number | null {
  if (range.since) {
    const start = Date.parse(range.since);
    const end = range.until ? Date.parse(range.until) : Date.now();
    return Number.isFinite(start) && end > start ? (end - start) / 60_000 : null;
  }
  return NAMED_WINDOWS.find((w) => w.id === range.window)?.minutes ?? null;
}

function toLocalInput(date: Date): string {
  // datetime-local wants "YYYY-MM-DDTHH:MM" in the browser's zone.
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

export function RangeControls({
  value,
  onChange,
  windows = NAMED_WINDOWS,
}: {
  value: TimeRange;
  onChange: (range: TimeRange) => void;
  windows?: { id: string; label: string }[];
}) {
  const t = useT();
  // Seeded from a custom range the page was opened with (a shared link),
  // else the last 24h.
  const [sinceLocal, setSinceLocal] = useState(() =>
    toLocalInput(value.since ? new Date(value.since) : new Date(Date.now() - 86_400_000)),
  );
  const [untilLocal, setUntilLocal] = useState(() =>
    toLocalInput(value.until ? new Date(value.until) : new Date()),
  );
  // Follow a custom range that changes from outside (back button).
  useEffect(() => {
    if (value.since) setSinceLocal(toLocalInput(new Date(value.since)));
    if (value.until) setUntilLocal(toLocalInput(new Date(value.until)));
  }, [value.since, value.until]);
  const custom = value.window === "custom";
  // The named 1h/24h/7d/30d labels stay verbatim; "All" (and any caller
  // override of it) is prose and gets translated here.
  const options = [
    ...windows.map(({ id, label }) => ({
      id,
      label: id === "all" ? t("range.windowAll") : label,
    })),
    { id: "custom", label: t("range.custom") },
  ];

  const apply = (since: string, until: string) => {
    const sinceDate = new Date(since);
    const untilDate = new Date(until);
    if (Number.isNaN(sinceDate.getTime()) || Number.isNaN(untilDate.getTime())) return;
    if (untilDate.getTime() <= sinceDate.getTime()) return; // inverted: keep last valid range
    onChange({
      window: "custom",
      since: sinceDate.toISOString(),
      until: untilDate.toISOString(),
    });
  };

  return (
    <div className="flex flex-wrap items-end justify-end gap-2">
      {custom && (
        <span className="inline-flex items-center gap-1.5 pb-px text-[13px]">
          <input
            type="datetime-local"
            aria-label={t("range.from")}
            value={sinceLocal}
            onChange={(e) => {
              setSinceLocal(e.target.value);
              apply(e.target.value, untilLocal);
            }}
            className="rounded-md border border-line bg-white px-2 py-[5px] outline-none focus:border-accent"
          />
          <span className="text-slate-500">→</span>
          <input
            type="datetime-local"
            aria-label={t("range.to")}
            value={untilLocal}
            onChange={(e) => {
              setUntilLocal(e.target.value);
              apply(sinceLocal, e.target.value);
            }}
            className="rounded-md border border-line bg-white px-2 py-[5px] outline-none focus:border-accent"
          />
        </span>
      )}
      <Seg
        label={t("range.label")}
        options={options}
        value={custom ? "custom" : value.window}
        onChange={(id) => {
          if (id === "custom") {
            apply(sinceLocal, untilLocal);
          } else {
            onChange({ window: id });
          }
        }}
      />
    </div>
  );
}
