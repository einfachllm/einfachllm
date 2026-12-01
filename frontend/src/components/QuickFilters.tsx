import { useUrlText } from "../lib/urlState";

/** A list's quick filters: `all` plus named predicates over its rows. */
export type QuickFilterMap<R> = { all: (row: R) => boolean } & Record<string, (row: R) => boolean>;

/** The chip look shared by quick filters and multi-select chip lists. */
export function chipCls(on: boolean): string {
  return (
    "rounded-full border px-3 py-0.5 text-xs transition " +
    (on
      ? "border-slate-900 bg-slate-900 text-white"
      : "border-slate-300 text-slate-600 hover:border-slate-400")
  );
}

/** The selected quick filter, kept in the URL as `view` so a shared link or a
 *  reload lands on the same subset. An unknown value (an old link, a typo)
 *  reads as `all`; only the map's own keys count, never inherited ones. */
export function useQuickFilter<K extends string>(
  filters: Record<K, unknown>,
): [K | "all", (key: K | "all") => void] {
  const [param, setParam] = useUrlText("view");
  const view = Object.hasOwn(filters, param) ? (param as K) : "all";
  return [view, (key) => setParam(key === "all" ? "" : key)];
}

/** The chip row: one toggle per filter, each with its count over `rows`
 *  (the rows the text filter left, so the counts match what a click shows). */
export function QuickFilters<R, K extends string>({
  label,
  filters,
  rows,
  value,
  onChange,
  labelFor,
}: {
  label: string;
  filters: Record<K, (row: R) => boolean>;
  rows: R[];
  value: K;
  onChange: (key: K) => void;
  labelFor: (key: K, count: number) => string;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label={label}>
      {(Object.keys(filters) as K[]).map((key) => (
        <button
          type="button"
          key={key}
          aria-pressed={value === key}
          className={chipCls(value === key)}
          onClick={() => onChange(key)}
        >
          {labelFor(key, rows.filter(filters[key]).length)}
        </button>
      ))}
    </div>
  );
}
