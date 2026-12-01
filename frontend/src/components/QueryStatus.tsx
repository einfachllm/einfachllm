import { useT } from "../lib/i18n";

/** Read failures must never look like an empty or healthy monitoring view. */
export function QueryStatus({ query, quiet = false }: {
  /** Only while the read fails (with its own retry): the page carries one
   *  global "updated / Refresh" control (the dashboard), so a healthy card
   *  does not repeat it. */
  quiet?: boolean;
  query: {
  isFetching: boolean;
  isError: boolean;
  isPlaceholderData?: boolean;
  error: Error | null;
  data: unknown;
  dataUpdatedAt: number;
  refetch: () => unknown;
} }) {
  const t = useT();
  if (quiet && !query.isError) return null;
  return (
    <div className="mb-3 space-y-2 text-xs text-slate-500">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span role="status">
          {query.isFetching
            ? t("common.loading")
            : query.dataUpdatedAt > 0 && !query.isPlaceholderData
              ? t("monitoring.updated", { time: new Date(query.dataUpdatedAt).toLocaleTimeString() })
              : ""}
        </span>
        <button type="button" onClick={() => query.refetch()} disabled={query.isFetching}
          className="text-accent hover:underline disabled:opacity-50">
          {t("monitoring.refresh")}
        </button>
      </div>
      {query.isError && (
        <div role="alert" className="rounded-md border border-accent2 p-3 text-accent2">
          <p>{t("monitoring.loadError")} {query.error?.message}</p>
          {query.data != null && <p className="mt-1">{t("monitoring.stale")}</p>}
        </div>
      )}
    </div>
  );
}
