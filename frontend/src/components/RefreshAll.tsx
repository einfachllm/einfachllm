import { useState } from "react";
import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { useT } from "../lib/i18n";

/** A monitoring page's one refresh control. Every read on the page polls on
 *  its own; this refetches them all at once and says when data last landed,
 *  instead of an "updated / Refresh" line in every card (a failing card still
 *  shows its own error and retry, see QueryStatus `quiet`).
 *
 *  The time is the newest successful read among the page's active queries.
 *  Background polls re-render it (useIsFetching) but never make the button
 *  look busy — only a refresh asked for here does. */
export function RefreshAll() {
  const t = useT();
  const qc = useQueryClient();
  useIsFetching();
  const [fetching, setFetching] = useState(false);
  const updatedAt = Math.max(
    0,
    ...qc
      .getQueryCache()
      .findAll({ type: "active" })
      .map((query) => query.state.dataUpdatedAt),
  );
  return (
    <button
      type="button"
      onClick={async () => {
        setFetching(true);
        try {
          await qc.refetchQueries({ type: "active" });
        } finally {
          setFetching(false);
        }
      }}
      disabled={fetching}
      title={
        updatedAt > 0
          ? t("monitoring.updated", { time: new Date(updatedAt).toLocaleTimeString() })
          : undefined
      }
      className="btn rounded-md border border-line px-3 py-1.5 text-xs text-accent hover:border-line-strong disabled:opacity-50"
    >
      {fetching
        ? t("common.loading")
        : updatedAt > 0
          ? t("monitoring.refreshAt", {
              time: new Date(updatedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
            })
          : t("monitoring.refreshAll")}
    </button>
  );
}
