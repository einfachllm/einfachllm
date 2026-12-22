import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ApiError, api, hasGlobalReach, type SessionStatus } from "../api";
import { useT } from "../lib/i18n";
import { useConfirm } from "./confirm";
import { Button } from "./ui";

/** Marks a stopped team or organization in a list. */
export function StoppedBadge() {
  const t = useT();
  return <span className="ml-2 text-xs font-semibold text-danger">{t("stop.badge")}</span>;
}

/** The emergency stop of a team or an organization: every key, token and
 * workload under it is refused until someone resumes it. Nothing is revoked,
 * so resuming restores exactly what was there. */
export function AccessStop({
  scope,
  id,
  name,
  suspended,
  suspendedByOrg = false,
  session,
}: {
  scope: "teams" | "orgs";
  id: string;
  name: string;
  suspended: boolean;
  /** The team's organization is stopped, which stops the team as well. */
  suspendedByOrg?: boolean;
  session: SessionStatus | undefined;
}) {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  // The server asks for a grant over everything, for resuming too: a team
  // must not be able to lift a stop someone else put on it.
  const canWrite = hasGlobalReach(session, "tenancy:write");
  const change = useMutation({
    mutationFn: (stop: boolean) => api.setSuspended(scope, id, stop),
    onMutate: () => setError(null),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["teams"] });
      qc.invalidateQueries({ queryKey: ["orgs"] });
    },
    onError: (e) => setError(e instanceof ApiError ? e.message : String(e)),
  });
  if (!suspended && !suspendedByOrg && !canWrite) return null;
  return (
    <div
      role={suspended || suspendedByOrg ? "status" : undefined}
      className={
        "flex flex-wrap items-center justify-between gap-3 rounded-md border px-4 py-3 text-sm " +
        (suspended || suspendedByOrg ? "border-danger" : "border-line-soft")
      }
    >
      <div>
        <p className={suspended || suspendedByOrg ? "font-semibold text-danger" : "font-semibold"}>
          {suspended ? t("stop.active") : suspendedByOrg ? t("stop.byOrg") : t("stop.title")}
        </p>
        <p className="text-xs text-ink-60">{t(suspended ? "stop.activeHint" : "stop.hint")}</p>
        {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      </div>
      {canWrite && (
        <Button
          variant={suspended ? "primary" : "danger"}
          disabled={change.isPending}
          onClick={async () => {
            if (
              suspended ||
              (await confirm({
                title: t("stop.confirm", { name }),
                body: t("stop.confirmBody"),
                confirmLabel: t("stop.button"),
                danger: true,
              }))
            )
              change.mutate(!suspended);
          }}
        >
          {suspended ? t("stop.resume") : t("stop.button")}
        </Button>
      )}
    </div>
  );
}
