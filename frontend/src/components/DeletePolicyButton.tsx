import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { useT } from "../lib/i18n";
import { useConfirm } from "./confirm";

/** Delete a policy (any kind) with all its versions. Offered only while
 * nothing names it: the server refuses a referenced policy with a 409 that
 * lists the references, and that message is shown if the list was stale. */
export function DeletePolicyButton({
  id,
  name,
  inUse,
  disabled = false,
  onDeleted,
}: {
  id: string;
  name: string;
  inUse: boolean;
  disabled?: boolean;
  onDeleted: () => void;
}) {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const remove = async () => {
    if (!(await confirm({ title: t("policies.deleteConfirm", { name }), confirmLabel: t("confirm.delete"), danger: true }))) return;
    setBusy(true);
    setError(null);
    try {
      await api.deletePolicy(id);
      onDeleted();
      qc.removeQueries({ queryKey: ["policy", id] });
      await qc.invalidateQueries({ queryKey: ["policies"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <span className="inline-flex flex-col">
      <button
        type="button"
        className="rounded-md border border-red-300 px-4 py-2 text-sm font-semibold text-red-700 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-45"
        disabled={disabled || busy || inUse}
        title={inUse ? t("policies.deleteInUse") : undefined}
        onClick={() => void remove()}
      >
        {t("policies.delete")}
      </button>
      {error && (
        <span role="alert" className="mt-1 max-w-md text-xs text-red-600">
          {error}
        </span>
      )}
    </span>
  );
}
