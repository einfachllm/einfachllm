import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { Button, Card, Select } from "./ui";
import { useT } from "../lib/i18n";

// The one place a scope fallback is edited. Three defaults exist and they are
// three different fields, not three copies of a form:
//
//  - `member`      the rate policy a team member inherits when the team names
//                  no `member_limit_policy` of its own;
//  - `member_budget` the budget policy that member inherits;
//  - `tool_access` the tool-access policy a caller with no attachment inherits.
//
// Each control writes ONLY its own field: the rate and budget defaults share
// `PUT /admin/api/policies/defaults`, where an absent field keeps the stored
// value and an explicit null clears it, so saving one can never rewrite the
// other. The tool-access default has its own route. (Before this card the
// budget picker sent the rate default it had read at render time, so saving a
// budget default silently replaced the rate default with a stale value.)
//
// `unlimited` is not a default — it is the per-team opt-out — so it is not
// offered here.
interface FallbacksProps {
  limitNames: string[];
  budgetNames: string[];
  toolNames: string[];
  defaults: { member?: string | null; member_budget?: string | null };
  toolDefault: string | null;
  canWrite: boolean;
}

/** One select + save button, saving through its own request. */
function FallbackRow({
  label,
  hint,
  value,
  names,
  canWrite,
  save,
}: {
  label: string;
  hint: string;
  value: string | null;
  names: string[];
  canWrite: boolean;
  /** The new name, or null for "none". */
  save: (name: string | null) => Promise<unknown>;
}) {
  const t = useT();
  const [selected, setSelected] = useState(value ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Re-seed when the server value changes (a peer pod, or our own save).
  useEffect(() => setSelected(value ?? ""), [value]);
  const dirty = selected !== (value ?? "");
  // A pending choice whose policy was deactivated meanwhile (the list
  // refetched and no longer offers it) must not be saved: it would store a
  // fallback that enforces nothing. The server refuses it too; this keeps
  // the button from offering a save that can only fail. Clearing ("") and an
  // untouched stored value stay as they are.
  const stale = dirty && selected !== "" && !names.includes(selected);
  // The stored fallback stays selectable even when it is no longer offered
  // (its policy was deactivated), so the select shows the truth instead of
  // silently reading "none".
  const kept = [value, stale ? selected : null].filter(
    (name): name is string => !!name && !names.includes(name),
  );
  const options = [...new Set([...kept, ...names])];
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await save(selected || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="min-w-0">
      <label className="block text-xs text-slate-500">
        {label}
        <Select
          value={selected}
          disabled={busy || !canWrite}
          onChange={(e) => setSelected(e.target.value)}
          className="mt-1 w-full max-w-xs"
        >
          <option value="">{t("policies.defaults.none")}</option>
          {options.map((name) => (
            <option key={name} value={name}>
              {name}
              {names.includes(name) ? "" : ` (${t("policies.status.inactive")})`}
            </option>
          ))}
        </Select>
      </label>
      <p className="mt-1 text-xs text-slate-400">{hint}</p>
      {canWrite && stale && (
        <p className="mt-1 text-xs text-amber-700" role="note">
          {t("policies.fallbacks.pickActive")}
        </p>
      )}
      {canWrite && dirty && !stale && (
        <Button type="button" disabled={busy} onClick={() => void submit()} className="mt-2">
          {busy ? t("common.loading") : t("policies.fallbacks.save")}
        </Button>
      )}
      {error && <p className="mt-1 text-sm text-red-600">{error}</p>}
    </div>
  );
}

export function PolicyFallbacks({
  limitNames,
  budgetNames,
  toolNames,
  defaults,
  toolDefault,
  canWrite,
}: FallbacksProps) {
  const t = useT();
  const qc = useQueryClient();
  // Every fallback writes into the same list payload, so one invalidation
  // covers all three.
  const saveRate = async (member: string | null) => {
    await api.setPolicyDefaults({ member });
    await qc.invalidateQueries({ queryKey: ["policies"] });
  };
  const saveBudget = async (member_budget: string | null) => {
    await api.setPolicyDefaults({ member_budget });
    await qc.invalidateQueries({ queryKey: ["policies"] });
  };
  const saveTool = async (policy: string | null) => {
    await api.setToolAccessDefault(policy);
    await qc.invalidateQueries({ queryKey: ["policies"] });
  };
  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold">{t("policies.fallbacks.title")}</h2>
      <p className="mb-3 text-xs text-slate-500">{t("policies.fallbacks.intro")}</p>
      <div className="grid gap-4 md:grid-cols-3">
        <FallbackRow
          label={t("policies.fallbacks.rate")}
          hint={t("policies.fallbacks.rateHint")}
          value={defaults.member ?? null}
          names={limitNames}
          canWrite={canWrite}
          save={saveRate}
        />
        <FallbackRow
          label={t("policies.fallbacks.budget")}
          hint={t("policies.fallbacks.budgetHint")}
          value={defaults.member_budget ?? null}
          names={budgetNames}
          canWrite={canWrite}
          save={saveBudget}
        />
        <FallbackRow
          label={t("policies.fallbacks.toolAccess")}
          hint={t("policies.fallbacks.toolAccessHint")}
          value={toolDefault}
          names={toolNames}
          canWrite={canWrite}
          save={saveTool}
        />
      </div>
      <p className="mt-3 text-xs text-slate-400">{t("policies.fallbacks.optOut")}</p>
    </Card>
  );
}
