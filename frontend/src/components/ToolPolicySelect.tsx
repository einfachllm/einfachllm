import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../api";
import { useT } from "../lib/i18n";
import { useOptionLabel, usePolicySummaries } from "./PolicyPickers";
import { Field, Select } from "./ui";

// The tool-access policy names, for every form that attaches one. The
// definitions are deployment-wide (any policies:read holder sees them);
// the ATTACH routes enforce their own permissions server-side.
export function useToolPolicyNames(): { names: string[]; defaultName: string | null } {
  const q = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false });
  return {
    names: (q.data?.tool_access_policies ?? []).map((p) => p.name).sort(),
    defaultName: q.data?.tool_access_default ?? null,
  };
}

/** The tool-access select on its own, controlled: every option names the
 * rules its policy enforces. `ToolPolicySelect` wires it to the attach
 * route; a form that saves several fields at once (the team's limits)
 * holds the value itself. */
export function ToolPolicyPicker({
  value,
  onChange,
  noneLabel,
  disabled = false,
  label,
  title,
}: {
  value: string;
  onChange: (value: string) => void;
  noneLabel: string;
  disabled?: boolean;
  label?: string;
  title?: string;
}) {
  const t = useT();
  const { names } = useToolPolicyNames();
  const summaries = usePolicySummaries();
  const optionLabel = useOptionLabel();
  // A dangling name stays visible: it enforces nothing, and hiding it would
  // hide the typo.
  const options = value && value !== "unlimited" && !names.includes(value) ? [...names, value] : names;
  return (
    <Field label={label ?? t("toolPolicy.label")}>
      <Select value={value} disabled={disabled} title={title} onChange={(e) => onChange(e.target.value)}>
        <option value="">{noneLabel}</option>
        <option value="unlimited">{t("teams.policyUnlimited")}</option>
        {options.map((name) => (
          <option key={name} value={name}>
            {optionLabel(name, summaries.tool(name), summaries.loaded)}
          </option>
        ))}
      </Select>
    </Field>
  );
}

/** The "none" label of a tool-access select: a key or user inherits the
 * scope default; an org or team ceiling has none. */
export function useToolPolicyNoneLabel(
  scope: "orgs" | "teams" | "users" | "keys",
  inherited: string | null = null,
): string {
  const t = useT();
  return scope === "keys" || scope === "users"
    ? inherited
      ? t("toolPolicy.inheritDefault", { name: inherited })
      : t("toolPolicy.inheritNone")
    : t("toolPolicy.noCeiling");
}

// A tool_policy attachment, wired to PUT …/tool-policy: the change applies
// at once (the attach routes are their own permission surface — ceilings
// need global policies:write, personal attachments team-wide reach — so
// this control never rides an entity's PATCH body). `inherited` names the
// scope default a key or user falls back to while unset; ceilings have none.
export function ToolPolicySelect({
  scope,
  id,
  value,
  canWrite,
  inherited = null,
  label,
}: {
  scope: "orgs" | "teams" | "users" | "keys";
  id: string;
  value: string | null;
  canWrite: boolean;
  inherited?: string | null;
  label?: string;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const current = value ?? "";
  const noneLabel = useToolPolicyNoneLabel(scope, inherited);
  const change = async (next: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.attachToolPolicy(scope, id, next || null);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["policies"] }),
        qc.invalidateQueries({ queryKey: ["keys"] }),
        qc.invalidateQueries({ queryKey: ["key", id] }),
        qc.invalidateQueries({ queryKey: ["key-mcp-access", id] }),
        qc.invalidateQueries({ queryKey: ["teams"] }),
        qc.invalidateQueries({ queryKey: ["team", id] }),
        qc.invalidateQueries({ queryKey: ["orgs"] }),
        qc.invalidateQueries({ queryKey: ["org", id] }),
        qc.invalidateQueries({ queryKey: ["users"] }),
      ]);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <ToolPolicyPicker
        value={current}
        onChange={(next) => void change(next)}
        noneLabel={noneLabel}
        disabled={!canWrite || busy}
        label={label}
      />
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}
