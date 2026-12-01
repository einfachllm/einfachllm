// Effective limits (#156): every scope that bounds one membership — the
// member scope, the team, the org, and with a model picked the model and the
// providers it routes to — with each scope's rate policy, its budget windows
// with spend and reset, and the binding scope per dimension. A key carries no
// limits of its own (D4); its panel is its owner's membership.
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type EffectiveLimits, type EffectiveScope } from "../api";
import { rateText, resetText, spendText } from "../lib/budget";
import { num, useMoney } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { Select } from "./ui";

type Row = { label: string; scope: EffectiveScope | undefined };

function sourceNote(scope: EffectiveScope | undefined, t: ReturnType<typeof useT>): string {
  const sources = [scope?.policy?.source, scope?.budget?.source];
  if (sources.includes("dangling") || sources.includes("inactive"))
    return t("effective.enforcesNothing");
  if (sources.includes("default")) return t("effective.fromDefault");
  return "";
}

export function EffectiveLimitsPanel({
  load,
  queryKey,
}: {
  /** The effective-limits read, with the optional model. */
  load: (model?: string) => Promise<EffectiveLimits>;
  queryKey: unknown[];
}) {
  const t = useT();
  const money = useMoney();
  const [model, setModel] = useState("");
  const catalog = useQuery({ queryKey: ["model-catalog"], queryFn: api.modelCatalog, retry: false });
  const q = useQuery({
    queryKey: [...queryKey, model],
    queryFn: () => load(model || undefined),
    retry: false,
  });
  if (q.isError) {
    return <p className="text-xs text-amber-600">{t("keyDetail.limitsUnavailable")}</p>;
  }
  if (!q.data) return <p className="text-xs text-slate-500">…</p>;
  const eff = q.data;
  const rows: Row[] = [
    { label: t("keyDetail.scope.member"), scope: eff.member },
    { label: t("keyDetail.scope.team"), scope: eff.team },
    { label: t("keyDetail.scope.org"), scope: eff.org },
  ];
  if (eff.model) rows.push({ label: t("effective.model", { name: eff.model.name }), scope: eff.model });
  for (const provider of eff.providers ?? [])
    rows.push({ label: t("effective.provider", { id: provider.id }), scope: provider });
  const binding = eff.binding;
  const scopeLabel = (scope: string) =>
    scope.startsWith("provider:")
      ? t("effective.provider", { id: scope.slice("provider:".length) })
      : t(`policies.scope.${scope}` as MessageKey);

  return (
    <div className="text-sm" data-testid="effective-limits">
      <div className="mb-2 flex items-center gap-2">
        <label className="text-xs text-slate-500" htmlFor="effective-model">
          {t("effective.forModel")}
        </label>
        <Select
          id="effective-model"
          className="w-56"
          value={model}
          onChange={(e) => setModel(e.target.value)}
        >
          <option value="">{t("effective.anyModel")}</option>
          {(catalog.data ?? []).map((m) => (
            <option key={m.name} value={m.name}>
              {m.name}
            </option>
          ))}
        </Select>
      </div>
      <table className="w-full text-xs">
        <tbody>
          {rows.map(({ label, scope }) => {
            const rate = rateText(scope?.policy, t);
            const windows = scope?.budget?.windows ?? [];
            const note = sourceNote(scope, t);
            return (
              <tr key={label} className="border-t border-line-soft align-top">
                <td className="py-1.5 pr-3 text-slate-500">{label}</td>
                <td className="py-1.5 pr-3">
                  {scope?.policy?.name ? (
                    <>
                      <span className="font-mono">{scope.policy.name}</span>
                      {rate && <span className="text-slate-600"> · {rate}</span>}
                    </>
                  ) : (
                    <span className="text-slate-400">—</span>
                  )}
                </td>
                <td className="py-1.5">
                  {windows.length === 0 ? (
                    <span className="text-slate-400">{scope?.budget?.name ?? "—"}</span>
                  ) : (
                    windows.map((w) => (
                      <div key={w.period}>
                        <span className="text-slate-500">
                          {t(`policies.period.${w.period}` as MessageKey)}:
                        </span>{" "}
                        {spendText(w, money, t)}{" "}
                        <span className="text-slate-400">· {resetText(w, t)}</span>
                      </div>
                    ))
                  )}
                  {note && <div className="text-amber-700">{note}</div>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {binding && (
        <p className="mt-2 text-xs text-slate-600" data-testid="effective-binding">
          {binding.rpm
            ? t("effective.bindingRpm", {
                value: num.format(binding.rpm.value),
                scope: scopeLabel(binding.rpm.scope),
              })
            : t("effective.noRpm")}
          {" · "}
          {binding.budget
            ? t("effective.bindingBudget", {
                remaining: money(binding.budget.remaining),
                period: t(`policies.period.${binding.budget.period}` as MessageKey),
                scope: scopeLabel(binding.budget.scope),
              })
            : t("effective.noBudget")}
        </p>
      )}
    </div>
  );
}
