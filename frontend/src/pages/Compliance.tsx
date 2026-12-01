import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type Team } from "../api";
import { Card, Kpi, rowCls, Th, THead } from "../components/ui";
import { useT, type MessageKey } from "../lib/i18n";

// EU AI Act compliance overview: every application (team) grouped by its
// declared risk class, so an operator can see at a glance which applications are
// high-risk / Annex III and which retain full inference content.
const ORDER = ["high", "limited", "minimal", "unclassified"] as const;

// Risk classes → message keys, translated at render (hooks stay inside
// components).
const LABEL_KEYS: Record<string, MessageKey> = {
  high: "compliance.class.high",
  limited: "compliance.class.limited",
  minimal: "compliance.class.minimal",
  unclassified: "compliance.class.unclassified",
};

const HEAD: Record<string, string> = {
  high: "text-red-700",
  limited: "text-amber-700",
  minimal: "text-slate-600",
  unclassified: "text-slate-400",
};

export function Compliance() {
  const t = useT();
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const rows = teams.data ?? [];

  const groups = new Map<string, Team[]>();
  for (const tm of rows) {
    const key = tm.risk_class ?? "unclassified";
    const list = groups.get(key);
    if (list) list.push(tm);
    else groups.set(key, [tm]);
  }

  const count = (cls: string) => groups.get(cls)?.length ?? 0;
  const annexIii = rows.filter((tm) => tm.annex_iii).length;
  // A use case with no accountable owner is the gap an audit asks about first.
  const ownerless = rows.filter((tm) => !tm.owner).length;
  return (
    <div className="space-y-6">
      {teams.isSuccess && rows.length > 0 && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Kpi label={t("compliance.kpi.high")} value={String(count("high"))} />
          <Kpi label={t("compliance.kpi.annexIii")} value={String(annexIii)} />
          <Kpi label={t("compliance.kpi.unclassified")} value={String(count("unclassified"))} />
          <Kpi label={t("compliance.kpi.ownerless")} value={String(ownerless)} />
        </div>
      )}
      <Card>
        <h2 className="mb-1 text-sm font-semibold">{t("compliance.title")}</h2>
        <p className="mb-4 text-xs text-slate-500">{t("compliance.intro")}</p>
        {ORDER.filter((c) => groups.has(c)).map((cls) => (
          <div key={cls} className="mb-5 last:mb-0">
            <h3 className={`mb-2 text-xs font-semibold uppercase tracking-wide ${HEAD[cls]}`}>
              {t(LABEL_KEYS[cls])} · {groups.get(cls)!.length}
            </h3>
            <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <THead>
                <Th>{t("compliance.th.team")}</Th>
                <Th>{t("compliance.th.useCase")}</Th>
                <Th>{t("compliance.th.annexIii")}</Th>
                <Th>{t("compliance.th.owner")}</Th>
                <Th>{t("compliance.th.contentAudit")}</Th>
                <Th>{t("compliance.th.contentExport")}</Th>
              </THead>
              <tbody>
                {groups.get(cls)!.map((tm) => (
                  <tr key={tm.id} className={rowCls}>
                    <td className="py-1.5 font-medium">
                      <Link to={`/teams/${encodeURIComponent(tm.id)}`} className="hover:underline">
                        {tm.name}
                      </Link>
                    </td>
                    <td className="py-1.5 text-slate-600">
                      {tm.use_case ?? <span className="text-slate-400">{t("teams.useCaseMissing")}</span>}
                    </td>
                    <td className="py-1.5">
                      {tm.annex_iii ? (
                        <span className="rounded bg-red-600 px-1 py-0.5 text-[10px] font-semibold text-white">
                          {t("compliance.yes")}
                        </span>
                      ) : (
                        <span className="text-slate-400">{t("compliance.no")}</span>
                      )}
                    </td>
                    <td className="py-1.5 text-slate-600">
                      {tm.owner ?? <span className="text-amber-700">{t("compliance.ownerMissing")}</span>}
                    </td>
                    <td className="py-1.5">
                      {tm.audit_content ? (
                        <span className="text-amber-700">{t("compliance.enabled")}</span>
                      ) : (
                        <span className="text-slate-400">{t("compliance.off")}</span>
                      )}
                    </td>
                    <td className="py-1.5">
                      {tm.allow_content_export_langfuse ? (
                        <span className="text-amber-700">{t("compliance.enabled")}</span>
                      ) : (
                        <span className="text-slate-400">{t("compliance.off")}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </div>
        ))}
        {rows.length === 0 && <p className="text-sm text-slate-500">{t("compliance.noTeams")}</p>}
      </Card>
    </div>
  );
}
