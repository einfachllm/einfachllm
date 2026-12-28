import type { AuditRow } from "../api";
import { auditActionKey } from "../lib/auditActions";
import { useT } from "../lib/i18n";

/** An audit action in words with its code beneath, or the code alone when
 *  this version has no words for it. Refused and failed events stand out. */
export function AuditAction({ row }: { row: AuditRow }) {
  const t = useT();
  const key = auditActionKey(row.action);
  const tone = row.outcome ? "font-semibold text-accent2-700" : "";
  if (!key) return <span className={`font-mono text-xs ${tone}`}>{row.action}</span>;
  return (
    <>
      <span className={`block ${tone}`}>{t(key)}</span>
      <span className="block font-mono text-[11px] text-slate-500">{row.action}</span>
    </>
  );
}
