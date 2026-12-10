// A list table the viewer shapes: which columns show (remembered per browser),
// sort by any column (in the URL, so a link or the back button keeps it), CSV
// export of what is shown, and rows that open a detail view. Shared by the
// Teams, Providers and Models lists so they behave the same.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { num } from "../lib/format";
import { useT, type MessageKey } from "../lib/i18n";
import { loadColumns, saveColumns } from "../lib/prefs";
import { csvCell } from "../lib/safeExport";
import { useUrlState } from "../lib/urlState";
import { rowCls, Th, THead } from "./ui";
import { confirmLeave } from "./form";

export type CellValue = string | number | null;

export interface Column<R> {
  id: string;
  label: MessageKey;
  right?: boolean;
  /** Sorting and the default text. null sorts last and renders "—". */
  value: (row: R) => CellValue;
  /** Rendering; defaults to the formatted value. */
  cell?: (row: R) => ReactNode;
  /** CSV cells (and their headers) when one column is several values. */
  csv?: (row: R) => string[];
  csvHead?: string[];
  /** Extra classes for the column's cells and header. */
  className?: string;
  /** First column only: a second line under the link (an id, a note). */
  sub?: (row: R) => ReactNode;
}

// The first column is the row's handle: always shown, linked to `href`.

/** The plain text of a value: numbers localised, null as "". */
export function plainValue(value: CellValue): string {
  return value == null ? "" : typeof value === "number" ? num.format(value) : value;
}

/** Download `rows` as a CSV file; values, not formatted labels. */
export function downloadCsv(filename: string, rows: string[][]): void {
  const csv = rows.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** The "Columns" dropdown: one checkbox per optional column. */
function ColumnPicker<R>({
  columns,
  visible,
  onChange,
}: {
  columns: Column<R>[];
  visible: string[];
  onChange: (next: string[] | null) => void;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  return (
    <div className="relative" ref={box}>
      <button
        type="button"
        aria-expanded={open}
        className="rounded border border-slate-300 px-2 py-1 text-xs hover:bg-slate-50"
        onClick={() => setOpen((v) => !v)}
      >
        {t("table.columns")}
      </button>
      {open && (
        <div
          role="group"
          aria-label={t("table.columns")}
          className="absolute right-0 z-20 mt-1 w-56 rounded-md border border-line bg-white p-2 shadow-lg"
        >
          {columns.slice(1).map((c) => (
            <label key={c.id} className="flex items-center gap-2 px-1 py-1 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={visible.includes(c.id)}
                onChange={(e) =>
                  onChange(
                    e.target.checked
                      ? columns.map((x) => x.id).filter((id) => id === c.id || visible.includes(id))
                      : visible.filter((id) => id !== c.id),
                  )
                }
              />
              {t(c.label)}
            </label>
          ))}
          <button
            type="button"
            className="mt-1 w-full border-t border-line-soft pt-1.5 text-left text-xs text-slate-500 hover:underline"
            onClick={() => onChange(null)}
          >
            {t("table.columnsReset")}
          </button>
        </div>
      )}
    </div>
  );
}

export interface DataTableProps<R> {
  /** Storage key for the column choice, and the CSV file name. */
  table: string;
  columns: Column<R>[];
  /** Ids shown until the viewer chooses; the first column always shows. */
  defaultColumns: string[];
  rows: R[];
  rowKey: (row: R) => string;
  /** Where a row leads; the first cell links there and a row click opens it. */
  href: (row: R) => string;
  /** A trailing cell of row actions; its clicks do not open the row. */
  actions?: (row: R) => ReactNode;
  /** Toolbar content before the CSV / Columns controls (buttons, filters). */
  toolbar?: ReactNode;
  /** The heading, left of the toolbar. */
  title?: ReactNode;
  /** The total before filtering, for the "n of m" count. */
  total?: number;
  rowTitle?: (row: R) => string;
  /** Rendered under the table when `rows` is empty. */
  empty?: ReactNode;
}

export function DataTable<R>({
  table,
  columns,
  defaultColumns,
  rows,
  rowKey,
  href,
  actions,
  toolbar,
  title,
  total,
  rowTitle,
  empty,
}: DataTableProps<R>) {
  const t = useT();
  const navigate = useNavigate();
  const [params, updateUrl] = useUrlState();
  const [stored, setStored] = useState<string[] | null>(() => loadColumns(table));
  const handle = columns[0];
  const visibleIds = [handle.id, ...(stored ?? defaultColumns).filter((id) => id !== handle.id)];
  const shown = columns.filter((c) => visibleIds.includes(c.id));
  const setColumns = (next: string[] | null) => {
    setStored(next);
    saveColumns(table, next);
  };

  // Sort column and direction change together, so they are written in one
  // URL patch: two setters in one click would each start from the same
  // render-time params and the second would undo the first.
  const ids = columns.map((c) => c.id);
  const sort = ids.includes(params.get("sort") ?? "") ? params.get("sort")! : handle.id;
  const dir = params.get("dir") === "desc" ? "desc" : "asc";
  const sortCol = columns.find((c) => c.id === sort) ?? handle;
  const sorted = [...rows].sort((a, b) => {
    const va = sortCol.value(a);
    const vb = sortCol.value(b);
    // Unset values sort last in either direction.
    if (va == null || vb == null) return va == null ? (vb == null ? 0 : 1) : -1;
    const cmp =
      typeof va === "number" && typeof vb === "number"
        ? va - vb
        : String(va).localeCompare(String(vb));
    return dir === "asc" ? cmp : -cmp;
  });
  const toggleSort = (id: string) => {
    const nextDir = sort === id && dir === "asc" ? "desc" : "asc";
    updateUrl({ sort: id === handle.id ? null : id, dir: nextDir === "asc" ? null : nextDir });
  };

  const exportCsv = () => {
    const head = shown.flatMap((c) => c.csvHead ?? [t(c.label)]);
    const body = sorted.map((r) => shown.flatMap((c) => (c.csv ? c.csv(r) : [plainValue(c.value(r))])));
    downloadCsv(`${table}.csv`, [head, ...body]);
  };

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          {title}
          {total != null && (
            <span className="text-xs text-slate-500">
              {t("table.count", { shown: rows.length, total })}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {toolbar}
          <button
            className="rounded border border-slate-300 px-2 py-1 text-xs hover:bg-slate-50"
            disabled={rows.length === 0}
            onClick={exportCsv}
          >
            {t("table.exportCsv")}
          </button>
          <ColumnPicker columns={columns} visible={visibleIds} onChange={setColumns} />
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <THead>
            {shown.map((c) => (
              <Th key={c.id} right={c.right} className={c.className ?? ""}>
                <button
                  type="button"
                  className="uppercase tracking-[0.08em] hover:text-slate-900"
                  aria-sort={sort === c.id ? (dir === "asc" ? "ascending" : "descending") : undefined}
                  title={t("table.sortBy", { column: t(c.label) })}
                  onClick={() => toggleSort(c.id)}
                >
                  {t(c.label)}
                  <span aria-hidden="true" className="ml-1 inline-block w-2">
                    {sort === c.id ? (dir === "asc" ? "▲" : "▼") : ""}
                  </span>
                </button>
              </Th>
            ))}
            {actions && <Th />}
          </THead>
          <tbody>
            {sorted.map((r) => (
              <tr
                key={rowKey(r)}
                className={rowCls + " cursor-pointer"}
                onClick={() => void confirmLeave().then((ok) => ok && navigate(href(r)))}
                title={rowTitle?.(r)}
              >
                {shown.map((c) => {
                  const content = c.cell ? c.cell(r) : plainValue(c.value(r)) || "—";
                  return (
                    <td
                      key={c.id}
                      className={
                        "py-2 pr-3 align-middle " +
                        (c.right ? "text-right tabular-nums " : "") +
                        (c.className ?? "")
                      }
                    >
                      {c === handle ? (
                        <>
                          <Link
                            to={href(r)}
                            onClick={(e) => e.stopPropagation()}
                            className="font-medium hover:underline"
                          >
                            {content}
                          </Link>
                          {c.sub?.(r)}
                        </>
                      ) : (
                        content
                      )}
                    </td>
                  );
                })}
                {actions && (
                  <td className="py-2 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    {actions(r)}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length === 0 && empty}
    </>
  );
}
