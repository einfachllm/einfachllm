// "All" or "Only these" over a set of names (models, MCP servers, agents).
//
// The stored form of "all" is an empty list. Showing that as a row of chips
// with "none selected = all" made un-ticking the last chip widen a key from one
// model to every model, silently. Here "all" is a choice of its own, and
// "only these" with nothing picked is an error the form refuses to save.
import { useState } from "react";
import { Input, Seg, ToggleChip } from "./ui";
import { useT } from "../lib/i18n";

export type ScopeMode = "all" | "only";

/** Initial mode for a stored list: empty means all. */
export function scopeModeOf(selected: string[]): ScopeMode {
  return selected.length === 0 ? "all" : "only";
}

/** The list to store: empty for "all", the picks otherwise. */
export function scopeValue(mode: ScopeMode, selected: string[]): string[] {
  return mode === "all" ? [] : selected;
}

/** "Only these" with nothing picked. */
export function scopeInvalid(mode: ScopeMode, selected: string[]): boolean {
  return mode === "only" && selected.length === 0;
}

// Past this many options the chips get a filter box.
const FILTER_FROM = 12;

export function ScopePicker({
  label,
  allLabel,
  options,
  mode,
  selected,
  onMode,
  onChange,
  revealError = true,
}: {
  label: string;
  /** e.g. "All models" — what the empty list grants. */
  allLabel: string;
  options: string[];
  mode: ScopeMode;
  selected: string[];
  onMode: (mode: ScopeMode) => void;
  onChange: (selected: string[]) => void;
  /** Whether a missing pick is shown yet (a Form reveals on submit). */
  revealError?: boolean;
}) {
  const t = useT();
  const [filter, setFilter] = useState("");
  const q = filter.trim().toLowerCase();
  const shown = q ? options.filter((o) => o.toLowerCase().includes(q)) : options;
  const invalid = scopeInvalid(mode, selected);
  const toggle = (name: string) =>
    onChange(selected.includes(name) ? selected.filter((s) => s !== name) : [...selected, name]);
  return (
    <div className="space-y-2" data-invalid={invalid ? "" : undefined}>
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-xs text-ink-70">{label}</span>
        <Seg
          options={[
            { id: "all" as ScopeMode, label: allLabel },
            { id: "only" as ScopeMode, label: t("scope.only") },
          ]}
          value={mode}
          onChange={onMode}
        />
        {mode === "only" && (
          <span className="text-xs text-ink-60">
            {t("scope.selected", { n: selected.length, total: options.length })}
          </span>
        )}
      </div>
      {mode === "only" && (
        <>
          {options.length > FILTER_FROM && (
            <div className="max-w-xs">
              <Input
                aria-label={t("scope.filter", { label })}
                placeholder={t("scope.filterPlaceholder")}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
          )}
          <div className="flex max-h-48 flex-wrap gap-2 overflow-y-auto">
            {shown.map((name) => (
              <ToggleChip key={name} pressed={selected.includes(name)} onToggle={() => toggle(name)}>
                {name}
              </ToggleChip>
            ))}
            {options.length === 0 && <span className="text-xs text-ink-60">{t("scope.noOptions")}</span>}
          </div>
          {invalid && revealError && (
            <p className="text-xs text-danger">{t("scope.pickOne", { all: allLabel })}</p>
          )}
        </>
      )}
    </div>
  );
}
