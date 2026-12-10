import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { OPENABLE_REGIONS, REGIONS, effectiveRegions, normalizeRegion, regionLabelKey } from "../lib/regions";
import { useT } from "../lib/i18n";
import { Select, Tag } from "./ui";

/** The deployment's default open regions (`governance.open_regions`), or
 * undefined while unknown. */
export function useDefaultRegions(): string[] | undefined {
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: Infinity });
  return meta.data?.open_regions;
}

/** Under an upstream's region picker: who can reach it. Nothing for a
 * region the deployment opens by default. */
export function RegionNotice({ region }: { region: string }) {
  const t = useT();
  const defaults = useDefaultRegions();
  const r = normalizeRegion(region);
  if (r === "unassigned") {
    return <p className="mt-3 text-xs text-amber-700">{t("region.unassignedWarning")}</p>;
  }
  if (!defaults || defaults.includes(r)) return null;
  return (
    <p className="mt-3 text-xs text-amber-700">
      {t("region.closedWarning", {
        region: t(regionLabelKey(r)),
        defaults: defaults.map((d) => t(regionLabelKey(d))).join(", ") || "—",
      })}
    </p>
  );
}

/** Where an upstream runs: one of the continents, on-prem, or unassigned. */
export function RegionSelect({
  value,
  onChange,
  disabled,
}: {
  value: string;
  onChange: (region: string) => void;
  disabled?: boolean;
}) {
  const t = useT();
  return (
    <Select value={normalizeRegion(value)} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      {REGIONS.map((region) => (
        <option key={region} value={region}>
          {t(regionLabelKey(region))}
        </option>
      ))}
    </Select>
  );
}

/** A set of openable regions as checkboxes, in display order. */
export function RegionChecklist({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: readonly string[];
  onChange: (regions: string[]) => void;
  disabled?: boolean;
}) {
  const t = useT();
  const selected = new Set(value);
  return (
    <fieldset className="space-y-1" disabled={disabled}>
      <legend className="text-xs text-ink-70">{label}</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
        {OPENABLE_REGIONS.map((region) => (
          <label key={region} className="flex items-center gap-1.5 text-sm">
            <input
              type="checkbox"
              className="accent-accent"
              checked={selected.has(region)}
              onChange={(e) => {
                const next = new Set(selected);
                if (e.target.checked) next.add(region);
                else next.delete(region);
                onChange(OPENABLE_REGIONS.filter((r) => next.has(r)));
              }}
            />
            {t(regionLabelKey(region))}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** The badge colours (press register, no off-palette hues): on-prem quiet
 * ink, Europe cyan, every other continent magenta, unassigned process
 * yellow — nobody reaches it. */
export function regionBadgeClass(region: string | null | undefined): string {
  const r = normalizeRegion(region);
  if (r === "local") return "bg-hover text-slate-700";
  if (r === "eu") return "bg-accent-100 text-accent-800";
  if (r === "unassigned") return "bg-amber-100 text-amber-700";
  return "bg-accent2-100 text-accent2-800";
}

/** A model's or upstream's region as a small badge. */
export function RegionBadge({ region }: { region: string | null | undefined }) {
  const t = useT();
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${regionBadgeClass(region)}`}>
      {t(regionLabelKey(region))}
    </span>
  );
}

/** An organization's regions: follow the deployment default (`null`) or
 * its own list, which replaces the default rather than extending it. */
export function OrgRegionsField({
  value,
  onChange,
  disabled,
}: {
  value: string[] | null;
  onChange: (regions: string[] | null) => void;
  disabled?: boolean;
}) {
  const t = useT();
  const defaults = useDefaultRegions();
  const names = (list: readonly string[]) =>
    list.map((r) => t(regionLabelKey(r))).join(", ") || t("orgs.regionsNone");
  return (
    <fieldset className="space-y-2" disabled={disabled}>
      <legend className="text-xs text-ink-70">{t("orgs.fieldRegions")}</legend>
      <label className="flex items-center gap-2 text-sm">
        <input type="radio" className="accent-accent" checked={value === null} onChange={() => onChange(null)} />
        {defaults !== undefined
          ? t("orgs.regionsDefault", { regions: names(defaults) })
          : t("orgs.regionsFollowDefault")}
      </label>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="radio"
          className="accent-accent"
          checked={value !== null}
          disabled={value === null && defaults === undefined}
          onChange={() => {
            if (defaults !== undefined) onChange(effectiveRegions(null, defaults));
          }}
        />
        {t("orgs.regionsOwn")}
      </label>
      {value !== null && (
        <div className="pl-6">
          <RegionChecklist label={t("orgs.regionsOwnLabel")} value={value} onChange={onChange} />
        </div>
      )}
      <p className="text-xs text-slate-500">{t("orgs.regionsHint")}</p>
    </fieldset>
  );
}

/** What an org reaches, as text: its own list, or "default (…)". */
export function OrgRegionsSummary({ allowed }: { allowed: string[] | null }) {
  const t = useT();
  const defaults = useDefaultRegions() ?? [];
  const list = effectiveRegions(allowed, defaults)
    .map((r) => t(regionLabelKey(r)))
    .join(", ");
  if (allowed === null) {
    return (
      <span className="text-slate-500">
        {t("orgs.regionsFollowDefault")}
        {list && ` (${list})`}
      </span>
    );
  }
  return <span>{list || t("orgs.regionsNone")}</span>;
}

/** A region as a chip; an upstream nobody can reach is flagged. */
export function RegionTag({ region }: { region: string | null | undefined }) {
  const t = useT();
  const r = normalizeRegion(region);
  return <Tag color={r === "unassigned" ? "accent2" : "neutral"}>{t(regionLabelKey(r))}</Tag>;
}
