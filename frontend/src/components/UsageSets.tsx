import { useT } from "../lib/i18n";
import { USAGE_SETS, usageSetOf, type UsageSet } from "../lib/pages";

/** The three starting points for the navigation: who uses this gateway. The
 * one in force is pressed; a hand-made page selection matches none of them. */
export function UsageSets({
  hidden,
  onChoose,
  disabled,
}: {
  /** Null while it is not known yet: no set shows as the one in force. */
  hidden: readonly string[] | null;
  onChoose: (hidden: string[]) => void;
  disabled?: boolean;
}) {
  const t = useT();
  const current = hidden && usageSetOf(hidden);
  return (
    <div role="group" aria-label={t("usageSet.title")} className="grid gap-2 sm:grid-cols-3">
      {(Object.keys(USAGE_SETS) as UsageSet[]).map((set) => (
        <button
          key={set}
          type="button"
          aria-pressed={set === current}
          disabled={disabled || hidden === null}
          onClick={() => {
            if (set !== current) onChoose([...USAGE_SETS[set]].sort());
          }}
          className={
            "rounded-md border px-3 py-2 text-left transition disabled:opacity-45 " +
            (set === current ? "border-accent bg-hover-soft" : "border-line bg-white hover:bg-hover")
          }
        >
          <span className="block text-sm font-semibold">{t(`usageSet.${set}`)}</span>
          <span className="mt-0.5 block text-xs text-ink-70">{t(`usageSet.${set}Hint`)}</span>
        </button>
      ))}
    </div>
  );
}
