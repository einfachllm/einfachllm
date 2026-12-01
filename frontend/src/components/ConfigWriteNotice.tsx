import type { ConfigWriteBlock } from "../api";
import { useT } from "../lib/i18n";
import type { MessageKey } from "../locales/en";

// Why the config pages are read-only here. Greying a button out without saying
// why is the difference between "this deployment is managed elsewhere" and
// "something is broken", and the operator cannot tell them apart.

const REASONS: Record<ConfigWriteBlock, MessageKey> = {
  disabled: "configWrite.disabled",
  kubernetes: "configWrite.kubernetes",
  read_only: "configWrite.readOnly",
};

export function ConfigWriteNotice({ reason }: { reason: ConfigWriteBlock | null | undefined }) {
  const t = useT();
  if (!reason) return null;
  return (
    <p className="rounded-md border border-amber-300 bg-amber-50 p-2 text-xs text-amber-800">
      {t(REASONS[reason])}
    </p>
  );
}
