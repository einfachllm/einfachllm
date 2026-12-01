import { api, ApiError, type ReloadSummary } from "../api";
import type { MessageKey } from "./i18n";

// A structured edit writes the metadata draft; only POST /admin/reload
// publishes it. The reload validates more than the save (the live snapshot,
// DB-owned team and key references), so it can refuse a draft the save
// accepted. The edit is then stored but not live: the edit forms read the
// draft, the tables the published version. Callers must refetch either way —
// the draft revision moved — and say plainly that nothing was applied.
export class NotAppliedError extends ApiError {}

export async function publish(canReload: boolean): Promise<ReloadSummary | null> {
  if (!canReload) return null;
  try {
    return await api.reload();
  } catch (error) {
    throw new NotAppliedError(
      error instanceof ApiError ? error.status : 0,
      error instanceof Error ? error.message : String(error),
    );
  }
}

type T = (key: MessageKey, vars?: Record<string, string | number>) => string;

export function writeErrorMessage(error: unknown, t: T, fallback: MessageKey): string {
  if (error instanceof NotAppliedError) return t("config.savedNotApplied", { message: error.message });
  if (error instanceof ApiError) return error.message;
  return t(fallback);
}
