// What an audit action code reads as. The codes themselves stay in the row,
// the filter and the exports: a SIEM rule is written against them.
import { en, type MessageKey } from "../locales/en.ts";

const PREFIX = "auditAction.";

function known(code: string): MessageKey | null {
  const key = PREFIX + code;
  return Object.hasOwn(en, key) ? (key as MessageKey) : null;
}

/** The message that says `action` in words: its own, else that of the longest
 *  family it belongs to (`ratelimit.*` for `ratelimit.rpm.team`). Null for a
 *  code this version of the UI does not know; show the code itself then. */
export function auditActionKey(action: string): MessageKey | null {
  const own = known(action);
  if (own) return own;
  for (let end = action.length; end > 0; end--) {
    const last = action[end - 1];
    if (last !== "." && last !== "_") continue;
    const family = known(`${action.slice(0, end)}*`);
    if (family) return family;
  }
  return null;
}
