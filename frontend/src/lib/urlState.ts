import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { NAMED_WINDOWS, type TimeRange } from "../components/RangeControls";

// View state (window, filters, tab, page, selection) lives in the query string
// so the back button, a reload and a shared link all land on the same view.
// A value equal to its default is left out, keeping plain page URLs plain.

/** Keys to set; null or "" removes the key. */
export type UrlPatch = Record<string, string | null | undefined>;

export function useUrlState(): [
  URLSearchParams,
  (patch: UrlPatch, opts?: { replace?: boolean }) => void,
] {
  const [params, setParams] = useSearchParams();
  const update = useCallback(
    (patch: UrlPatch, opts: { replace?: boolean } = {}) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(patch)) {
            if (v == null || v === "") next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: opts.replace },
      ),
    [setParams],
  );
  return [params, update];
}

/** One discrete URL value (a tab, a sort, a checkbox) with a default.
 * Changes push a history entry; `reset` keys (say, the pager offset) are
 * cleared in the same navigation. */
export function useUrlParam<T extends string>(
  key: string,
  fallback: T,
  opts: { allowed?: readonly T[]; reset?: string[] } = {},
): [T, (value: T) => void] {
  const [params, update] = useUrlState();
  const raw = params.get(key);
  const value =
    raw !== null && (!opts.allowed || opts.allowed.includes(raw as T)) ? (raw as T) : fallback;
  const resetKeys = (opts.reset ?? []).join(",");
  const set = useCallback(
    (v: T) => {
      const patch: UrlPatch = { [key]: v === fallback ? null : v };
      for (const r of resetKeys ? resetKeys.split(",") : []) patch[r] = null;
      update(patch);
    },
    [key, fallback, resetKeys, update],
  );
  return [value, set];
}

/** A free-text filter bound to the URL. The input keeps local state (typing
 * never waits on navigation, so the caret does not jump); the value is
 * written back after `delayMs` idle, replacing the history entry rather than
 * pushing one per keystroke. Returns [input, setInput, committed]. */
export function useUrlText(
  key: string,
  opts: { delayMs?: number; reset?: string[] } = {},
): [string, (value: string) => void, string] {
  const [params, update] = useUrlState();
  const committed = params.get(key) ?? "";
  const [input, setInput] = useState(committed);
  // The value this hook last wrote. A URL change that differs from it came
  // from elsewhere (back button, a link) and replaces the input; our own
  // write landing while the user keeps typing must not.
  const written = useRef(committed);
  useEffect(() => {
    if (committed !== written.current) {
      written.current = committed;
      setInput(committed);
    }
  }, [committed]);
  const delayMs = opts.delayMs ?? 0;
  const resetKeys = (opts.reset ?? []).join(",");
  useEffect(() => {
    if (input === written.current) return;
    const timer = setTimeout(() => {
      written.current = input;
      const patch: UrlPatch = { [key]: input };
      for (const r of resetKeys ? resetKeys.split(",") : []) patch[r] = null;
      update(patch, { replace: true });
    }, delayMs);
    return () => clearTimeout(timer);
  }, [input, key, delayMs, resetKeys, update]);
  return [input, setInput, committed];
}

/** The page's time range: `window`, plus `since`/`until` in custom mode. */
export function useUrlRange(
  fallback: string,
  opts: { windows?: readonly { id: string }[]; reset?: string[] } = {},
): [TimeRange, (range: TimeRange) => void] {
  const [params, update] = useUrlState();
  const ids = (opts.windows ?? NAMED_WINDOWS).map((w) => w.id);
  const w = params.get("window");
  const since = params.get("since");
  const until = params.get("until");
  let range: TimeRange = { window: fallback };
  if (w === "custom" && since && until && Date.parse(until) > Date.parse(since)) {
    range = { window: "custom", since, until };
  } else if (w && ids.includes(w)) {
    range = { window: w };
  }
  const resetKeys = (opts.reset ?? []).join(",");
  const set = useCallback(
    (r: TimeRange) => {
      const patch: UrlPatch = {
        window: r.window === fallback ? null : r.window,
        since: r.window === "custom" ? r.since : null,
        until: r.window === "custom" ? r.until : null,
      };
      for (const k of resetKeys ? resetKeys.split(",") : []) patch[k] = null;
      // Custom bounds move with every datetime input change; replace so the
      // history holds the range, not each edit on the way there.
      update(patch, { replace: r.window === "custom" && range.window === "custom" });
    },
    // range.window only decides push vs replace.
    [fallback, resetKeys, update, range.window],
  );
  return [range, set];
}

/** Non-negative integer URL value (a pager offset). */
export function parseOffset(raw: string | null): number {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : 0;
}

/** The pager offset (`offset`). BrowserRouter renders URL changes as a
 * transition, so a page click is also held in local state: the query and the
 * pager's disabled state move on the click itself, not a render later. A URL
 * change from elsewhere (back button, a filter's reset) wins. */
export function useUrlOffset(): [number, (n: number) => void] {
  const [params, update] = useUrlState();
  const fromUrl = parseOffset(params.get("offset"));
  const [offset, setOffset] = useState(fromUrl);
  useEffect(() => setOffset(fromUrl), [fromUrl]);
  const set = useCallback(
    (n: number) => {
      setOffset(n);
      update({ offset: n > 0 ? String(n) : null });
    },
    [update],
  );
  return [offset, set];
}
