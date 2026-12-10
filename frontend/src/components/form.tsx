// The form shell every create/edit form shares.
//
// What it guarantees, so no form has to remember it:
// - Enter in a text field submits (it is a real <form>).
// - Save is never a dead button: submitting an incomplete form reveals each
//   field's error and moves focus to the first one, instead of a greyed-out
//   button that never says what it is waiting for.
// - Leaving with unsaved input asks first — a sidebar link, Cancel, Close, or
//   the tab itself — so a pasted API key is not thrown away by one click.
import { useCallback, useContext, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { Button, copyText, FormContext } from "./ui";
import { useConfirm } from "./confirm";
import { useT } from "../lib/i18n";

/** Ask before navigating away while `dirty`. Returns `leave(fn)`: run `fn`
 * (Close, Cancel) directly when clean, after a confirmation when dirty. */
export function useUnsavedGuard(dirty: boolean): (leave: () => void) => void {
  const t = useT();
  const confirm = useConfirm();
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const bypass = useRef(false);
  const ask = useCallback(
    () =>
      confirm({
        title: t("form.discardTitle"),
        body: t("form.discardBody"),
        confirmLabel: t("form.discard"),
        cancelLabel: t("form.keepEditing"),
        danger: true,
      }),
    [confirm, t],
  );

  useEffect(() => {
    if (!dirty) return;
    // The tab or window itself: only the browser's own prompt may run here.
    const beforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    // In-app links. Capture on the document runs before React Router's own
    // click handler (delegated at the root), so the navigation can be held,
    // asked about, and replayed with the same anchor once confirmed.
    const click = (e: MouseEvent) => {
      if (bypass.current || !dirtyRef.current) return;
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const anchor = (e.target as Element | null)?.closest?.("a[href]");
      if (!(anchor instanceof HTMLAnchorElement)) return;
      if (anchor.target && anchor.target !== "_self") return;
      if (anchor.origin !== window.location.origin) return;
      if (anchor.href === window.location.href) return;
      e.preventDefault();
      e.stopPropagation();
      void ask().then((ok) => {
        if (!ok) return;
        bypass.current = true;
        anchor.click();
        bypass.current = false;
      });
    };
    window.addEventListener("beforeunload", beforeUnload);
    document.addEventListener("click", click, true);
    return () => {
      window.removeEventListener("beforeunload", beforeUnload);
      document.removeEventListener("click", click, true);
    };
  }, [dirty, ask]);

  return useCallback(
    (leave: () => void) => {
      if (!dirtyRef.current) return leave();
      void ask().then((ok) => ok && leave());
    },
    [ask],
  );
}

/** Snapshot comparison for "has the operator changed anything". */
export function isDirty(initial: unknown, current: unknown): boolean {
  return JSON.stringify(initial) !== JSON.stringify(current);
}

export function Form({
  onSubmit,
  valid = true,
  children,
  className = "",
  ariaLabel,
}: {
  onSubmit: () => void;
  /** False while a required field is empty or malformed: submitting then
   * reveals the field errors instead of saving. */
  valid?: boolean;
  children: ReactNode;
  className?: string;
  ariaLabel?: string;
}) {
  const [revealed, setRevealed] = useState(false);
  const ref = useRef<HTMLFormElement>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    // A submit event bubbling out of a nested dialog form (the confirm
    // dialog is portalled elsewhere, but be strict) is not ours.
    if (e.target !== ref.current) return;
    if (!valid) {
      setRevealed(true);
      requestAnimationFrame(() => {
        const first = ref.current?.querySelector<HTMLElement>(
          "[data-invalid] input:not([disabled]), [data-invalid] select:not([disabled]), " +
            "[data-invalid] textarea:not([disabled]), [data-invalid] button:not([disabled])",
        );
        first?.focus();
      });
      return;
    }
    onSubmit();
  };
  return (
    <FormContext.Provider value={{ revealed }}>
      <form ref={ref} noValidate onSubmit={submit} className={className} aria-label={ariaLabel}>
        {children}
      </form>
    </FormContext.Provider>
  );
}

/** Runs `onReveal` once a submit has revealed the field errors — for
 * controls that are not a `Field` (repeated rows) but must show theirs too. */
export function RevealOnSubmit({ onReveal }: { onReveal: () => void }) {
  const form = useContext(FormContext);
  const revealed = form?.revealed ?? false;
  const run = useRef(onReveal);
  run.current = onReveal;
  useEffect(() => {
    if (revealed) run.current();
  }, [revealed]);
  return null;
}

/** One admin API request, as the form is about to send it. */
export interface RequestSpec {
  method: "POST" | "PATCH" | "PUT" | "DELETE";
  path: string;
  body?: unknown;
}

/** Shell-quote for a single-quoted argument. */
function sq(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

export function toCurl(specs: RequestSpec[]): string {
  return specs
    .map((spec) => {
      const lines = [
        `curl -X ${spec.method} "$EINFACHLLM_URL${spec.path}"`,
        `  -H "Authorization: Bearer $EINFACHLLM_ADMIN_TOKEN"`,
      ];
      if (spec.body !== undefined) {
        lines.push(`  -H 'Content-Type: application/json'`);
        // A secret stand-in leaves the single quotes for a moment, so the
        // shell expands `$NAME` into the JSON string at run time.
        const data = sq(JSON.stringify(spec.body, null, 2)).replace(
          /"__ENV:([A-Z0-9_]+)__"/g,
          (_, name: string) => `"'"$${name}"'"`,
        );
        lines.push(`  -d ${data}`);
      }
      return lines.join(" \\\n");
    })
    .join("\n\n");
}

/** "Copy as curl": the exact request(s) this form will send, for the
 * operator who clicks once to learn and then scripts it. Secrets the form
 * would stage are never copied — the caller puts a `$VARIABLE` in their place. */
export function CopyAsCurl({ specs }: { specs: () => RequestSpec[] }) {
  const t = useT();
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      title={t("form.copyCurlHint")}
      onClick={async () => {
        if (await copyText(toCurl(specs()))) {
          setCopied(true);
          setTimeout(() => setCopied(false), 1400);
        }
      }}
    >
      {copied ? t("ui.copied") : t("form.copyCurl")}
    </Button>
  );
}

/** The footer every form ends with: status on the left, actions on the right
 * in a fixed order — Copy as curl, Cancel, the primary action. */
export function FormActions({
  submitLabel,
  pendingLabel,
  pending,
  onCancel,
  curl,
  status,
  error,
}: {
  submitLabel: string;
  pendingLabel?: string;
  pending: boolean;
  onCancel?: () => void;
  curl?: () => RequestSpec[];
  /** Left-hand line: a live summary of what will be saved. */
  status?: ReactNode;
  error?: string | null;
}) {
  const t = useT();
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-soft bg-slate-50 px-4 py-3">
      <div className="min-w-0 space-y-1 text-xs text-ink-70">
        {status}
        {error && (
          <p role="alert" className="text-xs text-danger">
            {error}
          </p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {curl && <CopyAsCurl specs={curl} />}
        {onCancel && (
          // Off while the request is in flight: cancelling then would
          // close the form on a write that still lands.
          <Button variant="secondary" size="sm" onClick={onCancel} disabled={pending}>
            {t("form.cancel")}
          </Button>
        )}
        <Button type="submit" size="sm" disabled={pending}>
          {pending ? (pendingLabel ?? t("form.saving")) : submitLabel}
        </Button>
      </div>
    </div>
  );
}

/** Card header for an inline form: title, and a Close that goes through the
 * unsaved-changes guard like Cancel does. */
export function FormHeader({ title, onClose }: { title: string; onClose?: () => void }) {
  const t = useT();
  return (
    <div className="flex items-center justify-between gap-3 border-b border-line-soft px-4 py-3">
      <h2 className="text-sm font-semibold">{title}</h2>
      {onClose && (
        <Button variant="ghost" size="sm" onClick={onClose} aria-label={t("form.close")}>
          ✕
        </Button>
      )}
    </div>
  );
}

/** The stand-in the copied curl gets for a secret the form stages: it prints
 * as a shell-expanded `$NAME`, never as the secret that was typed. */
export function secretVar(name: string): string {
  return `__ENV:${name.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}__`;
}

/** Create/update of one structured metadata entry, then the publish that
 * applies it — the same two requests every metadata form sends. */
export function metadataSpecs(
  section: string,
  key: string | null,
  body: Record<string, unknown>,
): RequestSpec[] {
  const write: RequestSpec =
    key === null
      ? { method: "POST", path: `/admin/api/config/items/${section}`, body }
      : { method: "PATCH", path: `/admin/api/config/items/${section}/${encodeURIComponent(key)}`, body };
  return [write, { method: "POST", path: "/admin/reload" }];
}
