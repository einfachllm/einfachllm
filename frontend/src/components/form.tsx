// The form shell every create/edit form shares.
//
// What it guarantees, so no form has to remember it:
// - Enter in a text field submits (it is a real <form>).
// - Save is never a dead button: submitting an incomplete form reveals each
//   field's error and moves focus to the first one, instead of a greyed-out
//   button that never says what it is waiting for.
// - Leaving with unsaved input asks first — a sidebar link, Cancel, Close, or
//   the tab itself — so a pasted API key is not thrown away by one click.
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { Button, copyText, FormContext } from "./ui";
import { useConfirm } from "./confirm";
import { useT } from "../lib/i18n";
import { toCurl, type RequestSpec } from "../lib/curl";

export { metadataSpecs, secretVar, toCurl, type RequestSpec } from "../lib/curl";

// Every mounted guard that currently holds unsaved input, so code that
// navigates without a link (the page search, keyboard shortcuts) and the
// shared document click listener coordinate one confirmation across all
// simultaneously dirty forms.
const dirtyGuards = new Set<() => Promise<boolean>>();
let replayingNavigation = false;
let listenersAttached = false;

const onBeforeUnload = (e: BeforeUnloadEvent) => {
  if (dirtyGuards.size === 0) return;
  e.preventDefault();
  e.returnValue = "";
};

// In-app links. Capture on the document runs before React Router's own
// click handler (delegated at the root), so the navigation can be held,
// asked about once across all dirty forms, and replayed once confirmed.
const onDocumentClick = (e: MouseEvent) => {
  if (replayingNavigation || dirtyGuards.size === 0) return;
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const anchor = (e.target as Element | null)?.closest?.("a[href]");
  if (!(anchor instanceof HTMLAnchorElement)) return;
  if (anchor.target && anchor.target !== "_self") return;
  if (anchor.origin !== window.location.origin) return;
  if (anchor.href === window.location.href) return;
  e.preventDefault();
  e.stopPropagation();
  void confirmLeave().then((ok) => {
    if (!ok) return;
    replayingNavigation = true;
    try {
      anchor.click();
    } finally {
      replayingNavigation = false;
    }
  });
};

function syncNavigationListeners() {
  if (dirtyGuards.size > 0 && !listenersAttached) {
    window.addEventListener("beforeunload", onBeforeUnload);
    document.addEventListener("click", onDocumentClick, true);
    listenersAttached = true;
  } else if (dirtyGuards.size === 0 && listenersAttached) {
    window.removeEventListener("beforeunload", onBeforeUnload);
    document.removeEventListener("click", onDocumentClick, true);
    listenersAttached = false;
  }
}

/** For programmatic navigation: resolves true when no form holds unsaved
 * input, or once the operator agreed to discard it. */
export async function confirmLeave(): Promise<boolean> {
  const first = dirtyGuards.values().next();
  if (first.done) return true;
  return first.value();
}

/** Ask before navigating away while `dirty`. Returns `leave(fn)`: run `fn`
 * (Close, Cancel) directly when clean, after a confirmation when dirty. */
export function useUnsavedGuard(dirty: boolean): (leave: () => void) => void {
  const t = useT();
  const confirm = useConfirm();
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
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
    dirtyGuards.add(ask);
    syncNavigationListeners();
    return () => {
      dirtyGuards.delete(ask);
      syncNavigationListeners();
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

// The form's own validity, for controls that must refuse the same way Save
// does (Copy as curl must not export a request Save would refuse).
const FormValidContext = createContext(true);

export function Form({
  onSubmit,
  onInvalid,
  valid = true,
  children,
  className = "",
  ariaLabel,
}: {
  onSubmit: () => void;
  /** False while a required field is empty or malformed: submitting then
   * reveals the field errors instead of saving. */
  valid?: boolean;
  /** Runs when a submit is refused, before focus moves to the first error:
   * open a folded section that holds it. */
  onInvalid?: () => void;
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
      onInvalid?.();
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
      <FormValidContext.Provider value={valid}>
        <form ref={ref} noValidate onSubmit={submit} className={className} aria-label={ariaLabel}>
          {children}
        </form>
      </FormValidContext.Provider>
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

/** "Copy as curl": the exact request(s) this form will send, for the
 * operator who clicks once to learn and then scripts it. Secrets the form
 * would stage are never copied — the caller puts a `$VARIABLE` in their place. */
export function CopyAsCurl({ specs }: { specs: () => RequestSpec[] }) {
  const t = useT();
  const valid = useContext(FormValidContext);
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      title={t("form.copyCurlHint")}
      onClick={async (e) => {
        // A request Save would refuse is not exported either (an empty
        // "Only these" scope would serialize exactly like "All"): show the
        // form's errors instead, the same way a refused Save does.
        if (!valid) {
          e.currentTarget.form?.requestSubmit();
          return;
        }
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
    <div className="sticky bottom-0 z-10 flex flex-wrap items-center justify-between gap-3 rounded-b-md border-t border-line-soft bg-slate-50 px-4 py-3">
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
export function FormHeader({
  title,
  onClose,
  pending = false,
}: {
  title: string;
  onClose?: () => void;
  /** A write in flight: Close is off, like Cancel (FormActions). */
  pending?: boolean;
}) {
  const t = useT();
  return (
    <div className="flex items-center justify-between gap-3 rounded-t-md border-b border-line-soft px-4 py-3">
      <h2 className="text-sm font-semibold">{title}</h2>
      {onClose && (
        <Button variant="ghost" size="sm" onClick={onClose} disabled={pending} aria-label={t("form.close")}>
          ✕
        </Button>
      )}
    </div>
  );
}

