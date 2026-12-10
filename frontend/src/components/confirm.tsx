// In-app confirmation dialog, replacing window.confirm().
//
// window.confirm() can say nothing but one line of plain text: it cannot put
// the thing being deleted in bold, list what breaks with it, or ask the
// operator to type a name before a delete that takes a whole team or
// organization with it. It also blocks the page and looks like the browser
// rather than the product. `useConfirm()` returns an async replacement:
//
//   const confirm = useConfirm();
//   if (await confirm({ title, body, confirmLabel, danger: true })) remove();
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Button, Input } from "./ui";
import { useT } from "../lib/i18n";

export interface ConfirmOptions {
  title: string;
  /** What happens, in a sentence or two; may hold <strong> names. */
  body?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  /** Destructive: the confirming button prints in the danger colour. */
  danger?: boolean;
  /** For deletes that cascade: the operator types this text to unlock it. */
  typeToConfirm?: string;
}

type Ask = (options: ConfirmOptions) => Promise<boolean>;

const ConfirmContext = createContext<Ask | null>(null);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<{
    options: ConfirmOptions;
    resolve: (ok: boolean) => void;
  } | null>(null);
  const ask = useCallback<Ask>(
    (options) =>
      new Promise<boolean>((resolve) => {
        setPending({ options, resolve });
      }),
    [],
  );
  const settle = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
  };
  return (
    <ConfirmContext.Provider value={ask}>
      {children}
      {pending && <ConfirmDialog options={pending.options} onSettle={settle} />}
    </ConfirmContext.Provider>
  );
}

/** The async confirm. Outside a provider (an isolated test render) it falls
 * back to window.confirm so a caller never silently skips the question. */
export function useConfirm(): Ask {
  const ask = useContext(ConfirmContext);
  return (
    ask ??
    ((options) =>
      Promise.resolve(window.confirm(options.title + (typeof options.body === "string" ? `\n\n${options.body}` : ""))))
  );
}

function ConfirmDialog({
  options,
  onSettle,
}: {
  options: ConfirmOptions;
  onSettle: (ok: boolean) => void;
}) {
  const t = useT();
  const ref = useRef<HTMLDialogElement>(null);
  const [typed, setTyped] = useState("");
  const locked = options.typeToConfirm !== undefined && typed.trim() !== options.typeToConfirm;
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby="confirm-title"
      // Escape fires `cancel`; a native close must still settle the promise.
      onCancel={(e) => {
        e.preventDefault();
        onSettle(false);
      }}
      // A press on the backdrop (the dialog element itself, outside its box).
      onClick={(e) => {
        if (e.target === ref.current) onSettle(false);
      }}
      // m-auto: Tailwind's preflight zeroes the margin the UA centres a modal with.
      className="m-auto w-[min(28rem,calc(100vw-2rem))] rounded-md border border-line bg-white p-0 text-slate-900 shadow-xl backdrop:bg-slate-900/40"
    >
      <form
        method="dialog"
        className="space-y-4 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          if (!locked) onSettle(true);
        }}
      >
        <h2 id="confirm-title" className="text-base font-semibold">
          {options.title}
        </h2>
        {options.body && <div className="text-sm text-slate-700">{options.body}</div>}
        {options.typeToConfirm !== undefined && (
          <label className="block space-y-1">
            <span className="text-xs text-ink-70">
              {t("confirm.typeToConfirm", { text: options.typeToConfirm })}
            </span>
            <Input
              autoFocus
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
          </label>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button
            variant="secondary"
            autoFocus={options.typeToConfirm === undefined}
            onClick={() => onSettle(false)}
          >
            {options.cancelLabel ?? t("form.cancel")}
          </Button>
          <Button type="submit" variant={options.danger ? "danger" : "primary"} disabled={locked}>
            {options.confirmLabel ?? t("confirm.ok")}
          </Button>
        </div>
      </form>
    </dialog>
  );
}
