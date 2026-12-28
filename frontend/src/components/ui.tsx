// Broadsheet primitives (Tailwind). Hand-rolled against the design-system
// recipes in the "AI Gateway Development" Claude Design project (broadsheet.css):
// flat surface cards, print-shop corners, cyan as the one interactive ink.
import {
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import type {
  KeyboardEvent as ReactKeyboardEvent,
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactElement,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from "react";
import { useT } from "../lib/i18n";

/**
 * Copy `text` to the clipboard. The async clipboard API only exists in secure
 * contexts (HTTPS or localhost); the admin app is commonly served over plain
 * HTTP on a LAN host, so fall back to a hidden textarea plus the legacy
 * execCommand path, which works there. Resolves false when both fail.
 */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/** Small button that copies `text` to the clipboard and briefly confirms. */
export function CopyButton({ text, label }: { text: string; label?: string }) {
  const t = useT();
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="rounded-sm border border-line px-2 py-0.5 text-xs text-slate-600 hover:bg-hover"
      onClick={async () => {
        if (await copyText(text)) {
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        }
      }}
    >
      {copied ? t("ui.copied") : (label ?? t("ui.copy"))}
    </button>
  );
}

/** One button vocabulary for the whole app.
 *
 * - `primary`: the one action a surface exists for (Save, Create). One per form.
 * - `secondary`: every other action that sits beside it (Cancel, Add group,
 *   Copy as curl), and the "Add …" toggles in list headers.
 * - `ghost`: quiet inline actions (Close in a card header, row links).
 * - `danger`: the confirming button of a destructive dialog.
 *
 * `type` defaults to "button", not the browser's "submit": a form submits only
 * through the button that says so, never through a chip or an "Add row" that
 * happens to sit inside it. */
export function Button({
  className = "",
  variant = "primary",
  size = "md",
  type = "button",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
}) {
  const look = {
    primary: "bg-accent font-semibold text-on-accent hover:bg-accent-600 active:bg-accent-700",
    secondary: "border border-line bg-white font-medium text-slate-700 hover:border-line-strong hover:bg-hover",
    ghost: "font-medium text-slate-600 hover:bg-hover",
    danger: "bg-danger font-semibold text-on-accent hover:opacity-90",
  }[variant];
  const dims = size === "sm" ? "px-3 py-1.5 text-xs" : "px-4 py-2 text-sm";
  return (
    <button
      type={type}
      className={
        "btn inline-flex items-center justify-center gap-1.5 rounded-md transition " +
        "disabled:cursor-not-allowed disabled:opacity-45 " +
        `${look} ${dims} ` +
        className
      }
      {...props}
    />
  );
}

const fieldCls =
  "w-full rounded-md border border-line bg-white px-3 py-2 text-sm " +
  "caret-accent outline-none placeholder:text-ink-placeholder " +
  "hover:border-line-strong focus:border-accent disabled:bg-slate-50 disabled:text-ink-65 " +
  "aria-[invalid=true]:border-danger ";

export function Input({
  className = "",
  unit,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & {
  /** Short unit suffix displayed inside the right edge (e.g. "€/1M"). */
  unit?: string;
}) {
  if (!unit) return <input className={fieldCls + className} {...props} />;
  return (
    <div className="relative flex items-center">
      <input className={fieldCls + "pr-14 " + className} {...props} />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute right-2.5 select-none font-mono text-[11px] text-ink-60"
      >
        {unit}
      </span>
    </div>
  );
}

export function Textarea({
  className = "",
  ...props
}: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={fieldCls + "resize-y " + className} {...props} />;
}

/** A secret field. Typed secrets are masked by default with an optional peek
 * toggle so operators can verify pasted values before saving; a `${ENV}` /
 * `${local:…}` reference is not a secret, so it stays readable while it is one. */
export function SecretInput({ value, className = "", ...props }: InputHTMLAttributes<HTMLInputElement>) {
  const t = useT();
  const [revealed, setRevealed] = useState(false);
  const text = typeof value === "string" ? value : "";
  const reference = /^\$\{[^}]*\}$/.test(text.trim());
  const canPeek = !reference && text.length > 0 && !props.disabled;
  return (
    <div className="relative flex items-center">
      <Input
        {...props}
        value={value}
        className={(canPeek ? "pr-14 " : "") + className}
        type={reference || revealed ? "text" : "password"}
        autoComplete="off"
        spellCheck={false}
      />
      {canPeek && (
        <button
          type="button"
          aria-pressed={revealed}
          aria-label={revealed ? t("form.hideSecret") : t("form.showSecret")}
          onClick={() => setRevealed((v) => !v)}
          className="absolute right-2 rounded-sm px-1.5 py-0.5 text-[11px] font-medium text-ink-60 hover:bg-hover hover:text-slate-900"
        >
          {revealed ? t("form.hideSecret") : t("form.showSecret")}
        </button>
      )}
    </div>
  );
}

/** Pressed/unpressed chip for multi-choice sets (models, capabilities, MCP
 * servers). One look everywhere, and the state is announced (`aria-pressed`). */
export function ToggleChip({
  pressed,
  onToggle,
  children,
  title,
  disabled,
}: {
  pressed: boolean;
  onToggle: () => void;
  children: ReactNode;
  title?: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      title={title}
      disabled={disabled}
      onClick={onToggle}
      className={
        "inline-flex items-center rounded-sm border px-2.5 py-1 text-xs font-medium transition disabled:opacity-45 " +
        (pressed
          ? "border-accent bg-accent text-on-accent"
          : "border-line bg-white text-slate-700 hover:border-line-strong hover:bg-hover")
      }
    >
      {children}
    </button>
  );
}

/** Field that must not join the browser's password machinery: not offered for
 * autofill, not saved as a credential, not treated as a username/password pair.
 *
 * `off` is the right token on a *login* secret. The usual "keep Chrome off this
 * password field" token is `new-password`, but on a login page that says the
 * opposite — it flags the value as a credential Chrome should offer to save,
 * which is exactly what must not happen to a deployment master key.
 *
 * It is best-effort, not a guarantee: Chrome ignores `off` on `type=password`
 * for autofill specifically, and the reveal affordance (the key glyph the
 * operator sees inside the field) is a separate browser infobar that no
 * autocomplete token removes. What `off` buys is that the value is not
 * remembered; the glyph is Chrome's own and the operator can dismiss it. */
export const NO_PASSWORD_MANAGER = "off";

// Gap between the code boxes, mirrored by `gap-1.5` on the wrapper: a press
// there belongs to the nearer box rather than falling outside the field.
const GAP = 6;

/** One-time-code field: a single input under `length` boxes.
 *
 * Why one input and not `length` of them. Six short numeric fields are exactly
 * what password managers and autofill heuristics read as a credential group —
 * the last thing a TOTP needs — while a single input still carries
 * `autocomplete="one-time-code"`, so the code the OS offers lands in one
 * keystroke-free action. It also keeps the value a plain digit string, and
 * gives the field one caret instead of six that can disagree.
 *
 * `value` is that string: digits, left-packed, at most `length` of them. A
 * cursor sits among them; Backspace and Delete take a digit out and the ones
 * after it shift up, because that is what a code field does everywhere else and
 * a code with a hole in the middle is not a thing anyone can submit.
 *
 * `invalid` is the caller's "this code was refused", not a per-keystroke check:
 * a TOTP is only knowable once the sixth digit is in, so the boxes stay neutral
 * while the operator is still typing. */
export function OtpInput({
  value,
  onChange,
  length = 6,
  invalid = false,
  autoFocus = false,
  ariaLabel,
  describedBy,
  id,
}: {
  value: string;
  onChange: (next: string) => void;
  length?: number;
  invalid?: boolean;
  autoFocus?: boolean;
  ariaLabel: string;
  describedBy?: string;
  id?: string;
}) {
  // The value is the whole truth: digits, left-packed, at most `length` of
  // them. Both the boxes and the real input render from it, so they cannot
  // disagree, and a caller clearing it (the login page does on a mode switch)
  // clears the field rather than leaving stale boxes behind.
  const code = value.replace(/[^0-9]/g, "").slice(0, length);
  // The cursor, in React state and nowhere else.
  //
  // The input's own DOM selection was tried and cannot work: React re-asserts a
  // controlled input's value asynchronously, and the browser moves the caret of
  // an input it rewrote. Reading the selection then returns positions that
  // belong to an earlier render — six digits typed at speed came out in the
  // wrong boxes (`123456` became `231564`). State is what the boxes are
  // painted from, so the cursor the operator sees and the cursor the next
  // keystroke uses are the same value.
  const [caret, setCaret] = useState(0);
  // Whether the field is focused, as state — not `document.activeElement` read
  // during render. That read is a dependency React knows nothing about, so the
  // cursor box would be painted from whatever focus happened to be when the
  // component last rendered, and could stay wrong after a click or a Tab.
  const [focused, setFocused] = useState(false);
  // The clipboard fills the whole field at once — the common path, since an
  // authenticator app hands over a code rather than a keystroke. Taken always,
  // even when it holds no digit: the boxes are the only thing the operator
  // reads, so text this field cannot use must not be left standing in one of
  // them.
  //
  // Cancelled, and nothing more. React keeps its own idea of what the input
  // holds and re-asserts it after a render; stopping propagation here would
  // hide the paste from that bookkeeping, and the next render would then write
  // back the value React still believes in — a code the operator has since
  // pasted away. `preventDefault` alone keeps Chromium from running its own
  // insertText while leaving React's tracker intact.
  const onPasteCode = (clipboardText: string) => {
    const pasted = clipboardText.replace(/[^0-9]/g, "").slice(0, length);
    onChange(pasted);
    setCaret(pasted.length);
    holdFocus();
    return pasted;
  };
  const boxRefs = useRef<(HTMLSpanElement | null)[]>([]);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const pasteRef = useRef(onPasteCode);
  pasteRef.current = onPasteCode;
  // Take the paste on the element, in the capture phase. React's delegated
  // onPaste runs at the root, by which time a real browser has already carried
  // the clipboard into the input's editor; cancelling here is what keeps text
  // the field cannot use — a pasted "hunter2", say — out of the boxes the
  // operator reads. The digits are taken from the clipboard directly, so a
  // code with spaces or dashes between them still fills the field in one go.
  //
  // The element is written to as well, to the code that was accepted. A
  // controlled input is re-asserted by React only when it thinks the value
  // changed; a clipboard the field rejected (no digits in it) leaves the code
  // unchanged, so nothing else would pull the browser's own write back out of
  // the element, and a "2" from "hunter2" would sit there invisible behind the
  // empty boxes and go out on submit.
  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    const fill = (e: ClipboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const raw = e.clipboardData?.getData("text") ?? "";
      const pasted = pasteRef.current(raw);
      el.value = pasted;
    };
    el.addEventListener("paste", fill, true);
    return () => el.removeEventListener("paste", fill, true);
  }, []);
  // Keep the element on the code it renders.
  //
  // The field is controlled, so the code the boxes show is the only truth; but
  // the input can still be written from a path React does not see — a paste the
  // browser applies through its editor before any page handler runs, an
  // extension, a `fill()` that sets the value directly. React re-asserts the
  // value only when it believes it changed, so such a write would otherwise
  // stick, and the element would then hold a code the operator is not looking
  // at — a "2" from a rejected "hunter2" that would go out on submit. The
  // boxes are repainted on every render, so this is where the element is
  // brought back to agree with them.
  useEffect(() => {
    const el = inputRef.current;
    if (el && el.value !== code) el.value = code;
  });
  // The cursor sits at an *edge* of the digits, 0..length, the way a text caret
  // stands between characters: after the last digit when the code is complete,
  // which is no box at all (box indices stop at length-1). Box i is the one the
  // next digit lands in, or the one under the cursor once the field is full —
  // typing then overwrites it (see onKeyDown), so highlighting it is what the
  // key is about to do to that box.
  const at = Math.max(0, Math.min(caret, code.length));
  // On a full code there is no edge left to stand at, so the cursor is folded
  // onto the digit a keystroke would affect — otherwise the highlight would
  // refuse to move when ArrowLeft says it did.
  const cursorAt = (i: number) => focused && i === Math.min(at, length - 1);

  // A caller clearing the code from outside — the login page does it on a mode
  // switch, and the browser's own fill can empty it — takes the cursor with it.
  // A cursor left pointing at box 4 of an empty field is a position that no
  // longer exists, and the next keystroke would land against nothing.
  const lastLen = useRef(code.length);
  if (lastLen.current !== code.length) {
    const was = lastLen.current;
    lastLen.current = code.length;
    if (code.length === 0 && was !== 0) setCaret(0);
  }

  const holdFocus = () => {
    inputRef.current?.focus();
  };
  const moveTo = (i: number) => setCaret(Math.max(0, Math.min(i, length)));

  // Every keystroke reaches the wrapper — from the focused input, or from a box
  // under the pointer — so this is the single place a key is interpreted, and
  // each handled key calls preventDefault so the browser makes no edit of its
  // own on top of ours. Its deletions would leave a hole, its insertions an
  // overshoot, and neither is what a code field does.
  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const digits = Array.from(code);
    if (/^[0-9]$/.test(e.key)) {
      e.preventDefault();
      // The field is full and the cursor sits on a digit: typing there would
      // push a digit past the sixth box and silently drop the code's last
      // character, so the key is refused. Overtype instead — the cursor is on
      // the digit the operator is looking at. Moving the cursor back and typing
      // is how a digit is inserted deliberately.
      if (digits.length >= length && at < length) {
        digits[at] = e.key;
        onChange(digits.join(""));
        return;
      }
      if (digits.length >= length) return;
      // Insert at the cursor: digits after it shift up, as they do in every
      // code field, so the code never holds a gap the operator cannot see.
      digits.splice(at, 0, e.key);
      onChange(digits.join(""));
      setCaret(at + 1);
    } else if (e.key === "Backspace" || e.key === "Delete") {
      e.preventDefault();
      const i = e.key === "Backspace" ? at - 1 : at;
      if (i < 0 || i >= digits.length) return;
      digits.splice(i, 1);
      onChange(digits.join(""));
      setCaret(Math.min(i, digits.length));
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      holdFocus();
      moveTo(at - 1);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      holdFocus();
      moveTo(at + 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      holdFocus();
      moveTo(0);
    } else if (e.key === "End") {
      e.preventDefault();
      holdFocus();
      moveTo(code.length);
    }
  };

  // Which digit the pointer meant. Hit-testing cannot be used: the transparent
  // input lies above the boxes to take the keyboard, so `e.target` is always
  // the input. The x of the press against the boxes' own rects says it instead.
  const caretFromPointer = (x: number) => {
    const i = boxRefs.current.findIndex(b => {
      if (!b) return false;
      const r = b.getBoundingClientRect();
      // The gap between two boxes belongs to the nearer one.
      return x >= r.left - GAP / 2 && x <= r.right + GAP / 2;
    });
    if (i < 0) return code.length;
    const r = boxRefs.current[i]!.getBoundingClientRect();
    return x > r.left + r.width / 2 ? i + 1 : i;
  };

  const boxCls = (filled: boolean, cursor: boolean) =>
    // Surface and ink are the ones every other input already uses (`Input`,
    // `Select`): a second set of colours for the same field would have to
    // track every theme instead of inheriting them.
    "flex h-10 w-8 items-center justify-center rounded-md border bg-white font-mono text-base " +
    (invalid
      ? "border-red-500 text-danger "
      : filled
        ? "border-line-strong "
        : "border-line text-ink-65 ") +
    (cursor ? "border-accent ring-2 ring-accent/30 " : "") +
    "transition";

  return (
    <div
      className="relative flex gap-1.5"
      onKeyDown={onKeyDown}
      onClick={(e) => {
        holdFocus();
        moveTo(caretFromPointer(e.clientX));
      }}
    >
      {Array.from({ length }, (_, i) => (
        <span
          key={i}
          ref={(node) => {
            boxRefs.current[i] = node;
          }}
          aria-hidden="true"
          data-box={i}
          // The cursor is announced as an attribute rather than only a class:
          // it is the one piece of state a test (or a debugging human) needs to
          // read back, and a class list is not a stable thing to match on.
          data-cursor={cursorAt(i) ? (at >= length ? "after" : "on") : undefined}
          className={boxCls(i < code.length, cursorAt(i))}
        >
          {code[i] ?? ""}
        </span>
      ))}
      <input
        ref={(el) => {
          inputRef.current = el;
        }}
        // The control: what a screen reader announces (name, value,
        // aria-invalid) and what the browser's one-time-code fill targets. It
        // stays focusable and in the tab order; taking it out of the
        // accessibility tree would delete the field from the page.
        //
        // Transparent, beneath the boxes, and its own caret hidden
        // (`caret-color`) — the highlighted box is the cursor the operator
        // reads, and there is only one.
        className="absolute inset-0 h-full w-full cursor-text select-text opacity-0 caret-transparent"
        inputMode="numeric"
        pattern="[0-9]*"
        maxLength={length}
        autoComplete="one-time-code"
        id={id}
        aria-label={ariaLabel}
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        autoFocus={autoFocus}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        value={code}
        // Keystrokes are cancelled in onKeyDown and a paste in onPaste, so this
        // is a write the browser made itself — the OS one-time-code fill, above
        // all. Its digits are kept, that is all the operator can have meant,
        // and the cursor goes behind them so the next keystroke extends the
        // code rather than cutting into it.
        onChange={(e) => {
          const next = e.currentTarget.value.replace(/[^0-9]/g, "").slice(0, length);
          onChange(next);
          setCaret(next.length);
        }}
      />
    </div>
  );
}

export function Select({ className = "", ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={fieldCls + className} {...props} />;
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  // The surface fill yields to an explicit bg-* override (utility order in the
  // generated CSS is not guaranteed, so don't rely on "last class wins").
  const bg = className.split(" ").some((c) => c.startsWith("bg-")) ? "" : "bg-white ";
  return (
    <div className={"surface rounded-md border border-line-soft p-4 " + bg + className}>{children}</div>
  );
}

/** Broadsheet table header: micro-cap ink labels over a hairline rule (the
 * Dashboard TopTable treatment, codified). Children are `Th` cells. */
export function THead({ children }: { children: ReactNode }) {
  return (
    <thead className="text-left text-[11px] uppercase tracking-[0.08em] text-ink-60">
      <tr className="border-b border-line">{children}</tr>
    </thead>
  );
}

export function Th({
  right = false,
  className = "",
  children,
}: {
  right?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  return (
    <th
      className={
        "whitespace-nowrap py-1.5 font-normal " + (right ? "text-right " : "") + className
      }
    >
      {children}
    </th>
  );
}

/** Body-row treatment matching `THead`: hairline rule + quiet hover. Rows that
 * should not read as hoverable (inline edit forms, detail expansions) use
 * `rowStaticCls` instead. */
export const rowCls = "border-b border-line-soft hover:bg-hover-soft";
export const rowStaticCls = "border-b border-line-soft";

/** Quiet centered empty state for lists and tables. `action` is the button that
 *  adds the first entry: pass it only to a reader who may add one, and only
 *  when the list itself is empty rather than filtered down to nothing. The
 *  page then leaves its own Add button out, so there is one place to press. */
export function Empty({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="py-8 text-center">
      <p className="text-sm text-slate-500">{title}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

/** What a `Form` tells its fields: whether a submit has been attempted, so a
 * field shows its error only after the operator asked to save — not while
 * they are still typing the first character. Outside a `Form` errors show at
 * once. */
export const FormContext = createContext<{ revealed: boolean } | null>(null);

// The controls `Field` may decorate directly: they spread their props onto the
// DOM element, so `aria-*` reaches the input. Anything else (a picker made of
// several controls) is found by `data-invalid` on the wrapper instead.
const decoratable = new Set<unknown>([Input, Select, Textarea, SecretInput, "input", "select", "textarea"]);

/** Label + control + hint + error, wired together.
 *
 * - `required` prints a marker next to the label and sets `aria-required`.
 *   The marker is CSS generated content with empty alt text, so the control's
 *   accessible name stays the label itself ("ID", not "ID*").
 * - `hint` sits under the control, outside the `<label>`, and is the control's
 *   `aria-describedby` — one place for help text instead of loose `<p>`s.
 * - `error` replaces the hint once revealed, marks the control `aria-invalid`
 *   and lets `Form` focus the first field that has one. */
export function Field({
  label,
  children,
  required = false,
  hint,
  error,
  className = "",
}: {
  label: string;
  children: ReactNode;
  required?: boolean;
  hint?: ReactNode;
  error?: string | null;
  className?: string;
}) {
  const id = useId();
  const form = useContext(FormContext);
  const shown = error && (form ? form.revealed : true) ? error : null;
  const hintId = hint && !shown ? `${id}-hint` : undefined;
  const errorId = shown ? `${id}-error` : undefined;
  const describedBy = errorId ?? hintId;
  let control = children;
  let explicitFor: string | undefined;
  if (isValidElement(children) && decoratable.has(children.type)) {
    const props = children.props as Record<string, unknown>;
    const needsExplicitLabel =
      children.type === SecretInput ||
      (children.type === Input && Boolean(props.unit));
    if (needsExplicitLabel) {
      explicitFor = typeof props.id === "string" ? props.id : `${id}-control`;
    }
    control = cloneElement(children as ReactElement<Record<string, unknown>>, {
      ...(explicitFor ? { id: explicitFor } : {}),
      "aria-describedby":
        [props["aria-describedby"], describedBy].filter(Boolean).join(" ") || undefined,
      "aria-invalid": shown ? true : props["aria-invalid"],
      "aria-required": required || props["aria-required"] || undefined,
    });
  }
  return (
    <div className={"min-w-0 " + className} data-invalid={error ? "" : undefined}>
      {explicitFor ? (
        <div className="space-y-1">
          <label
            htmlFor={explicitFor}
            className={"block text-xs text-ink-70" + (required ? " required-mark" : "")}
          >
            {label}
          </label>
          {control}
        </div>
      ) : (
        <label className="block space-y-1">
          <span className={"text-xs text-ink-70" + (required ? " required-mark" : "")}>{label}</span>
          {control}
        </label>
      )}
      {shown ? (
        <p id={errorId} className="mt-1 text-xs text-danger">
          {shown}
        </p>
      ) : (
        hint && (
          <p id={hintId} className="mt-1 text-xs text-ink-60">
            {hint}
          </p>
        )
      )}
    </div>
  );
}

/** Theme-consistent checkbox with an optional description underneath.
 * The hint sits outside `<label>` and is linked via `aria-describedby`, so the
 * control's accessible name stays the label alone. */
export function Checkbox({
  label,
  checked,
  onChange,
  hint,
  disabled,
  className = "",
}: {
  label: ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
  hint?: ReactNode;
  disabled?: boolean;
  className?: string;
}) {
  const id = useId();
  return (
    <div className={"text-sm " + className}>
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          className="accent-accent"
          checked={checked}
          disabled={disabled}
          aria-describedby={hint ? `${id}-hint` : undefined}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span>{label}</span>
      </label>
      {hint && (
        <p id={`${id}-hint`} className="ml-5 text-xs text-ink-60">
          {hint}
        </p>
      )}
    </div>
  );
}

/** Section heading inside a long form, with a Required / Optional badge. */
export function FormSection({
  title,
  optional = false,
  description,
  children,
  collapsible = false,
  defaultOpen = true,
  open,
  onOpenChange,
  summary,
}: {
  title: string;
  optional?: boolean;
  description?: ReactNode;
  children: ReactNode;
  /** Optional sections fold away so a form shows only what it needs. */
  collapsible?: boolean;
  defaultOpen?: boolean;
  /** Controlled open state — use when `onInvalid` must open a folded section. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** One line shown on the folded header (e.g. "2 policies set"). */
  summary?: ReactNode;
}) {
  const t = useT();
  const head = (
    <div className="flex min-w-0 flex-wrap items-center gap-2">
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <Tag color={optional ? "neutral" : "accent"}>
        {optional ? t("form.optional") : t("form.required")}
      </Tag>
      {summary && <span className="truncate text-xs text-ink-60">{summary}</span>}
    </div>
  );
  if (!collapsible) {
    return (
      <section className="space-y-3 border-b border-line-soft p-4 last:border-b-0">
        {head}
        {description && <p className="text-xs text-ink-60">{description}</p>}
        {children}
      </section>
    );
  }
  if (open !== undefined) {
    return (
      <section className="border-b border-line-soft last:border-b-0">
        <button
          type="button"
          aria-expanded={open}
          onClick={() => onOpenChange?.(!open)}
          className="flex w-full cursor-pointer items-center justify-between gap-3 p-4 text-left hover:bg-hover-soft"
        >
          {head}
          <span
            aria-hidden="true"
            className={"text-xs text-ink-60 transition-transform " + (open ? "rotate-180" : "")}
          >
            ▾
          </span>
        </button>
        <div hidden={!open} className="space-y-3 px-4 pb-4">
          {description && <p className="text-xs text-ink-60">{description}</p>}
          {children}
        </div>
      </section>
    );
  }
  return (
    <details open={defaultOpen || undefined} className="group border-b border-line-soft last:border-b-0">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 p-4 hover:bg-hover-soft [&::-webkit-details-marker]:hidden">
        {head}
        <span aria-hidden="true" className="text-xs text-ink-60 transition-transform group-open:rotate-180">
          ▾
        </span>
      </summary>
      <div className="space-y-3 px-4 pb-4">
        {description && <p className="text-xs text-ink-60">{description}</p>}
        {children}
      </div>
    </details>
  );
}

/** KPI tile (broadsheet stat card). Shared by Dashboard, Usage and KeyDetail
 * so the metric tiles read the same everywhere. */
export function Kpi({
  label,
  value,
  delta,
  accent2 = false, // the magenta spot — reserved for the local-savings figure
  footer,
  title,
}: {
  label: string;
  value: string;
  /** The exact figure when `value` is abbreviated (e.g. 4.23B tokens). */
  title?: string;
  delta?: ReactNode;
  accent2?: boolean;
  /** Full-width line under the figure (e.g. a budget bar). */
  footer?: ReactNode;
}) {
  // A width container: the value font scales with the tile via cqw, so a long
  // figure (grouped tokens, money) shrinks instead of spilling out of the box
  // when the grid gives the tile little room. A value in words ("all follow
  // the default regions") wraps at its spaces rather than spill.
  return (
    <Card className={"kpi @container " + (accent2 ? "bg-accent2-100" : "")}>
      <div
        className={
          "kpi-label text-[10px] uppercase tracking-[0.1em] " +
          (accent2 ? "text-accent2-700" : "text-slate-500")
        }
      >
        {label}
      </div>
      <div className="mt-1 flex flex-wrap items-baseline justify-between gap-x-2 gap-y-1">
        <span
          title={title}
          className={
            "min-w-0 text-[length:min(28px,13cqw)] font-semibold leading-none tabular-nums " +
            (accent2 ? "text-accent2-800" : "")
          }
        >
          {value}
        </span>
        <span className="shrink-0 whitespace-nowrap text-xs">{delta}</span>
      </div>
      {footer}
    </Card>
  );
}

/** Status tile: a label, a value and one short line underneath. Unlike `Kpi`
 * there is no delta — a health or configuration count has no meaningful
 * "previous period" — but a tone marks the state at a glance. */
export function StatusCard({
  label,
  value,
  note,
  tone = "neutral",
  title,
  okLabel = "",
  attentionLabel = "",
}: {
  label: string;
  value: string;
  note?: string;
  tone?: "good" | "warn" | "bad" | "neutral";
  title?: string;
  /** Translated chip captions, passed in so the shared UI stays i18n-free. */
  okLabel?: string;
  attentionLabel?: string;
}) {
  return (
    <Card className="@container">
      <div className="kpi-label text-[10px] uppercase tracking-[0.1em] text-slate-500">{label}</div>
      <div className="mt-1 flex items-baseline gap-2">
        <span
          title={title}
          className="min-w-0 whitespace-nowrap text-[length:min(28px,13cqw)] font-semibold leading-none tabular-nums"
        >
          {value}
        </span>
        {/* A chip rather than a value colour: it survives every theme, and
            keeps the figure itself in the standard ink. */}
        {tone !== "neutral" && (
          <Tag color={tone === "good" ? "good" : "neutral"}>
            {tone === "good" ? okLabel : attentionLabel}
          </Tag>
        )}
      </div>
      {note && <p className="mt-1.5 text-xs text-ink-60">{note}</p>}
    </Card>
  );
}

/** Label chip: `good` = healthy or working, accent2 = failed or refused,
 * accent = a mark that is neither, neutral = everything else. */
export function Tag({
  color = "neutral",
  hue,
  children,
}: {
  color?: "accent" | "accent2" | "good" | "neutral";
  /** A stable category index (0–5) a scheme may tint a neutral chip by; none
   * does today. */
  hue?: number;
  children: ReactNode;
}) {
  const palette = {
    accent: "bg-accent-100 text-accent-800",
    accent2: "bg-accent2-100 text-accent2-800",
    good: "bg-green-100 text-green-700",
    neutral: "bg-slate-100 text-slate-700",
  }[color];
  return (
    <span data-hue={color === "neutral" ? hue : undefined}
      className={"tag inline-flex items-center rounded-sm px-2.5 py-[3px] text-[11px] " + palette}>
      {children}
    </span>
  );
}

/** Segmented control: the checked option is a light tab on a darker track. */
export function Seg<T extends string>({
  options,
  value,
  onChange,
  label,
}: {
  options: { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
  /** Visible caption above the control, e.g. "Time range". A filter that says
   * what it filters needs no explanation elsewhere. */
  label?: string;
}) {
  const control = (
    <span
      role="group"
      aria-label={label}
      className="seg inline-flex overflow-hidden rounded-md bg-track p-0.5 text-[13px]"
    >
      {options.map((o) => (
        <button
          type="button"
          key={o.id}
          aria-pressed={o.id === value}
          onClick={() => onChange(o.id)}
          className={
            "rounded-sm px-3 py-1.5 " +
            (o.id === value ? "bg-selected font-semibold text-on-selected shadow-xs" : "hover:bg-hover")
          }
        >
          {o.label}
        </button>
      ))}
    </span>
  );
  if (!label) return control;
  return (
    <span className="inline-flex flex-col gap-1">
      <span aria-hidden="true" className="text-xs text-ink-70">
        {label}
      </span>
      {control}
    </span>
  );
}
