import { useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../api";
import { BrandMark, LoginUmbrellaCanopy, LoginUmbrellaHandle } from "../components/BrandMark";
import { LoginBackdrop } from "../components/LoginBackdrop";
import { ModelCatalog } from "../components/ModelCatalog";
import { LoginMap } from "../components/LoginMap";
import { Button, Card, Input, NO_PASSWORD_MANAGER, OtpInput } from "../components/ui";
import { getPasskey, passkeysSupported } from "../lib/webauthn";
import { useT, type MessageKey } from "../lib/i18n";
import { OPENABLE_REGIONS } from "../lib/regions";

// Ways in: per-user password (+ TOTP once enrolled, + passkeys) and the
// master key — the latter only while settings.master_key_login is on (it is
// meant to be retired once admins have their own credentials). API keys are
// /v1 credentials and never open a console session. On a fresh install a banner points the
// operator at the setup wizard; if there is no master key and no other way in,
// a banner says how to set one.
type Mode = "user" | "master";

// Coarse error codes from /admin/sso/callback (?sso_error=...): never token
// contents, just enough for the user to know whom to call. Codes map straight
// to login.sso.* message keys.
const SSO_ERROR_CODES = [
  "state_invalid",
  "idp_unreachable",
  "idp_error",
  "idp_invalid",
  "code_exchange_failed",
  "token_invalid",
  "no_mapped_group",
  "org_conflict",
  "user_conflict",
  "identity_mismatch",
  "address_not_allowed",
] as const;

// The gateway answers a missing or wrong TOTP code with 401 `totp_required`.
// The API client appends the request id to the message ("totp_required
// (request id: …)"), so match the prefix — an equality check never fires and
// the page would report an invalid master key instead of asking for the code.
function isTotpRequired(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status === 401 &&
    error.message.startsWith("totp_required")
  );
}

/** One labelled field: a real `<label for>` over the control. Placeholders
 * vanish on the first keystroke and are read out inconsistently, so they stay
 * an example of the format while the label says what the field is. `error` is
 * the refusal of *this* field and belongs under it, not under the button: an
 * error that appears below "Sign in" leaves the operator reading it against
 * whichever field their eye last landed on. */
function FormField({
  id,
  label,
  error,
  children,
}: {
  id: string;
  label: string;
  error?: string | null;
  children: ReactNode;
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs text-ink-70">
        {label}
      </label>
      {children}
      {error && (
        <p id={`${id}-error`} className="mt-1 text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}

export function Login({
  firstRun = false,
  masterKeyConfigured = true,
  ssoEnabled = false,
  passwordLogin = true,
  masterKeyLogin = true,
  webauthnEnabled = false,
  modelCatalog = false,
  showProviders = false,
}: {
  firstRun?: boolean;
  masterKeyConfigured?: boolean;
  ssoEnabled?: boolean;
  // access.login.password: username/password and passkeys.
  passwordLogin?: boolean;
  masterKeyLogin?: boolean;
  webauthnEnabled?: boolean;
  // access.login.model_catalog: present the served models beside the form.
  modelCatalog?: boolean;
  // access.login.show_providers: the map names the providers. Informational:
  // the names come from the catalog answer, never from this flag.
  showProviders?: boolean;
}) {
  const t = useT();
  const ssoError = new URLSearchParams(window.location.search).get("sso_error");
  // The first method the deployment offers — except on a fresh install, where
  // no account exists yet and the banner sends the operator to the master key.
  const [picked, setMode] = useState<Mode>(
    passwordLogin && !(firstRun && masterKeyConfigured && masterKeyLogin) ? "user" : "master",
  );
  // The setup flags can change after mount (a refetch behind cached data):
  // a pick whose method is no longer offered falls back to one that is.
  const mode: Mode =
    (picked === "user" && !passwordLogin) || (picked === "master" && !masterKeyLogin)
      ? passwordLogin
        ? "user"
        : "master"
      : picked;
  const [secret, setSecret] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  // Server answered "totp_required": show the code field and retry with it.
  const [totpNeeded, setTotpNeeded] = useState(false);
  // The code as the boxes show it: digits, left-packed (see OtpInput).
  const [totpCode, setTotpCode] = useState("");
  // A submitted code the gateway refused. Only the code row is marked, so the
  // operator is never left guessing whether the key or the code was the
  // problem — the two failures read differently (see errorText).
  const [totpRejected, setTotpRejected] = useState(false);
  // Whether the *current* attempt already carried a code. The gateway answers
  // a wrong master key and a wrong code with the same 401 `totp_required`, so
  // the only thing that tells them apart is whether the first factor was in
  // the request — it was accepted once this attempt got as far as the code.
  const sentWithCode = useRef(false);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const queryClient = useQueryClient();
  // A different account may sign in next in this tab: drop cached queries and
  // mutations, keeping only the root session/setup reads to refetch in place.
  const finishLogin = () => {
    queryClient.removeQueries({
      predicate: (q) => q.queryKey[0] !== "session" && q.queryKey[0] !== "setup-status",
    });
    queryClient.getMutationCache().clear();
    queryClient.invalidateQueries({ queryKey: ["session"] });
    queryClient.invalidateQueries({ queryKey: ["setup-status"] });
  };
  // Asked only when the option is on; a failed read falls back to the plain
  // page — the catalog decorates the login, it never stands in its way.
  const catalog = useQuery({
    queryKey: ["public-models"],
    queryFn: api.publicModels,
    enabled: modelCatalog,
  });
  const showCatalog = modelCatalog && !catalog.isError;
  // The continent picked on the map; the catalog below follows it.
  const [region, setRegion] = useState<string | null>(null);
  const login = useMutation({
    mutationFn: () => {
      const code = totpReady ? totpCode : "";
      // Recorded before the request: the answer alone cannot tell a refused
      // key from a refused code (both are 401 `totp_required`).
      sentWithCode.current = code.length > 0;
      return mode === "master"
        ? api.login({ master_key: secret, ...(code ? { totp_code: code } : {}) })
        : api.login({ username, password, ...(code ? { totp_code: code } : {}) });
    },
    onSuccess: finishLogin,
    onError: (e) => {
      const codeWasSubmitted = sentWithCode.current;
      if (isTotpRequired(e) && !codeWasSubmitted) {
        // First factor accepted, second missing: ask for the code.
        setTotpNeeded(true);
        setTotpRejected(false);
      } else {
        // With a code in the request, `totp_required` is the gateway's one
        // answer to a bad or already-used code; anything else at this point
        // (wrong key, wrong password) is about the first factor.
        setTotpRejected(codeWasSubmitted && e instanceof ApiError && e.status === 401);
      }
    },
  });
  // The backdrop routes its drawn requests through the card, so it needs the
  // card's box.
  const cardBox = useRef<HTMLDivElement>(null);
  const passkeyLogin = useMutation({
    mutationFn: async () => {
      const options = await api.webauthnLoginOptions(username);
      const credential = await getPasskey(options);
      return api.webauthnLogin(credential);
    },
    onMutate: () => setPasskeyError(null),
    onSuccess: finishLogin,
    onError: (e) =>
      setPasskeyError(e instanceof ApiError ? e.message : t("login.passkey.failed")),
  });

  const ssoErrorText =
    ssoError == null
      ? null
      : (SSO_ERROR_CODES as readonly string[]).includes(ssoError)
        ? t(`login.sso.${ssoError}` as MessageKey)
        : t("login.sso.failed");

  const tabCls = (active: boolean) =>
    "flex-1 rounded-sm px-3 py-1.5 text-sm transition " +
    (active ? "bg-selected font-semibold text-on-selected" : "text-slate-500 hover:bg-hover");

  const switchMode = (next: Mode) => {
    setMode(next);
    setTotpNeeded(false);
    setTotpCode("");
    setTotpRejected(false);
    login.reset();
  };

  const tabs: { id: Mode; label: string }[] = [
    ...(passwordLogin ? [{ id: "user" as Mode, label: t("login.tab.user") }] : []),
    ...(masterKeyLogin ? [{ id: "master" as Mode, label: t("login.tab.master") }] : []),
  ];

  // A TOTP is exactly six digits; anything shorter cannot be valid, so the
  // submit stays disabled rather than spending an attempt (and a replay-window
  // slot) on a code that was always going to be refused.
  const totpReady = totpCode.length === 6;

  const canSubmit =
    mode === "user"
      ? !!username && !!password && (!totpNeeded || totpReady)
      : !!secret && (!totpNeeded || totpReady);

  // Which refusal is showing. Each variant is pinned to the field it is about:
  // an error that appears below "Sign in" gets read against whichever field
  // the eye last landed on, which is precisely the confusion the master-key
  // 2FA flow used to produce.
  const errorText = !login.isError
    ? null
    : login.error instanceof ApiError && login.error.status === 401
      ? isTotpRequired(login.error) && !totpRejected
        ? t("login.totpPrompt")
        : totpRejected
          ? t("login.invalidTotp")
          : mode === "master"
            ? t("login.invalidMaster")
            : t("login.invalidPassword")
      : login.error instanceof ApiError && login.error.status === 403
        ? // e.g. "master-key login is disabled" (server string)
          login.error.message
        : t("login.failed");

  // The invitation to type a code is not a complaint about one: it stays under
  // the button where the whole form reads, rather than under the key it has
  // nothing to do with. A refusal does the opposite — it names its own field.
  const codeError = totpRejected ? errorText : null;
  const firstFactorError = errorText && !codeError && errorText !== t("login.totpPrompt") ? errorText : null;

  // Running without a master key is fine once there is another way in.
  const needsMasterKey = !masterKeyConfigured && !ssoEnabled && (firstRun || !passwordLogin);

  const card = (
    <Card className="mx-auto w-full max-w-sm p-6">
      <h1 className="flex items-center gap-2 text-[22px] font-semibold tracking-tight">
        <BrandMark size={22} />
        <span>
          einfach<span className="text-accent">llm</span>
        </span>
      </h1>
      {needsMasterKey && (
        <div className="mt-3 rounded-md border border-amber-500 bg-amber-100 p-3 text-sm">
          <div className="font-medium">{t("login.masterMissing.title")}</div>
          <p className="mt-1 text-xs text-slate-600">{t("login.masterMissing.body")}</p>
        </div>
      )}
      {ssoEnabled && (
        <div className="mt-4">
          <a
            href="/admin/sso/login"
            className="btn flex w-full items-center justify-center rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-50 hover:bg-accent-600"
          >
            {t("login.sso.button")}
          </a>
          {ssoErrorText && <p className="mt-2 text-sm text-danger">{ssoErrorText}</p>}
          {tabs.length > 0 && (
            <div className="mt-4 flex items-center gap-3 text-xs text-slate-400">
              <span className="h-px flex-1 bg-slate-200" />
              {t("login.orLocal")}
              <span className="h-px flex-1 bg-slate-200" />
            </div>
          )}
        </div>
      )}
      {masterKeyConfigured && masterKeyLogin && firstRun && (
        <div className="mt-3 rounded-md border border-accent-300 bg-accent-100 p-3 text-sm">
          <div className="font-medium">{t("login.fresh.title")}</div>
          <p className="mt-1 text-xs text-slate-600">{t("login.fresh.body")}</p>
        </div>
      )}
      {tabs.length > 1 && (
        <div className="mt-4 flex gap-1 rounded-lg border border-slate-200 p-1">
          {tabs.map(({ id, label }) => (
            <button key={id} type="button" className={tabCls(mode === id)} onClick={() => switchMode(id)}>
              {label}
            </button>
          ))}
        </div>
      )}
      {/* No local method left (SSO-only): the SSO button is the way in. */}
      {tabs.length > 0 && (
        <>
          <p className="mt-3 text-sm text-slate-500">
            {mode === "master" ? t("login.hint.master") : t("login.hint.user")}
          </p>
          <form
            className="mt-4 space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              login.mutate();
            }}
          >
            {mode === "user" ? (
              <>
                <FormField id="login-username" label={t("login.label.username")}>
                  <Input
                    id="login-username"
                    autoFocus
                    placeholder={t("login.placeholder.username")}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                  />
                </FormField>
                <FormField id="login-password" label={t("login.label.password")} error={firstFactorError}>
                  <Input
                    id="login-password"
                    type="password"
                    placeholder={t("login.placeholder.password")}
                    aria-invalid={!!firstFactorError || undefined}
                    aria-describedby={firstFactorError ? "login-password-error" : undefined}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                  />
                </FormField>
              </>
            ) : (
              <FormField id="login-master" label={t("login.label.master")} error={firstFactorError}>
                <Input
                  id="login-master"
                  type="password"
                  autoFocus
                  aria-invalid={!!firstFactorError || undefined}
                  aria-describedby={firstFactorError ? "login-master-error" : undefined}
                  // A deployment secret is not a browser credential. Left at
                  // the default, Chrome offers to save the master key and
                  // draws its own reveal glyph inside the field — an
                  // unexplained icon on the row that has nothing to complain
                  // about, while the real complaint sits below the code row.
                  autoComplete={NO_PASSWORD_MANAGER}
                  placeholder={t("login.placeholder.master")}
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                />
              </FormField>
            )}
            {/* Optional 2FA on either method. Only ever asked for after the
                first factor came back `totp_required`, so the page never
                shows a second factor it did not need. */}
            {totpNeeded && (
              <FormField id="login-totp" label={t("login.label.totp")} error={codeError}>
                <OtpInput
                  id="login-totp"
                  autoFocus
                  ariaLabel={t("login.label.totp")}
                  describedBy={codeError ? "login-totp-error" : undefined}
                  value={totpCode}
                  invalid={totpRejected}
                  onChange={(next) => {
                    setTotpCode(next);
                    // Typing a new code retires the old complaint; leaving it
                    // up would keep telling the operator about a code they
                    // already replaced.
                    if (totpRejected) setTotpRejected(false);
                  }}
                />
              </FormField>
            )}
            <Button type="submit" className="w-full" disabled={login.isPending || !canSubmit}>
              {login.isPending ? t("login.signingIn") : t("login.signIn")}
            </Button>
            {/* The prompt for a code that has not been entered yet, or one the
                server rejected outright (e.g. a rate-limit message). Field
                refusals render under their own field, not here. */}
            {errorText && !codeError && !firstFactorError && (
              <p className="text-sm text-danger">{errorText}</p>
            )}
          </form>
          {mode === "user" && webauthnEnabled && passkeysSupported() && (
            <div className="mt-3">
              <Button
                type="button"
                className="w-full"
                disabled={passkeyLogin.isPending || !username}
                onClick={() => passkeyLogin.mutate()}
              >
                {passkeyLogin.isPending ? t("login.signingIn") : t("login.passkey.button")}
              </Button>
              {!username && (
                <p className="mt-1 text-xs text-slate-500">{t("login.passkey.needUsername")}</p>
              )}
              {passkeyError && <p className="mt-2 text-sm text-danger">{passkeyError}</p>}
            </div>
          )}
        </>
      )}
    </Card>
  );

  if (!showCatalog) {
    return (
      <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-slate-50 p-4">
        <LoginBackdrop anchor={cardBox} />
        <div className="relative flex w-full max-w-[430px] flex-col items-center">
          <LoginUmbrellaCanopy className="relative z-10 -mb-2 w-full drop-shadow-sm" />
          <div ref={cardBox} className="relative z-10 w-full max-w-sm rounded-md shadow-[0_18px_40px_-24px_rgb(0_0_0/0.35)]">
            {card}
          </div>
          <LoginUmbrellaHandle className="relative -mt-1.5" />
        </div>
      </div>
    );
  }
  // With the catalog the page is the gateway's front door: the models it
  // serves, and the way in beside them (above them on a narrow screen).
  return (
    <div className="min-h-screen bg-slate-50 p-4 lg:p-8">
      <div className="mx-auto flex max-w-7xl flex-col gap-8 lg:flex-row-reverse lg:items-start">
        <div className="w-full lg:sticky lg:top-8 lg:w-96 lg:shrink-0">{card}</div>
        <div className="flex min-w-0 flex-1 flex-col gap-6">
          {catalog.data && (
            <LoginMap
              models={catalog.data.models}
              providers={showProviders ? catalog.data.providers : undefined}
              regions={catalog.data.regions}
              openRegions={catalog.data.open_regions ?? [...OPENABLE_REGIONS]}
              selected={region}
              onSelect={setRegion}
            />
          )}
          <ModelCatalog
            models={catalog.data?.models ?? []}
            loading={catalog.isLoading}
            region={region}
            onClearRegion={() => setRegion(null)}
          />
        </div>
      </div>
    </div>
  );
}
