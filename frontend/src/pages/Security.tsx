import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../api";
import { Button, Card, Input, Tag } from "../components/ui";
import { qrMatrix } from "../lib/qr";
import { createPasskey, passkeysSupported } from "../lib/webauthn";
import { useT } from "../lib/i18n";
import { OperatorTokens } from "../components/OperatorTokens";

// OTP enrolment QR: renders the otpauth URI as an inline SVG (quiet zone of 4
// modules, dark modules in slate-900 so they scan on light and dark themes).
function TotpQrCode({ uri, label }: { uri: string; label: string }) {
  const modules = qrMatrix(uri);
  const size = modules.length + 8;
  const cells: ReactNode[] = [];
  for (let y = 0; y < modules.length; y++)
    for (let x = 0; x < modules.length; x++)
      if (modules[y][x])
        cells.push(<rect key={`${x}-${y}`} x={x + 4} y={y + 4} width={1} height={1} />);
  return (
    <svg
      viewBox={`0 0 ${size} ${size}`}
      className="h-40 w-40"
      shapeRendering="crispEdges"
      role="img"
      aria-label={label}
    >
      <rect width={size} height={size} fill="white" />
      <g fill="#0f172a">{cells}</g>
    </svg>
  );
}

// Own login credentials: password, TOTP second factor, passkeys.
// Every signed-in USER gets this page (master has no per-user credentials);
// admins bootstrap other users' first password from the Users page flow
// (POST /admin/users/{id}/password) — this page is strictly self-service.

function msg(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function Security() {
  const t = useT();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["security"], queryFn: api.security });

  // Password block.
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwNote, setPwNote] = useState<string | null>(null);
  const changePw = useMutation({
    mutationFn: () => api.setOwnPassword(newPw, currentPw || undefined),
    onSuccess: () => {
      setPwNote(t("security.password.saved"));
      setCurrentPw("");
      setNewPw("");
      qc.invalidateQueries({ queryKey: ["security"] });
    },
    onError: (e) => setPwNote(msg(e, t("security.failed"))),
  });

  // TOTP block.
  const [enrolment, setEnrolment] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [totpPw, setTotpPw] = useState("");
  const [totpNote, setTotpNote] = useState<string | null>(null);
  // TOTP enrolment changes the second factor, so the server re-authenticates
  // the primary factor (M-09). A human session supplies the current password
  // (`totpPw`); the master session sends nothing — its master key is the
  // re-authentication.
  const totpSetup = useMutation({
    // The enrollment secret and otpauth URI are one-time output.
    gcTime: 0,
    mutationFn: () =>
      api.totpSetup(status.data?.master ? undefined : { password: totpPw }),
    onSuccess: (data) => {
      setEnrolment(data);
      setTotpNote(null);
    },
    onError: (e) => setTotpNote(msg(e, t("security.failed"))),
  });
  const totpConfirm = useMutation({
    mutationFn: () =>
      api.totpConfirm(totpCode, status.data?.master ? undefined : { password: totpPw }),
    onSuccess: () => {
      setEnrolment(null);
      setTotpCode("");
      setTotpPw("");
      setTotpNote(t("security.totp.enrolled"));
      qc.invalidateQueries({ queryKey: ["security"] });
    },
    onError: (e) => setTotpNote(msg(e, t("security.totp.badCode"))),
  });
  const totpDisable = useMutation({
    mutationFn: () =>
      api.totpDisable(
        status.data?.master ? { master_key: totpPw } : { password: totpPw },
      ),
    onSuccess: () => {
      setTotpPw("");
      setTotpNote(t("security.totp.disabled"));
      qc.invalidateQueries({ queryKey: ["security"] });
    },
    onError: (e) => setTotpNote(msg(e, t("security.failed"))),
  });

  // Passkey block.
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [passkeyPw, setPasskeyPw] = useState("");
  const [passkeyTotp, setPasskeyTotp] = useState("");
  const [passkeyNote, setPasskeyNote] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<string | null>(null);
  const register = useMutation({
    mutationFn: async () => {
      const options = await api.webauthnRegisterOptions({
        password: passkeyPw,
        ...(passkeyTotp ? { totp_code: passkeyTotp } : {}),
      });
      const credential = await createPasskey(options);
      return api.webauthnRegister(credential, passkeyLabel || "passkey");
    },
    onSuccess: () => {
      setPasskeyLabel("");
      setPasskeyPw("");
      setPasskeyTotp("");
      setPasskeyNote(t("security.passkey.registered"));
      qc.invalidateQueries({ queryKey: ["security"] });
    },
    onError: (e) => setPasskeyNote(msg(e, t("security.passkey.failed"))),
  });
  // Removing a passkey also re-authenticates, with the same fields the
  // registration form already asks for (`passkeyPw` / `passkeyTotp`).
  const remove = useMutation({
    mutationFn: (id: string) =>
      api.webauthnDelete(id, {
        password: passkeyPw,
        ...(passkeyTotp ? { totp_code: passkeyTotp } : {}),
      }),
    onSuccess: () => {
      setRemoveTarget(null);
      setPasskeyPw("");
      setPasskeyTotp("");
      qc.invalidateQueries({ queryKey: ["security"] });
    },
    onError: (e) => setPasskeyNote(msg(e, t("security.failed"))),
  });

  if (status.isLoading) {
    return <div className="text-sm text-slate-500">{t("common.loading")}</div>;
  }
  if (status.isError || !status.data) {
    return (
      <Card>
        <p className="text-sm text-slate-600">{t("security.failed")}</p>
      </Card>
    );
  }
  const s = status.data;

  return (
    <div className="space-y-4">
      {/* Master sessions: the key is deployment config — no password,
          no passkeys; the optional TOTP below protects the master login. */}
      {s.master && (
        <Card>
          <p className="text-sm text-slate-600">{t("security.masterHint")}</p>
        </Card>
      )}
      {!s.master && (
      <Card>
        <div className="mb-2 flex items-center gap-2">
          <h2 className="text-sm font-semibold">{t("security.password.title")}</h2>
          {s.password_set ? <Tag>{t("security.set")}</Tag> : <Tag color="neutral">{t("security.notSet")}</Tag>}
        </div>
        <p className="mb-3 text-xs text-slate-500">{t("security.password.hint")}</p>
        <form
          className="flex max-w-md flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            changePw.mutate();
          }}
        >
          {s.password_set && (
            <Input
              type="password"
              placeholder={t("security.password.current")}
              value={currentPw}
              onChange={(e) => setCurrentPw(e.target.value)}
              autoComplete="current-password"
            />
          )}
          <Input
            type="password"
            placeholder={t("security.password.new")}
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            autoComplete="new-password"
          />
          <Button type="submit" disabled={changePw.isPending || newPw.length < 12}>
            {t("security.password.save")}
          </Button>
          {newPw.length > 0 && newPw.length < 12 && (
            <p className="text-xs text-slate-500">{t("security.password.tooShort")}</p>
          )}
          {pwNote && <p className="text-sm text-slate-600">{pwNote}</p>}
        </form>
      </Card>
      )}

      <Card>
        <div className="mb-2 flex items-center gap-2">
          <h2 className="text-sm font-semibold">{t("security.totp.title")}</h2>
          {s.totp_enrolled ? <Tag>{t("security.totp.on")}</Tag> : <Tag color="neutral">{t("security.totp.off")}</Tag>}
        </div>
        <p className="mb-3 text-xs text-slate-500">{t("security.totp.hint")}</p>
        {!s.totp_enrolled && enrolment == null && (
          <form
            className="flex max-w-md gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              totpSetup.mutate();
            }}
          >
            {!s.master && (
              <Input
                type="password"
                placeholder={t("security.password.current")}
                value={totpPw}
                onChange={(e) => setTotpPw(e.target.value)}
                autoComplete="current-password"
              />
            )}
            <Button type="submit" disabled={totpSetup.isPending || (!s.master && !totpPw)}>
              {t("security.totp.start")}
            </Button>
          </form>
        )}
        {enrolment != null && (
          <div className="max-w-xl space-y-2 text-sm">
            <TotpQrCode uri={enrolment.otpauth_uri} label={t("security.totp.qr")} />
            <p>{t("security.totp.enterSecret")}</p>
            <code className="block break-all rounded bg-slate-100 p-2 font-mono text-xs">
              {enrolment.secret}
            </code>
            <code className="block break-all rounded bg-slate-100 p-2 font-mono text-xs">
              {enrolment.otpauth_uri}
            </code>
            <form
              className="flex flex-col gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                totpConfirm.mutate();
              }}
            >
              {!s.master && (
                <Input
                  type="password"
                  placeholder={t("security.password.current")}
                  value={totpPw}
                  onChange={(e) => setTotpPw(e.target.value)}
                  autoComplete="current-password"
                />
              )}
              <div className="flex gap-2">
                <div className="w-40">
                  <Input
                    placeholder={t("security.totp.codePlaceholder")}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    autoComplete="one-time-code"
                  />
                </div>
                <Button
                  type="submit"
                  disabled={
                    totpConfirm.isPending ||
                    totpCode.length !== 6 ||
                    (!s.master && !totpPw)
                  }
                >
                  {t("security.totp.confirm")}
                </Button>
              </div>
            </form>
          </div>
        )}
        {s.totp_enrolled && (
          <form
            className="flex max-w-md gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              totpDisable.mutate();
            }}
          >
            <Input
              type="password"
              placeholder={
                s.master ? t("login.placeholder.master") : t("security.password.current")
              }
              value={totpPw}
              onChange={(e) => setTotpPw(e.target.value)}
              autoComplete="current-password"
            />
            <Button type="submit" disabled={totpDisable.isPending || !totpPw}>
              {t("security.totp.disable")}
            </Button>
          </form>
        )}
        {totpNote && <p className="mt-2 text-sm text-slate-600">{totpNote}</p>}
      </Card>

      {!s.master && (
      <Card>
        <div className="mb-2 flex items-center gap-2">
          <h2 className="text-sm font-semibold">{t("security.passkey.title")}</h2>
        </div>
        <p className="mb-3 text-xs text-slate-500">{t("security.passkey.hint")}</p>
        {!s.webauthn_available ? (
          <p className="text-sm text-slate-500">{t("security.passkey.unconfigured")}</p>
        ) : !passkeysSupported() ? (
          <p className="text-sm text-slate-500">{t("security.passkey.unsupported")}</p>
        ) : (
          <>
            {s.passkeys.length > 0 && (
              <table className="mb-3 w-full max-w-xl text-sm">
                <tbody>
                  {s.passkeys.map((p) => (
                    <tr key={p.credential_id} className="border-b border-line-soft">
                      <td className="py-1.5">{p.label}</td>
                      <td className="py-1.5 text-slate-500">
                        {p.created_at ? new Date(p.created_at).toLocaleDateString() : "—"}
                      </td>
                      <td className="py-1.5 text-right">
                        <button
                          className="text-danger hover:underline"
                          onClick={() => {
                            setRemoveTarget(p.credential_id);
                            setPasskeyNote(null);
                          }}
                        >
                          {t("security.passkey.remove")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {removeTarget != null && (
              <form
                className="mb-3 flex max-w-md flex-col gap-2 rounded border border-line-soft p-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  remove.mutate(removeTarget);
                }}
              >
                <p className="text-sm">{t("security.passkey.remove")}</p>
                <Input
                  type="password"
                  placeholder={t("security.password.current")}
                  value={passkeyPw}
                  onChange={(e) => setPasskeyPw(e.target.value)}
                  autoComplete="current-password"
                />
                {s.totp_enrolled && (
                  <Input
                    placeholder={t("security.totp.codePlaceholder")}
                    value={passkeyTotp}
                    onChange={(e) => setPasskeyTotp(e.target.value)}
                    autoComplete="one-time-code"
                  />
                )}
                <div className="flex gap-2">
                  <Button
                    type="submit"
                    disabled={
                      remove.isPending ||
                      !passkeyPw ||
                      (s.totp_enrolled && passkeyTotp.length !== 6)
                    }
                  >
                    {t("security.passkey.remove")}
                  </Button>
                  <Button type="button" onClick={() => setRemoveTarget(null)}>
                    {t("common.cancel")}
                  </Button>
                </div>
              </form>
            )}
            <form
              className="flex max-w-md flex-col gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                register.mutate();
              }}
            >
              <Input
                placeholder={t("security.passkey.labelPlaceholder")}
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
              />
              <Input
                type="password"
                placeholder={t("security.password.current")}
                value={passkeyPw}
                onChange={(e) => setPasskeyPw(e.target.value)}
                autoComplete="current-password"
              />
              {s.totp_enrolled && (
                <Input
                  placeholder={t("security.totp.codePlaceholder")}
                  value={passkeyTotp}
                  onChange={(e) => setPasskeyTotp(e.target.value)}
                  autoComplete="one-time-code"
                />
              )}
              <Button
                type="submit"
                disabled={
                  register.isPending ||
                  !passkeyPw ||
                  (s.totp_enrolled && passkeyTotp.length !== 6)
                }
              >
                {t("security.passkey.add")}
              </Button>
            </form>
          </>
        )}
        {passkeyNote && <p className="mt-2 text-sm text-slate-600">{passkeyNote}</p>}
      </Card>
      )}
      <OperatorTokens />
    </div>
  );
}
