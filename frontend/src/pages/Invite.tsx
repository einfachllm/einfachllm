import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../api";
import { BrandMark } from "../components/BrandMark";
import { Button, Card, Input } from "../components/ui";
import { useT } from "../lib/i18n";

// Reached from an invite link (/admin/app/invite#<token>), without a session:
// the invitee sets their own password. The token rides in the URL fragment,
// which the browser never sends to a server; it is read once and then dropped
// from the address bar so it does not linger in the history.
export function Invite() {
  const t = useT();
  const [token] = useState(() => window.location.hash.replace(/^#/, ""));
  useEffect(() => {
    if (window.location.hash) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }, []);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const invite = useQuery({
    queryKey: ["invite", token],
    queryFn: () => api.checkInvite(token),
    enabled: token !== "",
  });
  const accept = useMutation({ mutationFn: () => api.acceptInvite(token, password) });

  const tooShort = password.length > 0 && password.length < 12;
  const mismatch = confirm.length > 0 && confirm !== password;
  const invalid = token === "" || (invite.error instanceof ApiError && invite.error.status === 404);

  let content;
  if (accept.isSuccess) {
    content = (
      <>
        <p className="mt-3 text-sm">{t("invite.done", { user: accept.data.user_id })}</p>
        <a
          href="/admin/app/"
          className="mt-4 flex w-full items-center justify-center rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-50 hover:bg-accent-600"
        >
          {t("invite.toLogin")}
        </a>
      </>
    );
  } else if (invalid) {
    content = <p role="alert" className="mt-3 text-sm text-red-600">{t("invite.invalid")}</p>;
  } else if (invite.isError) {
    content = <p role="alert" className="mt-3 text-sm text-red-600">{invite.error.message}</p>;
  } else if (!invite.data) {
    content = <p className="mt-3 text-sm text-slate-500">{t("common.loading")}</p>;
  } else {
    content = (
      <form
        className="mt-4 space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          accept.mutate();
        }}
      >
        <p className="text-sm text-slate-500">
          {t("invite.hint", {
            user: invite.data.user_id,
            at: new Date(invite.data.expires_at).toLocaleString(),
          })}
        </p>
        {/* The username field lets a password manager store the pair. */}
        <Input readOnly value={invite.data.user_id} autoComplete="username" aria-label={t("invite.username")} />
        <Input
          autoFocus
          type="password"
          placeholder={t("invite.password")}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
        />
        <Input
          type="password"
          placeholder={t("invite.confirm")}
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
        />
        {tooShort && <p className="text-xs text-slate-500">{t("security.password.tooShort")}</p>}
        {mismatch && <p className="text-xs text-red-600">{t("invite.mismatch")}</p>}
        <Button
          type="submit"
          className="w-full"
          disabled={accept.isPending || password.length < 12 || confirm !== password}
        >
          {t("invite.submit")}
        </Button>
        {accept.isError && (
          <p role="alert" className="text-sm text-red-600">
            {accept.error instanceof ApiError && accept.error.status === 404
              ? t("invite.invalid")
              : accept.error.message}
          </p>
        )}
      </form>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 p-4">
      <Card className="mx-auto w-full max-w-sm p-6">
        <h1 className="flex items-center gap-2 text-[22px] font-semibold tracking-tight">
          <BrandMark size={22} />
          <span>
            einfach<span className="text-accent">llm</span>
          </span>
        </h1>
        <h2 className="mt-2 text-sm font-semibold">{t("invite.title")}</h2>
        {content}
      </Card>
    </div>
  );
}
