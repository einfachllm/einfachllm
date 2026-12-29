import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, isFullAdmin, PERMISSIONS, type OperatorToken } from "../api";
import { useT } from "../lib/i18n";
import { useConfirm } from "./confirm";
import { ScopePicker, scopeInvalid, type ScopeMode } from "./ScopePicker";
import { Button, Card, CopyButton, Empty, Field, Input, rowCls, Tag, Th, THead, ToggleChip } from "./ui";

// The server refuses tenancy:write for every token.
const OFFERED = PERMISSIONS.filter((permission) => permission !== "tenancy:write");
// Mirrors rbac::team_assignable: what no endpoint limits to a team.
const GLOBAL_ONLY = new Set(["config:write", "policies:write", "providers:read", "reload:write"]);

const DEFAULT_DAYS = "90";

/** The scoped credentials of scripts, for the master key and full admins. */
export function OperatorTokens() {
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  return isFullAdmin(session.data) ? <TokenCard /> : null;
}

function TokenCard() {
  const t = useT();
  const confirm = useConfirm();
  const qc = useQueryClient();
  const tokens = useQuery({ queryKey: ["operator-tokens"], queryFn: api.operatorTokens });
  const [adding, setAdding] = useState(false);
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeOperatorToken(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["operator-tokens"] }),
  });
  const add = (
    <Button size="sm" variant="secondary" onClick={() => setAdding(true)}>
      {t("operatorTokens.add")}
    </Button>
  );
  const rows = tokens.data ?? [];

  return (
    <Card>
      <div className="mb-2 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{t("operatorTokens.title")}</h2>
        {!adding && rows.length > 0 && add}
      </div>
      <p className="mb-3 text-xs text-slate-500">{t("operatorTokens.hint")}</p>
      {adding && <TokenForm onClose={() => setAdding(false)} />}
      {tokens.isLoading && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
      {(tokens.error ?? revoke.error) && (
        <p className="text-sm text-danger">{(tokens.error ?? revoke.error)?.message}</p>
      )}
      {tokens.data && rows.length === 0 && !adding && (
        <Empty title={t("operatorTokens.empty")} action={add} />
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <THead>
              <Th className="pr-4">{t("operatorTokens.name")}</Th>
              <Th className="pr-4">{t("operatorTokens.permissions")}</Th>
              <Th className="pr-4">{t("operatorTokens.reach")}</Th>
              <Th className="pr-4">{t("operatorTokens.expires")}</Th>
              <Th className="pr-4">{t("operatorTokens.status")}</Th>
              <Th />
            </THead>
            <tbody>
              {rows.map((token) => (
                <tr key={token.id} className={rowCls}>
                  <td className="py-1.5 pr-4">
                    {token.name}
                    <div className="font-mono text-xs text-slate-500">{token.prefix}…</div>
                  </td>
                  <td className="py-1.5 pr-4 text-xs">{token.permissions.join(", ")}</td>
                  <td className="py-1.5 pr-4 text-xs">
                    {token.teams == null
                      ? t("operatorTokens.everything")
                      : token.teams.join(", ") || t("operatorTokens.noTeams")}
                  </td>
                  <td className="whitespace-nowrap py-1.5 pr-4 text-slate-500">
                    {token.expires_at ? new Date(token.expires_at).toLocaleDateString() : "—"}
                  </td>
                  <td className="py-1.5 pr-4">
                    <TokenState token={token} />
                  </td>
                  <td className="py-1.5 text-right">
                    {!token.revoked && (
                      <button
                        type="button"
                        className="text-danger hover:underline"
                        disabled={revoke.isPending}
                        onClick={async () => {
                          if (
                            await confirm({
                              title: t("operatorTokens.revokeConfirm", { name: token.name }),
                              confirmLabel: t("confirm.revoke"),
                              danger: true,
                            })
                          )
                            revoke.mutate(token.id);
                        }}
                      >
                        {t("operatorTokens.revoke")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function TokenState({ token }: { token: OperatorToken }) {
  const t = useT();
  if (token.revoked) return <Tag color="neutral">{t("common.revoked")}</Tag>;
  if (token.expires_at && new Date(token.expires_at).getTime() <= Date.now())
    return <Tag color="neutral">{t("operatorTokens.expired")}</Tag>;
  return <Tag>{t("common.active")}</Tag>;
}

function TokenForm({ onClose }: { onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const teams = useQuery({ queryKey: ["teams"], queryFn: api.teams });
  const [name, setName] = useState("");
  const [permissions, setPermissions] = useState<string[]>([]);
  const [mode, setMode] = useState<ScopeMode>("all");
  const [picked, setPicked] = useState<string[]>([]);
  const [days, setDays] = useState(DEFAULT_DAYS);
  const create = useMutation({
    // The response holds the token itself: never keep it in the cache.
    gcTime: 0,
    mutationFn: () =>
      api.createOperatorToken({
        name: name.trim(),
        permissions,
        expires_in_days: Number(days),
        ...(mode === "only" ? { teams: picked } : {}),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["operator-tokens"] }),
  });

  if (create.data) {
    return (
      <div className="mb-4 space-y-2 rounded border border-line-soft p-3">
        <p className="text-sm">{t("operatorTokens.once", { name: create.data.name })}</p>
        <code className="block break-all rounded bg-slate-50 p-2 text-xs">{create.data.token}</code>
        <div className="flex items-center gap-2">
          <CopyButton text={create.data.token} label={t("operatorTokens.copy")} />
          <Button size="sm" variant="ghost" onClick={onClose}>
            {t("form.close")}
          </Button>
        </div>
      </div>
    );
  }

  const daysValid = /^\d+$/.test(days) && Number(days) >= 1 && Number(days) <= 365;
  const global = mode === "only" ? permissions.filter((p) => GLOBAL_ONLY.has(p)) : [];
  const keysWithoutTeams = mode === "all" && permissions.includes("keys:write");
  const refusal = keysWithoutTeams
    ? t("operatorTokens.keysNeedTeams")
    : global.length > 0
      ? t("operatorTokens.globalNotTeam", { permissions: global.join(", ") })
      : null;
  const ready =
    !!name.trim() && permissions.length > 0 && daysValid && !refusal && !scopeInvalid(mode, picked);

  return (
    <form
      className="mb-4 space-y-3 rounded border border-line-soft p-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready && !create.isPending) create.mutate();
      }}
    >
      <div className="grid max-w-xl gap-3 sm:grid-cols-2">
        <Field label={t("operatorTokens.name")} required>
          <Input
            value={name}
            maxLength={100}
            placeholder={t("operatorTokens.namePlaceholder")}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <Field
          label={t("operatorTokens.days")}
          error={daysValid ? null : t("operatorTokens.daysError")}
        >
          <Input inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value.trim())} />
        </Field>
      </div>
      <div className="space-y-2">
        <span className="text-xs text-ink-70">{t("operatorTokens.permissions")}</span>
        <div className="flex flex-wrap gap-2">
          {OFFERED.map((permission) => (
            <ToggleChip
              key={permission}
              pressed={permissions.includes(permission)}
              onToggle={() =>
                setPermissions((now) =>
                  now.includes(permission) ? now.filter((p) => p !== permission) : [...now, permission],
                )
              }
            >
              {permission}
            </ToggleChip>
          ))}
        </div>
        {permissions.length === 0 && (
          <p className="text-xs text-ink-60">{t("operatorTokens.pickPermission")}</p>
        )}
      </div>
      <ScopePicker
        label={t("operatorTokens.reach")}
        allLabel={t("operatorTokens.everything")}
        options={(teams.data ?? []).map((team) => team.id)}
        mode={mode}
        selected={picked}
        onMode={setMode}
        onChange={setPicked}
      />
      {refusal && <p className="text-xs text-danger">{refusal}</p>}
      {create.error && <p className="text-sm text-danger">{create.error.message}</p>}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={!ready || create.isPending}>
          {t("operatorTokens.create")}
        </Button>
        <Button size="sm" variant="secondary" onClick={onClose}>
          {t("common.cancel")}
        </Button>
      </div>
    </form>
  );
}
