import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, CACHE_OFF, type CacheBody, type SessionStatus } from "../api";
import { useT } from "../lib/i18n";
import { Field, Select } from "./ui";

/** Whether the session may change a team's or key's cache settings: the
 * server wants team- or org-wide reach (an own-scoped grant is refused), so
 * the controls stay read-only rather than offering a change that would 403.
 * Teams need policies:write, keys keys:write. */
export function canChangeCache(
  session: SessionStatus | undefined,
  scope: "teams" | "keys",
  teamId: string,
): boolean {
  const reach = session?.permission_reach?.[scope === "teams" ? "policies:write" : "keys:write"];
  return !!reach && (reach.everything || reach.teams.includes(teamId));
}

/** A cache body in one line: how long answers are kept, how many, shared by whom. */
export function useCacheSummary(): (body: CacheBody | null | undefined) => string {
  const t = useT();
  return (body) => {
    if (!body) return t("policies.enforcesNothing");
    return t("cache.summary", {
      ttl: ttlText(body.ttl_seconds),
      max: String(body.max_entries),
      share: body.share === "team" ? t("cache.shareTeam") : t("cache.shareKey"),
    });
  };
}

/** Seconds as the largest whole unit: 3600 → "1h", 90 → "90s". */
export function ttlText(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

// A team's or key's cache_policy, wired to PUT …/cache-policy (applies at
// once), with a button that drops the stored answers. A key can also opt out
// of its team's policy with CACHE_OFF; null leaves the team's setting.
export function CachePolicySelect({
  scope,
  id,
  value,
  canWrite,
  teamId = null,
}: {
  scope: "teams" | "keys";
  id: string;
  value: string | null | undefined;
  canWrite: boolean;
  /** On a key: its team, whose cache policy applies while the key has none. */
  teamId?: string | null;
}) {
  const t = useT();
  const qc = useQueryClient();
  // A team's selector reads the policy list (policies:write callers read
  // policies). A key's reads key-options, served under keys:write alone: the
  // attachable cache policies and, for its team, the inherited one.
  const list = useQuery({
    queryKey: ["policies"],
    queryFn: api.policies,
    retry: false,
    enabled: scope === "teams",
  });
  const keyOptions = useQuery({
    queryKey: ["key-options", teamId ?? ""],
    queryFn: () => api.keyOptions(teamId ?? ""),
    retry: false,
    enabled: scope === "keys",
  });
  const policies: { name: string; body: CacheBody | null }[] =
    (scope === "keys" ? keyOptions.data?.cache_policies : list.data?.cache_policies) ?? [];
  const summary = useCacheSummary();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const current = value ?? "";
  // undefined while the team's setting is not known (loading, refused):
  // "no caching" is shown only when the server said so.
  const teamPolicy: string | null | undefined =
    scope === "keys" && teamId != null ? keyOptions.data?.team_cache_policy : null;
  const names = policies.map((p) => p.name).sort();
  // A dangling name stays visible: hiding it would hide what is attached.
  const options =
    current && current !== CACHE_OFF && !names.includes(current) ? [...names, current] : names;
  const noneLabel =
    scope === "keys"
      ? teamPolicy === undefined
        ? t("cache.inheritUnknown")
        : teamPolicy
          ? t("cache.inheritTeam", { name: teamPolicy })
          : t("cache.inheritNone")
      : t("cache.none");

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  const change = (next: string) =>
    run(async () => {
      await api.attachCachePolicy(scope, id, next || null);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["policies"] }),
        qc.invalidateQueries({ queryKey: ["key-options"] }),
        qc.invalidateQueries({ queryKey: ["keys"] }),
        qc.invalidateQueries({ queryKey: ["key", id] }),
        qc.invalidateQueries({ queryKey: ["teams"] }),
        qc.invalidateQueries({ queryKey: ["team", id] }),
      ]);
    });
  const purge = () =>
    run(async () => {
      const out = await api.purgeResponseCache(scope, id);
      setNotice(t("cache.purged", { n: String(out.removed) }));
    });

  return (
    <div>
      <Field label={t("cache.label")}>
        <Select
          value={current}
          disabled={!canWrite || busy}
          onChange={(e) => void change(e.target.value)}
        >
          <option value="">{noneLabel}</option>
          {scope === "keys" && <option value={CACHE_OFF}>{t("cache.off")}</option>}
          {options.map((name) => {
            const p = policies.find((x) => x.name === name);
            return (
              <option key={name} value={name}>
                {p ? `${name} — ${summary(p.body)}` : name}
              </option>
            );
          })}
        </Select>
      </Field>
      {canWrite && (
        <button
          type="button"
          className="mt-2 text-xs text-accent disabled:opacity-50"
          disabled={busy}
          onClick={() => void purge()}
        >
          {scope === "keys" ? t("cache.purgeKey") : t("cache.purgeTeam")}
        </button>
      )}
      {notice && <p className="mt-1 text-xs text-slate-500">{notice}</p>}
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}
