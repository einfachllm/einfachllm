// The team-insights filter: narrows the stats and sessions views to one team.
//
// Options combine the teams with traffic in `range` (`/admin/api/stats/top/teams`,
// busiest first — which also works for roles like `finops` without `tenancy:read`)
// with the teams in `/admin/api/teams` when `tenancy:read` is held, filtered by
// the view's permission reach so failing or quiet teams stay selectable and keep
// their names across range changes. Queries are gated by session permissions so
// callers without `analytics:read` (e.g. an end user on Sessions) never trigger
// 403s. A caller who can see a single team gets no control at all.
import { useQuery } from "@tanstack/react-query";
import { api, hasTeamReach, type RangeParams } from "../api";
import { useT } from "../lib/i18n";
import { useUrlParam } from "../lib/urlState";
import { Field, Select } from "./ui";

/** The selected team id from the URL (`""` for every team in reach). */
export function useTeamFilter(reset: string[] = []): [string, (team: string) => void] {
  return useUrlParam<string>("team", "", { reset });
}

export interface TeamOption {
  id: string;
  name: string | null;
}

/** The teams available to filter on for `permission` in `range`, busiest first,
 * followed by any additional in-reach teams from `tenancy:read`. */
export function useTeamOptions(
  range: RangeParams,
  permission: "analytics:read" | "costs:read" = "analytics:read",
): TeamOption[] {
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const perms = session.data?.permissions ?? {};
  const canReadAnalytics = "analytics:read" in perms;
  const canReadTenancy = "tenancy:read" in perms;

  const top = useQuery({
    queryKey: ["top", "teams", range.window, range.since, range.until, "options"],
    queryFn: () => api.top("teams", range, 100),
    enabled: canReadAnalytics,
    staleTime: 60_000,
    retry: false,
  });
  const tenancy = useQuery({
    queryKey: ["teams"],
    queryFn: api.teams,
    enabled: canReadTenancy,
    staleTime: 60_000,
    retry: false,
  });

  const byId = new Map<string, TeamOption>();
  for (const row of top.data?.items ?? []) {
    const id = String(row.team_id);
    if (!hasTeamReach(session.data, permission, id)) continue;
    byId.set(id, {
      id,
      name: row.team_name == null ? null : String(row.team_name),
    });
  }
  const extra: TeamOption[] = [];
  for (const tm of tenancy.data ?? []) {
    if (!hasTeamReach(session.data, permission, tm.id)) continue;
    const existing = byId.get(tm.id);
    if (existing) {
      if (!existing.name && tm.name) existing.name = tm.name;
    } else {
      extra.push({ id: tm.id, name: tm.name ?? null });
    }
  }
  extra.sort((a, b) => (a.name ?? a.id).localeCompare(b.name ?? b.id) || a.id.localeCompare(b.id));
  return [...byId.values(), ...extra];
}

export function teamLabel(option: TeamOption): string {
  return option.name ? `${option.name} (${option.id})` : option.id;
}

export function TeamFilter({
  range,
  value,
  onChange,
  permission = "analytics:read",
  className = "sm:w-56",
}: {
  range: RangeParams;
  value: string;
  onChange: (team: string) => void;
  permission?: "analytics:read" | "costs:read";
  className?: string;
}) {
  const t = useT();
  const options = useTeamOptions(range, permission);
  // A selected team with no traffic in this range is still listed, so the
  // control never shows a value it cannot display.
  const listed = value && !options.some((o) => o.id === value)
    ? [...options, { id: value, name: null }]
    : options;
  if (listed.length < 2 && !value) return null;
  return (
    <Field label={t("insights.team")}>
      <Select
        className={className}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      >
        <option value="">{t("insights.allTeams")}</option>
        {listed.map((option) => (
          <option key={option.id} value={option.id}>
            {teamLabel(option)}
          </option>
        ))}
      </Select>
    </Field>
  );
}
