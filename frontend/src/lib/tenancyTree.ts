// The tenancy hierarchy as pure data: organization → team → members / keys.
// Shared by the governance overview's structure tree and the organization
// detail, so both always agree. No React in here — node unit tests import it
// directly. Counts derive from the same list endpoints the pages render; a
// null key list (no keys:read) yields null key counts, never a misleading 0.
import type { ApiKeyRow, Org, Team, User } from "../api";

export interface TeamNode {
  team: Team;
  /** Org users holding a membership in this team. */
  members: number;
  /** Keys of this team that still authenticate; null when keys are unreadable. */
  keys: number | null;
}

export interface OrgNode {
  org: Org;
  /** The org's teams, by name. */
  teams: TeamNode[];
  /** Users whose org_id is this org. */
  users: number;
  /** Org users without a membership in any of the org's teams. */
  usersWithoutTeam: number;
  /** Active keys across the org's teams; null when keys are unreadable. */
  keys: number | null;
}

/** A key that still authenticates: not revoked, not expired. */
export function isActiveKey(k: ApiKeyRow, now: number): boolean {
  return !k.revoked && !(k.expires_at && new Date(k.expires_at).getTime() <= now);
}

const byName = <T extends { name: string; id: string }>(a: T, b: T) =>
  a.name.localeCompare(b.name) || a.id.localeCompare(b.id);

/** Group the flat tenancy lists into the org → team hierarchy. Orgs and teams
 *  sort by name (id breaks ties); a user in two teams counts once per team but
 *  once for the org. Keys attach through their team, never through the user. */
export function buildOrgTree(
  orgs: Org[],
  teams: Team[],
  users: User[],
  keys: ApiKeyRow[] | null,
  now: number,
): OrgNode[] {
  const active = keys ? keys.filter((k) => isActiveKey(k, now)) : null;
  return [...orgs].sort(byName).map((org) => {
    const orgTeams = teams.filter((t) => t.org_id === org.id).sort(byName);
    const teamIds = new Set(orgTeams.map((t) => t.id));
    const orgUsers = users.filter((u) => u.org_id === org.id);
    return {
      org,
      teams: orgTeams.map((team) => ({
        team,
        members: orgUsers.filter((u) => u.teams.includes(team.id)).length,
        keys: active ? active.filter((k) => k.team_id === team.id).length : null,
      })),
      users: orgUsers.length,
      usersWithoutTeam: orgUsers.filter((u) => !u.teams.some((t) => teamIds.has(t))).length,
      keys: active ? active.filter((k) => teamIds.has(k.team_id)).length : null,
    };
  });
}