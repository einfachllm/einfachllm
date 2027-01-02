//! Role-based access control for the admin surface — *authorization* only.
//!
//! Permissions, scopes, the role matrix and the security rules (the per-team
//! drop rule, the scope table, the escalation algebra). Authentication is a separate concern
//! ([`crate::adminauth`] resolves a [`Principal`]); this module answers
//! **what** a principal may see or do.
//!
//! Two axes:
//!
//! - **Permission** — a capability on an admin resource (`keys:write`,
//!   `costs:read`…).
//! - **Scope** — the breadth of data the grant covers: `all` (org-wide),
//!   `team` (the principal's own team(s)), or `own` (the principal's own user
//!   only). `all` ⊇ `team` ⊇ `own`.
//!
//! A role is a `permission -> scope` map: the built-in matrix below is the
//! single source of truth for `admin`, `finops`, `team_admin`, `auditor`,
//! `member`; `settings.custom_roles` adds config
//! defined roles, validated by [`validate_custom_roles`] against the scope
//! table. A user carries one base role plus optional **per-team** roles;
//! [`Principal::reach`] answers the only question endpoints need — *which
//! rows may this principal touch for this permission* — as the union over the
//! base role and every per-team role.

use std::collections::{BTreeMap, BTreeSet};

/// A capability on an admin resource. Values mirror the `resource:action` the
/// admin API exposes; new admin surfaces add a permission here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Permission {
    ProvidersRead,
    KeysRead,
    KeysWrite,
    TenancyRead,
    UsersWrite,
    PoliciesRead,
    PoliciesWrite,
    AnalyticsRead,
    CostsRead,
    AuditRead,
    PlaygroundUse,
    CatalogRead,
    ConfigWrite,
    ReloadWrite,
    TenancyWrite,
}

impl Permission {
    pub const ALL: [Permission; 15] = [
        Permission::ProvidersRead,
        Permission::KeysRead,
        Permission::KeysWrite,
        Permission::TenancyRead,
        Permission::UsersWrite,
        Permission::PoliciesRead,
        Permission::PoliciesWrite,
        Permission::AnalyticsRead,
        Permission::CostsRead,
        Permission::AuditRead,
        Permission::PlaygroundUse,
        Permission::CatalogRead,
        Permission::ConfigWrite,
        Permission::ReloadWrite,
        Permission::TenancyWrite,
    ];

    /// The `resource:action` string as it travels in config, DB rows, audit
    /// lines and the SPA.
    pub fn value(&self) -> &'static str {
        match self {
            Permission::ProvidersRead => "providers:read",
            Permission::KeysRead => "keys:read",
            Permission::KeysWrite => "keys:write",
            Permission::TenancyRead => "tenancy:read",
            Permission::UsersWrite => "users:write",
            Permission::PoliciesRead => "policies:read",
            Permission::PoliciesWrite => "policies:write",
            Permission::AnalyticsRead => "analytics:read",
            Permission::CostsRead => "costs:read",
            Permission::AuditRead => "audit:read",
            Permission::PlaygroundUse => "playground:use",
            Permission::CatalogRead => "catalog:read",
            Permission::ConfigWrite => "config:write",
            Permission::ReloadWrite => "reload:write",
            Permission::TenancyWrite => "tenancy:write",
        }
    }

    pub fn parse(value: &str) -> Option<Permission> {
        Permission::ALL.iter().copied().find(|p| p.value() == value)
    }
}

/// How much data a grant covers. `all` ⊇ `team` ⊇ `own`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Scope {
    All,
    Team,
    Own,
}

impl Scope {
    pub fn value(&self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Team => "team",
            Scope::Own => "own",
        }
    }

    pub fn parse(value: &str) -> Option<Scope> {
        match value {
            "all" => Some(Scope::All),
            "team" => Some(Scope::Team),
            "own" => Some(Scope::Own),
            _ => None,
        }
    }

    /// Widest first — used to merge grants from several roles.
    fn rank(&self) -> u8 {
        match self {
            Scope::Own => 0,
            Scope::Team => 1,
            Scope::All => 2,
        }
    }

    fn widest<'a>(scopes: impl IntoIterator<Item = &'a Scope>) -> Scope {
        scopes
            .into_iter()
            .max_by_key(|s| s.rank())
            .copied()
            .expect("widest of a non-empty iterator")
    }
}

/// A `permission -> scope` map. A missing entry is a denial.
pub type Grants = BTreeMap<Permission, Scope>;

/// The scopes each permission can actually be enforced at. A permission is
/// listed with a narrow scope only where the endpoints behind it really filter
/// by it; everything else is `all`-only, because accepting `team` there would
/// grant org-wide data while reading like a restriction. Config validation
/// rejects any grant outside this table, so a narrowing that does not exist
/// fails at load instead of silently over-granting.
pub fn permission_scopes(permission: Permission) -> &'static [Scope] {
    match permission {
        // Provider catalog and health are global config, not per-tenant data.
        Permission::ProvidersRead => &[Scope::All],
        Permission::KeysRead => &[Scope::All, Scope::Team, Scope::Own],
        Permission::KeysWrite => &[Scope::All, Scope::Team, Scope::Own],
        // `own` would behave exactly like `team` in the tenancy queries — do
        // not offer a distinction the endpoints cannot make.
        Permission::TenancyRead => &[Scope::All, Scope::Team],
        // team scope: a team_admin manages MEMBERSHIP of its own teams
        // (add/remove/set-role); disable/enable, user create/delete and
        // base-role changes stay all-scope.
        Permission::UsersWrite => &[Scope::All, Scope::Team],
        Permission::TenancyWrite => &[Scope::All],
        Permission::PoliciesRead => &[Scope::All, Scope::Team],
        // Policies are platform-wide objects in v1; only an all-scope grant
        // can author them. A team-scoped role must not hand out a rule that
        // applies to other teams' keys and models.
        Permission::PoliciesWrite => &[Scope::All],
        Permission::AnalyticsRead => &[Scope::All, Scope::Team],
        Permission::CostsRead => &[Scope::All, Scope::Team, Scope::Own],
        // Key-lifecycle audit rows carry the team they are about, so a team
        // viewer is real. Rows with no team (config reloads, failed logins, a
        // user disable spanning teams) stay `all`-only.
        Permission::AuditRead => &[Scope::All, Scope::Team],
        Permission::PlaygroundUse => &[Scope::All],
        Permission::CatalogRead => &[Scope::All],
        Permission::ConfigWrite => &[Scope::All],
        Permission::ReloadWrite => &[Scope::All],
    }
}

/// Permissions a *per-team* role may confer even though no endpoint behind
/// them filters by team: global, read-only capabilities that carry no tenant
/// data (the model catalog, the chat playground). Everything else must be
/// enforceable at `team` scope — see [`team_assignable`].
pub const TEAM_ROLE_GLOBAL_PERMISSIONS: [Permission; 2] =
    [Permission::CatalogRead, Permission::PlaygroundUse];

/// Whether a role assigned to a single team may confer `permission`.
///
/// `require_permission` checks that a principal *holds* a permission, not the
/// scope it holds it at — the scope is applied afterwards by whichever
/// endpoint filters its own rows. So a permission no endpoint filters by team
/// is enforced gateway-wide however narrowly it was granted: conferring it
/// through a per-team role hands out org-wide authority. The two read-only
/// globals above are the documented exception; they expose no tenant data.
pub fn team_assignable(permission: Permission) -> bool {
    TEAM_ROLE_GLOBAL_PERMISSIONS.contains(&permission)
        || permission_scopes(permission).contains(&Scope::Team)
}

/// Permissions that used to exist in the matrix. Kept only so a config still
/// naming one fails with an explanation instead of the generic "unknown
/// permission" — the fix is always to delete the line.
fn retired_permission(permission: &str) -> Option<&'static str> {
    match permission {
        "reports:read" => Some(
            "no endpoint ever enforced it — the FOCUS chargeback export it was \
             reserved for is not implemented",
        ),
        _ => None,
    }
}

/// Grants of the built-in roles (all read-only unless noted), keyed by the
/// `Role` config value.
/// `master` (the master key) is NOT here — it is granted every permission at
/// `all` in code (see [`Principal::base_grants`]).
fn builtin_grants(role: &str) -> Option<Grants> {
    let mut grants = Grants::new();
    let mut set = |p: Permission, s: Scope| {
        grants.insert(p, s);
    };
    match role {
        "admin" => {
            for p in [
                Permission::ProvidersRead,
                Permission::KeysRead,
                Permission::TenancyRead,
                Permission::PoliciesRead,
                Permission::AnalyticsRead,
                Permission::CostsRead,
                Permission::AuditRead,
                Permission::CatalogRead,
            ] {
                set(p, Scope::All);
            }
            set(Permission::KeysWrite, Scope::All);
            set(Permission::PoliciesWrite, Scope::All);
            set(Permission::UsersWrite, Scope::All);
            set(Permission::TenancyWrite, Scope::All);
            set(Permission::PlaygroundUse, Scope::All);
            set(Permission::ConfigWrite, Scope::All);
            set(Permission::ReloadWrite, Scope::All);
        }
        "finops" => {
            set(Permission::AnalyticsRead, Scope::All);
            set(Permission::CostsRead, Scope::All);
            set(Permission::PoliciesRead, Scope::All);
            set(Permission::CatalogRead, Scope::All);
            // Spend is attributed per key, so "which key is burning the
            // budget" — the question this role exists to answer — needs the
            // key list.
            set(Permission::KeysRead, Scope::All);
        }
        "team_admin" => {
            set(Permission::KeysRead, Scope::Team);
            set(Permission::KeysWrite, Scope::Team);
            set(Permission::TenancyRead, Scope::Team);
            // Membership of the own team only: "a new joiner started today"
            // should not need a platform admin.
            set(Permission::UsersWrite, Scope::Team);
            set(Permission::AnalyticsRead, Scope::Team);
            set(Permission::CostsRead, Scope::Team);
            set(Permission::PoliciesRead, Scope::Team);
            // Who minted/revoked/rotated keys in this team. Team-scoped, so
            // org-level events (and other teams') stay invisible.
            set(Permission::AuditRead, Scope::Team);
            set(Permission::CatalogRead, Scope::All);
            set(Permission::PlaygroundUse, Scope::All);
        }
        "auditor" => {
            set(Permission::AuditRead, Scope::All);
            set(Permission::AnalyticsRead, Scope::All);
            set(Permission::PoliciesRead, Scope::All);
            set(Permission::TenancyRead, Scope::All);
            // "Who spent what" is an audit question; read-only, like the rest.
            set(Permission::CostsRead, Scope::All);
        }
        "member" => {
            set(Permission::KeysRead, Scope::Own);
            set(Permission::KeysWrite, Scope::Own);
            set(Permission::CostsRead, Scope::Own);
            set(Permission::CatalogRead, Scope::All);
            set(Permission::PlaygroundUse, Scope::All);
        }
        _ => return None,
    }
    Some(grants)
}

/// True for the fixed roles in the static matrix (admin, member, …).
pub fn is_builtin_role(role: &str) -> bool {
    builtin_grants(role).is_some()
}

/// `settings.custom_roles` as the snapshot carries it: role name → grants,
/// in config order (a JSON object deserialized into pairs — the order
/// decides which invalid entry a validator reports first). Lookup is by name, so nothing else depends on the order.
pub type CustomRoles = Vec<(String, Vec<(String, String)>)>;

/// A snapshot's `custom_roles` object as [`CustomRoles`], config order kept
/// (serde_json's `preserve_order` map). Entries whose grants are not string
/// → string objects are skipped: the gateway's loader rejects them before a
/// snapshot is ever exported, so reaching this side means a foreign writer.
pub fn ordered_custom_roles(object: &serde_json::Map<String, serde_json::Value>) -> CustomRoles {
    object
        .iter()
        .filter_map(|(name, grants)| {
            let grants = grants.as_object()?;
            Some((
                name.clone(),
                grants
                    .iter()
                    .filter_map(|(permission, scope)| {
                        Some((permission.clone(), scope.as_str()?.to_string()))
                    })
                    .collect(),
            ))
        })
        .collect()
}

/// Fail loudly on an invalid `settings.custom_roles` block: unknown
/// permission strings, unknown or unsupported scopes, or a builtin-role name
/// collision. The gateway's loader runs this so typos abort startup/reload,
/// never a login; the messages are the ones the SPA displays.
pub fn validate_custom_roles(custom_roles: &CustomRoles) -> Result<(), String> {
    for (name, grants) in custom_roles {
        // The messages quote names — the SPA shows them.
        let quoted = crate::textfmt::quote(name);
        if !role_name_is_clean(name) {
            return Err(format!(
                "custom role name {quoted} is invalid — use letters, digits, \
                 underscores, or hyphens"
            ));
        }
        if is_builtin_role(name) {
            return Err(format!("custom role {quoted} collides with a builtin role"));
        }
        for (permission, scope) in grants {
            if let Some(retired) = retired_permission(permission) {
                return Err(format!(
                    "custom role {quoted} grants {}, which was removed: \
                     {retired}. Delete the line.",
                    crate::textfmt::quote(permission)
                ));
            }
            let Some(parsed) = Permission::parse(permission) else {
                let mut known: Vec<&str> = Permission::ALL.iter().map(Permission::value).collect();
                known.sort_unstable();
                return Err(format!(
                    "custom role {quoted} grants unknown permission {} \
                     (known: {})",
                    crate::textfmt::quote(permission),
                    known.join(", ")
                ));
            };
            let Some(parsed_scope) = Scope::parse(scope) else {
                return Err(format!(
                    "custom role {quoted} grants {} with unknown scope \
                     {} (known: all, team, own)",
                    crate::textfmt::quote(permission),
                    crate::textfmt::quote(scope)
                ));
            };
            let supported = permission_scopes(parsed);
            if !supported.contains(&parsed_scope) {
                let mut names: Vec<&str> = supported.iter().map(Scope::value).collect();
                names.sort_unstable();
                return Err(format!(
                    "custom role {quoted} grants {} at scope {}, \
                     which is not enforceable — {} supports {}. A narrower \
                     scope here would read as a restriction but grant everything.",
                    crate::textfmt::quote(permission),
                    crate::textfmt::quote(scope),
                    crate::textfmt::quote(permission),
                    names.join(", ")
                ));
            }
        }
    }
    Ok(())
}

/// Role names travel into DB rows, audit lines, session payloads, and the SPA
/// — keep them to a clean identifier alphabet.
fn role_name_is_clean(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// One validated `custom_roles` entry → the typed grants map a Principal
/// carries. Tiny (≤ 14 entries), so compiling per login is fine.
pub fn compile_custom_grants(grants: &[(String, String)]) -> Grants {
    grants
        .iter()
        .filter_map(|(p, s)| Some((Permission::parse(p)?, Scope::parse(s)?)))
        .collect()
}

/// Reject a role that cannot be assigned to a single team.
///
/// `own`-scoped grants are allowed: they describe the user's own rows, which
/// is personal authority and leaks nothing about other members. A per-team
/// role that carries one keeps the user's personal key rights even when the
/// base role is broader — which is what an explicit demotion to `member`
/// leaves them. `own` is not team-wide reach: a per-team `own` grant covers
/// only the user's own rows in that one team (`reach()` reports it as
/// `own_in`, never as team reach).
pub fn validate_team_role(role: &str, grants: &Grants) -> Result<(), String> {
    let mut global_only: Vec<&str> = grants
        .keys()
        .filter(|p| !team_assignable(**p))
        .map(|p| p.value())
        .collect();
    global_only.sort_unstable();
    if !global_only.is_empty() {
        return Err(format!(
            "role {} cannot be assigned per team: it grants {}, which no \
             endpoint filters by team, so a per-team assignment would confer them \
             gateway-wide — assign it as the user's base role instead",
            crate::textfmt::quote(role),
            global_only.join(", ")
        ));
    }
    Ok(())
}

/// Check every `(where, role)` pair that attaches a role to a single team.
///
/// Unknown role names are skipped — the config schema already reports those,
/// with a better message than this layer could give.
pub fn validate_team_role_assignments(
    assignments: &[(String, String)],
    custom_roles: &CustomRoles,
) -> Result<(), String> {
    for (where_, role) in assignments {
        let Some(grants) = grants_for_role(role, custom_roles) else {
            continue;
        };
        validate_team_role(role, &grants).map_err(|err| format!("{where_}: {err}"))?;
    }
    Ok(())
}

/// A role's grants as they apply *inside one team*.
///
/// `all` collapses to `team`, because a role handed out per team must never
/// reach org-wide. Permissions that are not team-enforceable are **dropped**
/// rather than collapsed: collapsing produced a grant that read as
/// team-scoped but was enforced globally, which turned a per-team `admin`
/// assignment into gateway-wide `config:write` / `tenancy:write` /
/// `reload:write`. Dropping here — on the resolution path, not just at
/// authoring time — also neutralises membership rows written before the
/// write-time check existed. The read-only globals keep their own scope; they
/// are global by nature and narrowing them to `team` would mean nothing.
/// `own` keeps its scope: it is personal authority, not team-wide reach.
pub fn compile_team_grants(grants: &Grants) -> Grants {
    grants
        .iter()
        .filter(|(permission, _)| team_assignable(**permission))
        .map(|(permission, scope)| {
            let scope = if TEAM_ROLE_GLOBAL_PERMISSIONS.contains(permission) {
                *scope
            } else if *scope == Scope::All {
                Scope::Team
            } else {
                *scope
            };
            (*permission, scope)
        })
        .collect()
}

/// Effective grants for a role name: builtin matrix first, then the
/// config-defined custom roles. `None` for an unknown role (denied).
pub fn grants_for_role(role: &str, custom_roles: &CustomRoles) -> Option<Grants> {
    if let Some(builtin) = builtin_grants(role) {
        return Some(builtin);
    }
    custom_roles
        .iter()
        .find(|(name, _)| name == role)
        .map(|(_, grants)| compile_custom_grants(grants))
}

/// What adding a user to *one* team newly confers on them.
///
/// A membership has exactly one source of authority in that team:
///
/// - an **override role**, if the membership carries one, already collapsed by
///   [`compile_team_grants`]. It *replaces* the base role inside that team, so
///   the base role contributes nothing here.
/// - otherwise the user's **base role**, of which only its `team`-scoped grants
///   are new: an `all` grant already covered this team before they joined it,
///   and an `own` grant is about the user, not the team. Neither is conferred
///   *by the membership*.
///
/// That result is what the grant ceiling is checked against.
///
/// With an override, every `team`-scoped grant counts (team authority in this
/// team is new, whatever the base role holds elsewhere), and so does every
/// `own` or `all` grant the base role does not already hold at least as
/// widely: an override can hand a user personal key rights (`keys:write: own`)
/// or a read-only global (`playground:use: all`) that their base role lacks,
/// and that is new authority too. An `own`/`all` grant the base role already
/// covers is not — which is what lets a caller without `keys:write` demote a
/// `team_admin` to `member` in a team.
///
/// Without an override, only the base role's `team`-scoped grants count:
/// its `all` and `own` grants are the user's already, membership or not.
pub fn membership_conferred(base_grants: &Grants, override_grants: Option<&Grants>) -> Grants {
    match override_grants {
        Some(override_grants) => override_grants
            .iter()
            .filter(|(permission, scope)| {
                **scope == Scope::Team
                    || base_grants
                        .get(permission)
                        .is_none_or(|held| held.rank() < scope.rank())
            })
            .map(|(p, s)| (*p, *s))
            .collect(),
        None => base_grants
            .iter()
            .filter(|(_, scope)| **scope == Scope::Team)
            .map(|(p, s)| (*p, *s))
            .collect(),
    }
}

/// `permission:scope` entries of `granted` that `holder` does not itself hold
/// at least as widely — i.e. what handing `granted` out would escalate.
pub fn escalating_grants(granted: &Grants, holder: &Grants) -> Vec<String> {
    let mut escalated: Vec<String> = granted
        .iter()
        .filter(|(permission, scope)| {
            holder
                .get(permission)
                .is_none_or(|held| held.rank() < scope.rank())
        })
        .map(|(p, s)| format!("{}:{}", p.value(), s.value()))
        .collect();
    escalated.sort();
    escalated
}

/// What logging in as `target` would reach that `holder` does not: for
/// every permission, the teams (and the whole gateway, for an `all` grant)
/// the target's reach covers beyond the holder's. `own` rows of the target
/// live in the target's teams, so they count as those teams.
///
/// This is the ceiling for handing out a credential that logs in as the
/// target (an API key): comparing collapsed grants would read "keys:write
/// at team scope" as equal for a lead of team A and a lead of team B.
pub fn reach_beyond(target: &Principal, holder: &Principal) -> Vec<String> {
    // A principal reaches what it reaches: self-service (an own-scoped
    // caller minting or rotating their own key) hands nothing out.
    if target.user_id.is_some() && target.user_id == holder.user_id {
        return Vec::new();
    }
    let mut beyond = Vec::new();
    for permission in Permission::ALL {
        let held = holder.reach(permission);
        if held.everything {
            continue;
        }
        let wanted = target.reach(permission);
        if wanted.everything {
            beyond.push(format!("{}:all", permission.value()));
            continue;
        }
        let mut teams: BTreeSet<&String> = wanted.teams.iter().collect();
        if wanted.own {
            teams.extend(target.teams.iter());
        }
        teams.extend(wanted.own_in.iter());
        for team in teams {
            if !held.teams.contains(team) {
                beyond.push(format!("{} in team {team}", permission.value()));
            }
        }
    }
    beyond.sort();
    beyond.dedup();
    beyond
}

/// What `target` holds **over other principals** that `holder` does not —
/// the ceiling for a lifecycle write that could lock, delete or rewrite
/// someone else's account (`disable_user`, `enable_user`, `patch_user`,
/// `delete_user`).
///
/// Deliberately narrower than [`reach_beyond`], which is the ceiling for
/// handing out a credential: that one compares every permission, because a
/// key logs in as its user and inherits the whole reach. A lifecycle write
/// confers no authority at all — it only removes or edits an account — so two
/// classes of grant must not make a target "more privileged":
///
/// - **Personal (`own`-scoped) grants.** `keys:write` at `own` scope reaches
///   the user's own rows only; it is not authority over anyone else. Every
///   account carries a few of these (`keys:read`/`keys:write`/`costs:read` in
///   `member` and above), and they would otherwise make every target
///   untouchable by any caller that does not also happen to hold the same
///   personal identity.
/// - **[`baseline_permissions`].** The read-only globals every built-in role
///   carries, which say nothing about who may administer whom.
///
/// What is left is real authority over others: a team-wide or global grant of
/// `keys:write`, `users:write`, `tenancy:write`, `policies:write`,
/// `config:write`, `reload:write`, or a broader read reach than the holder's.
/// A `tenancy:write`-only administrator can therefore still manage an
/// ordinary member, while an account that is an `admin`, a `team_admin`, or a
/// lead of a team the caller does not lead remains out of reach.
pub fn lifecycle_reach_beyond(target: &Principal, holder: &Principal) -> Vec<String> {
    // Self-service passes, exactly as in `reach_beyond`: a user may edit
    // their own row whatever it holds.
    if target.user_id.is_some() && target.user_id == holder.user_id {
        return Vec::new();
    }
    let mut beyond = Vec::new();
    for permission in Permission::ALL {
        if baseline_permissions().contains(&permission) {
            continue;
        }
        let held = holder.reach(permission);
        if held.everything {
            continue;
        }
        let wanted = target.reach(permission);
        // A purely personal grant is not authority over another account:
        // `own` reaches the target's own rows and nobody else's. A target
        // that ALSO holds a team-wide grant is still compared on that team
        // reach below, so this only skips the case where nothing but personal
        // rows are in reach.
        if !wanted.everything && wanted.teams.is_empty() && wanted.own_in.is_empty() {
            continue;
        }
        if wanted.everything {
            beyond.push(format!("{}:all", permission.value()));
            continue;
        }
        let mut teams: BTreeSet<&String> = wanted.teams.iter().collect();
        teams.extend(wanted.own_in.iter());
        for team in teams {
            if !held.teams.contains(team) {
                beyond.push(format!("{} in team {team}", permission.value()));
            }
        }
    }
    beyond.sort();
    beyond.dedup();
    beyond
}

/// The read-only globals every built-in role carries (`catalog:read`,
/// `playground:use` at `all` scope). They describe what a signed-in person may
/// browse, not who they may administer, so a lifecycle ceiling that counted
/// them would refuse an operator granted only the write permission they were
/// hired for. See [`lifecycle_reach_beyond`].
pub fn baseline_permissions() -> [Permission; 2] {
    [Permission::CatalogRead, Permission::PlaygroundUse]
}

/// The rows a principal may touch for one permission.
///
/// Endpoints ask for this instead of reading `scope_for` plus
/// `principal.teams`: with per-team roles the answer is a *union* (whole
/// teams from `team`-scoped grants, plus the principal's own rows from an
/// `own`-scoped one), which a single scope value cannot express.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Reach {
    /// `all` scope — no filtering at all.
    pub everything: bool,
    /// Every row of these teams.
    pub teams: BTreeSet<String>,
    /// Every row belonging to `user_id`, in any team (an `own` grant of the
    /// base role: personal authority that follows the user).
    pub own: bool,
    /// Rows belonging to `user_id`, but only inside these teams: an `own`
    /// grant carried by a per-team role. It must not follow the user into
    /// teams whose own role does not grant it.
    pub own_in: BTreeSet<String>,
    pub user_id: Option<String>,
}

impl Reach {
    /// True when the principal may see nothing (holds the permission at a
    /// scope that resolves to no team and no user — e.g. a team-scoped grant
    /// on a user with no teams).
    pub fn empty(&self) -> bool {
        !self.everything && self.teams.is_empty() && !self.own && self.own_in.is_empty()
    }

    /// Whether one row (owned by `user_id`, living in `team_id`) is in reach.
    pub fn covers(&self, team_id: &str, user_id: &str) -> bool {
        if self.everything || self.teams.contains(team_id) {
            return true;
        }
        (self.own || self.own_in.contains(team_id)) && self.user_id.as_deref() == Some(user_id)
    }

    /// Whether the principal's own rows are in reach inside `team_id`.
    pub fn own_covers_team(&self, team_id: &str) -> bool {
        self.own || self.own_in.contains(team_id)
    }
}

/// The authenticated identity the admin surface authorizes against.
///
/// `kind` is `Master` (the master key — superadmin, all permissions at `all`),
/// `User` (a tenancy user, permissions from their role), or `Operator` (a
/// scoped operator token). `teams` are the user's team ids, used to resolve a
/// `team`-scoped grant.
///
/// On top of the base role a user may hold a **role per team**
/// (`team_grants`): the same person can be a team_admin in one team and an
/// ordinary member in another. Endpoints must therefore ask [`Principal::reach`]
/// which rows they may touch, never `teams` directly.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Principal {
    pub kind: PrincipalKind,
    pub user_id: Option<String>,
    /// The role NAME — a builtin (config Role value) or a custom role defined
    /// in `settings.custom_roles`.
    pub role: Option<String>,
    pub teams: Vec<String>,
    /// Grants of a custom role, compiled at principal resolution (the
    /// resolver holds the config; this struct must not). `None` → builtin
    /// lookup by name.
    pub custom_grants: Option<Grants>,
    /// team id → that team's role grants, already collapsed to `team` scope
    /// by `compile_team_grants`. Empty for a user with one role everywhere.
    pub team_grants: BTreeMap<String, Grants>,
    /// team id → that team's role NAME, for the surfaces that report identity
    /// (GET /admin/session). Authorization never reads this — it reads the
    /// compiled `team_grants` above.
    pub team_roles: BTreeMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PrincipalKind {
    #[default]
    Master,
    User,
    Operator,
}

impl PrincipalKind {
    pub fn value(&self) -> &'static str {
        match self {
            PrincipalKind::Master => "master",
            PrincipalKind::User => "user",
            PrincipalKind::Operator => "operator",
        }
    }
}

fn merge_widest(base: &mut Grants, extra: &Grants) {
    for (permission, scope) in extra {
        let widest = match base.get(permission) {
            None => *scope,
            Some(current) => Scope::widest([current, scope]),
        };
        base.insert(*permission, widest);
    }
}

impl Principal {
    /// A `master` principal: every permission at `all`.
    pub fn master() -> Principal {
        Principal {
            kind: PrincipalKind::Master,
            ..Principal::default()
        }
    }

    /// Grants from the base role alone — they apply in every team.
    pub fn base_grants(&self) -> Grants {
        match self.kind {
            PrincipalKind::Master => Permission::ALL.iter().map(|p| (*p, Scope::All)).collect(),
            PrincipalKind::User | PrincipalKind::Operator => {
                if let Some(custom) = &self.custom_grants {
                    return custom.clone();
                }
                match &self.role {
                    Some(role) => builtin_grants(role).unwrap_or_default(),
                    None => Grants::new(),
                }
            }
        }
    }

    /// Whether this is the master key or a user whose base role holds every
    /// permission at `all` scope: who may change the authorization model and
    /// manage operator tokens. An operator token never is, whatever it holds.
    pub fn is_full_admin(&self) -> bool {
        match self.kind {
            PrincipalKind::Master => true,
            PrincipalKind::Operator => false,
            PrincipalKind::User => {
                let base = self.base_grants();
                Permission::ALL
                    .iter()
                    .all(|permission| base.get(permission) == Some(&Scope::All))
            }
        }
    }

    /// The principal of an operator token. With `teams` it reaches those teams
    /// only, and a permission that no endpoint limits to a team is dropped.
    pub fn operator(id: String, permissions: &[Permission], teams: Option<Vec<String>>) -> Self {
        let grants = permissions.iter().map(|p| (*p, Scope::All)).collect();
        Principal {
            kind: PrincipalKind::Operator,
            user_id: Some(id),
            role: Some("operator".to_owned()),
            custom_grants: Some(match teams {
                Some(_) => compile_team_grants(&grants),
                None => grants,
            }),
            teams: teams.unwrap_or_default(),
            ..Principal::default()
        }
    }

    /// Whose keys this principal may create. A key acts as its user, so the
    /// user may reach nothing the creator does not. An operator token limited
    /// to teams is there to create keys for their ordinary members, so it
    /// counts as reaching what a member reaches in those teams.
    pub fn key_creator(&self) -> Principal {
        let mut creator = self.clone();
        if self.kind == PrincipalKind::Operator && !self.teams.is_empty() {
            let member = compile_team_grants(&builtin_grants("member").unwrap_or_default());
            let mut grants = self.base_grants();
            for (permission, scope) in member {
                let scope = if scope == Scope::Own {
                    Scope::Team
                } else {
                    scope
                };
                merge_widest(&mut grants, &[(permission, scope)].into_iter().collect());
            }
            creator.custom_grants = Some(grants);
        }
        creator
    }

    /// Base grants merged with every per-team role, each at its widest scope.
    ///
    /// This is what `can()` and the SPA's nav read: it answers *may this
    /// principal do X somewhere at all*. Where is `reach()`'s job — and a
    /// per-team role replaces the base role's grant inside its own team, so
    /// the effective answer can be narrower than this merged view. The base
    /// role's `team` grants are left out when every team carries its own
    /// role, since they then apply nowhere.
    pub fn grants(&self) -> Grants {
        let base = self.base_grants();
        if self.team_grants.is_empty() {
            return base;
        }
        // The base role's `team` grants apply only in teams without their own
        // role. When every team carries one, they apply nowhere and must not
        // pass `require_permission` or a base-role grant ceiling.
        let base_team_applies = self.teams.is_empty()
            || self
                .teams
                .iter()
                .any(|team| !self.team_grants.contains_key(team));
        let mut merged: Grants = base
            .into_iter()
            .filter(|(_, scope)| *scope != Scope::Team || base_team_applies)
            .collect();
        for grants in self.team_grants.values() {
            merge_widest(&mut merged, grants);
        }
        merged
    }

    /// The grants this principal effectively holds *inside one team*: the
    /// team's own role when the membership carries one, otherwise the base
    /// role. A per-team role **replaces** the base role's `team`-scoped grants
    /// there, so an explicit `member` demotes a `team_admin` base role; the
    /// base role's `all`-scoped grants stay global and its `own`-scoped grants
    /// stay personal.
    ///
    /// Unlike [`Principal::grants`], this does not merge in roles held in
    /// *other* teams — it is the ceiling for what the principal may hand out
    /// here, and a team_admin in team A must not be able to grant in team B
    /// on that basis.
    ///
    /// A `team`-scoped base grant applies only in teams the principal belongs
    /// to — the same rule `reach()` enforces. Returning it for any team let a
    /// caller holding `users:write: all` plus, say, `keys:write: team` manage
    /// membership in a team they are not in while appearing to hold
    /// `keys:write` there. `all` grants apply everywhere; an `own` grant is
    /// about the principal, not the team.
    pub fn grants_in_team(&self, team_id: &str) -> Grants {
        let member = self.teams.iter().any(|t| t == team_id);
        let overridden = self.team_grants.contains_key(team_id);
        let mut effective: Grants = self
            .base_grants()
            .into_iter()
            .filter(|(_, scope)| match scope {
                Scope::All | Scope::Own => true,
                Scope::Team => member && !overridden,
            })
            .collect();
        if let Some(team) = self.team_grants.get(team_id) {
            merge_widest(&mut effective, team);
        }
        effective
    }

    /// The scope this principal holds for `permission`, or `None` if denied.
    pub fn scope_for(&self, permission: Permission) -> Option<Scope> {
        self.grants().get(&permission).copied()
    }

    pub fn can(&self, permission: Permission) -> bool {
        self.grants().contains_key(&permission)
    }

    /// Which rows this principal may touch for `permission`.
    ///
    /// The union over the base role (covering all the user's teams, or the
    /// user themselves for an `own` grant) and each per-team role (covering
    /// only its own team). A team whose membership carries an override role
    /// takes its grant from that role instead of the base role's `team`-scoped
    /// one; the base role's `all` and `own` grants still apply. Endpoints
    /// filter on this; a denied permission never gets here, since
    /// `require_permission` already answered 403.
    pub fn reach(&self, permission: Permission) -> Reach {
        let base = self.base_grants().get(&permission).copied();
        if base == Some(Scope::All) {
            return Reach {
                everything: true,
                user_id: self.user_id.clone(),
                ..Reach::default()
            };
        }
        let mut teams = BTreeSet::new();
        let mut own_in = BTreeSet::new();
        let own = base == Some(Scope::Own);
        if base == Some(Scope::Team) {
            // A per-team role replaces the base role's team grant there, so
            // skip exactly the teams that carry one.
            teams.extend(
                self.teams
                    .iter()
                    .filter(|team| !self.team_grants.contains_key(*team))
                    .cloned(),
            );
        }
        for (team_id, grants) in &self.team_grants {
            match grants.get(&permission) {
                // The read-only globals a per-team role may carry
                // (`TEAM_ROLE_GLOBAL_PERMISSIONS`) are enforced gateway-wide:
                // the row they ride on names no reach.
                Some(Scope::All) => {
                    return Reach {
                        everything: true,
                        user_id: self.user_id.clone(),
                        ..Reach::default()
                    };
                }
                Some(Scope::Team) => {
                    teams.insert(team_id.clone());
                }
                // An `own` grant on a per-team role covers the user's own
                // rows in that team only — never team-wide reach, and never
                // the user's rows in teams whose role does not grant it.
                Some(Scope::Own) => {
                    own_in.insert(team_id.clone());
                }
                None => {}
            }
        }
        Reach {
            teams,
            own,
            own_in,
            user_id: self.user_id.clone(),
            ..Reach::default()
        }
    }

    /// Serialisable `{permission: scope}` map for the SPA to filter its nav.
    pub fn permissions(&self) -> BTreeMap<String, String> {
        self.grants()
            .into_iter()
            .map(|(p, s)| (p.value().to_owned(), s.value().to_owned()))
            .collect()
    }

    /// Audit-log actor label for this principal.
    pub fn actor(&self) -> String {
        match self.kind {
            PrincipalKind::Master => "master".to_owned(),
            PrincipalKind::Operator => {
                format!("operator:{}", self.user_id.as_deref().unwrap_or(""))
            }
            PrincipalKind::User => format!("user:{}", self.user_id.as_deref().unwrap_or("")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: &str, teams: &[&str]) -> Principal {
        Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some(role.into()),
            teams: teams.iter().map(|t| t.to_string()).collect(),
            ..Principal::default()
        }
    }

    fn grants(entries: &[(Permission, Scope)]) -> Grants {
        entries.iter().copied().collect()
    }

    // --------------------------------------------------------------- //
    // The static matrix
    // --------------------------------------------------------------- //

    #[test]
    fn master_has_every_permission_at_all_scope() {
        let p = Principal::master();
        for perm in Permission::ALL {
            assert_eq!(p.scope_for(perm), Some(Scope::All));
            assert!(p.can(perm));
        }
    }

    #[test]
    fn admin_can_write_keys_and_reload_org_wide() {
        let p = user("admin", &["t"]);
        assert_eq!(p.scope_for(Permission::KeysWrite), Some(Scope::All));
        assert_eq!(p.scope_for(Permission::ReloadWrite), Some(Scope::All));
        assert_eq!(p.scope_for(Permission::AnalyticsRead), Some(Scope::All));
    }

    #[test]
    fn finops_is_read_only_org_wide_no_key_write() {
        let p = user("finops", &["t"]);
        assert_eq!(p.scope_for(Permission::CostsRead), Some(Scope::All));
        assert_eq!(p.scope_for(Permission::AnalyticsRead), Some(Scope::All));
        assert!(!p.can(Permission::KeysWrite)); // read-only
        assert!(!p.can(Permission::ReloadWrite));
        assert!(!p.can(Permission::AuditRead));
    }

    #[test]
    fn member_is_own_scoped() {
        let p = user("member", &["t"]);
        assert_eq!(p.scope_for(Permission::KeysWrite), Some(Scope::Own));
        assert_eq!(p.scope_for(Permission::CostsRead), Some(Scope::Own));
        assert_eq!(p.scope_for(Permission::CatalogRead), Some(Scope::All));
        assert!(!p.can(Permission::TenancyRead));
        assert!(!p.can(Permission::AnalyticsRead)); // no org analytics for an end user
    }

    #[test]
    fn enduser_is_not_a_builtin_role() {
        assert!(!is_builtin_role("enduser"));
        assert!(grants_for_role("enduser", &Vec::new()).is_none());
    }

    #[test]
    fn team_admin_is_team_scoped() {
        let p = user("team_admin", &["t"]);
        assert_eq!(p.scope_for(Permission::KeysWrite), Some(Scope::Team));
        assert_eq!(p.scope_for(Permission::CostsRead), Some(Scope::Team));
        // Audit is readable, but only for their own team's rows.
        assert_eq!(p.scope_for(Permission::AuditRead), Some(Scope::Team));
        assert!(!p.can(Permission::ReloadWrite));
        // Membership management of the own team; NOT org-level lifecycle.
        assert_eq!(p.scope_for(Permission::UsersWrite), Some(Scope::Team));
        assert!(!p.can(Permission::TenancyWrite));
    }

    #[test]
    fn auditor_can_read_audit_but_not_mutate() {
        let p = user("auditor", &["t"]);
        assert_eq!(p.scope_for(Permission::AuditRead), Some(Scope::All));
        // "Who spent what" is an audit question — read-only, org-wide.
        assert_eq!(p.scope_for(Permission::CostsRead), Some(Scope::All));
        assert!(!p.can(Permission::KeysWrite));
        assert!(!p.can(Permission::ConfigWrite));
    }

    #[test]
    fn permissions_map_is_serialisable_strings() {
        let perms = user("finops", &["t"]).permissions();
        assert_eq!(perms["costs:read"], "all");
        assert!(!perms.contains_key("keys:write")); // denied → absent
    }

    #[test]
    fn unknown_or_absent_role_grants_nothing() {
        assert!(Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: None,
            ..Principal::default()
        }
        .grants()
        .is_empty());
        assert!(!Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: None,
            ..Principal::default()
        }
        .can(Permission::CatalogRead));
    }

    // --------------------------------------------------------------- //
    // Scope discipline + custom roles
    // --------------------------------------------------------------- //

    fn custom(entries: &[(&str, &str)]) -> CustomRoles {
        vec![(
            "x".to_string(),
            entries
                .iter()
                .map(|(p, s)| (p.to_string(), s.to_string()))
                .collect(),
        )]
    }

    #[test]
    fn validate_rejects_unknown_permission() {
        let err = validate_custom_roles(&custom(&[("models:write", "all")])).unwrap_err();
        assert!(err.contains("unknown permission"), "{err}");
    }

    #[test]
    fn validate_rejects_unknown_scope() {
        let err = validate_custom_roles(&custom(&[("keys:read", "global")])).unwrap_err();
        assert!(err.contains("unknown scope"), "{err}");
    }

    #[test]
    fn validate_reports_config_order_first_error_and_says_name() {
        // The first invalid entry in config
        // order wins, not the alphabetically first — and the message says
        // "custom role name".
        let roles: CustomRoles = vec![
            (
                "zz_bad!".to_string(),
                vec![("reports:read".to_string(), "all".to_string())],
            ),
            (
                "aa_bad".to_string(),
                vec![("reports:read".to_string(), "all".to_string())],
            ),
        ];
        let err = validate_custom_roles(&roles).unwrap_err();
        assert!(
            err.contains("custom role name 'zz_bad!' is invalid"),
            "{err}"
        );
    }

    #[test]
    fn validate_rejects_bad_role_name() {
        let mut roles = custom(&[("keys:read", "all")]);
        roles.push((
            "model manager!".to_string(),
            vec![("keys:read".to_string(), "all".to_string())],
        ));
        let err = validate_custom_roles(&roles).unwrap_err();
        assert!(err.contains("invalid"), "{err}");
    }

    #[test]
    fn validate_rejects_builtin_collision() {
        let mut roles = custom(&[("keys:read", "all")]);
        roles.push((
            "admin".to_string(),
            vec![("keys:read".to_string(), "all".to_string())],
        ));
        let err = validate_custom_roles(&roles).unwrap_err();
        assert!(err.contains("collides with a builtin"), "{err}");
    }

    #[test]
    fn grants_for_role_builtin_first_then_custom() {
        let custom_roles: CustomRoles = vec![(
            "model_manager".to_string(),
            vec![("config:write".to_string(), "all".to_string())],
        )];
        assert!(grants_for_role("member", &custom_roles).is_some());
        let compiled = grants_for_role("model_manager", &custom_roles).unwrap();
        assert_eq!(compiled, grants(&[(Permission::ConfigWrite, Scope::All)]));
        assert!(grants_for_role("ghost", &custom_roles).is_none());
    }

    #[test]
    fn validate_rejects_unenforceable_scope() {
        // `config:write` edits global YAML — there is no per-team slice of it,
        // so `team` would read as a restriction while granting the whole file.
        let err = validate_custom_roles(&custom(&[("config:write", "team")])).unwrap_err();
        assert!(err.contains("not enforceable"), "{err}");
    }

    #[test]
    fn validate_rejects_own_where_only_team_exists() {
        let err = validate_custom_roles(&custom(&[("analytics:read", "own")])).unwrap_err();
        assert!(err.contains("not enforceable"), "{err}");
    }

    #[test]
    fn validate_accepts_supported_narrowing() {
        validate_custom_roles(&custom(&[("keys:read", "own"), ("costs:read", "team")])).unwrap();
    }

    #[test]
    fn validate_rejects_retired_permission() {
        let err = validate_custom_roles(&custom(&[("reports:read", "all")])).unwrap_err();
        assert!(err.contains("which was removed"), "{err}");
    }

    #[test]
    fn builtin_matrix_obeys_the_scope_table() {
        // The static roles must satisfy the same rule custom roles are held to.
        for role in ["admin", "finops", "team_admin", "auditor", "member"] {
            for (permission, scope) in builtin_grants(role).unwrap() {
                assert!(
                    permission_scopes(permission).contains(&scope),
                    "{role}: {}={}",
                    permission.value(),
                    scope.value()
                );
            }
        }
    }

    #[test]
    fn every_permission_declares_its_scopes() {
        // Guard against a new permission being added without deciding this.
        for permission in Permission::ALL {
            assert!(!permission_scopes(permission).is_empty());
        }
    }

    #[test]
    fn permission_values_round_trip() {
        for permission in Permission::ALL {
            assert_eq!(Permission::parse(permission.value()), Some(permission));
        }
        assert_eq!(Permission::parse("keys:read"), Some(Permission::KeysRead));
        assert_eq!(Permission::parse("keys:write:all"), None);
    }

    // --------------------------------------------------------------- //
    // Per-team roles
    // --------------------------------------------------------------- //

    #[test]
    fn base_team_grant_reaches_every_membership() {
        let p = user("team_admin", &["a", "b"]);
        let reach = p.reach(Permission::KeysRead);
        assert!(!reach.everything);
        assert_eq!(reach.teams, BTreeSet::from(["a".into(), "b".into()]));
        assert!(!reach.own);
    }

    #[test]
    fn per_team_role_reaches_only_its_team() {
        // The base role sees nothing here; the override lifts exactly one team.
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("auditor".into()), // no keys:read at all
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&grants(&[(Permission::KeysRead, Scope::Team)])),
            )]
            .into(),
            ..Principal::default()
        };
        let reach = p.reach(Permission::KeysRead);
        assert_eq!(reach.teams, BTreeSet::from(["a".into()]));
        assert!(!reach.own);
        assert!(p.can(Permission::KeysRead)); // merged view: allowed *somewhere*
        assert_eq!(p.scope_for(Permission::KeysRead), Some(Scope::Team));
    }

    #[test]
    fn own_base_plus_team_override_is_a_union() {
        // member everywhere, team_admin in `a`: all of `a`, plus own keys in `b`.
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("member".into()),
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&grants(&[(Permission::KeysRead, Scope::Team)])),
            )]
            .into(),
            ..Principal::default()
        };
        let reach = p.reach(Permission::KeysRead);
        assert_eq!(reach.teams, BTreeSet::from(["a".into()]));
        assert!(reach.own);
        assert!(reach.covers("a", "someone-else")); // whole team
        assert!(reach.covers("b", "u")); // own key elsewhere
        assert!(!reach.covers("b", "someone-else"));
    }

    #[test]
    fn team_role_cannot_widen_past_its_team() {
        // `all` in a per-team role collapses to `team` — a role handed out per
        // team must never reach org-wide.
        let compiled = compile_team_grants(&grants(&[(Permission::CostsRead, Scope::All)]));
        assert_eq!(compiled[&Permission::CostsRead], Scope::Team);
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("member".into()),
            teams: vec!["a".into()],
            team_grants: [("a".to_string(), compiled)].into(),
            ..Principal::default()
        };
        assert!(!p.reach(Permission::CostsRead).everything);
    }

    #[test]
    fn empty_reach_when_grant_resolves_to_nothing() {
        let p = user("team_admin", &[]);
        assert!(p.reach(Permission::KeysRead).empty());
    }

    #[test]
    fn build_principal_compiles_team_roles() {
        // The build path adminauth uses: base role + per-team overrides.
        let team_roles: BTreeMap<String, Option<String>> = BTreeMap::from([
            ("platform".to_string(), Some("team_admin".to_string())),
            ("research".to_string(), None),
        ]);
        let p =
            crate::adminauth::build_principal("alice", "member", &team_roles, &Default::default());
        assert_eq!(
            p.teams,
            vec!["platform".to_string(), "research".to_string()]
        );
        assert_eq!(
            p.reach(Permission::KeysRead).teams,
            BTreeSet::from(["platform".into()])
        );
        assert!(p.reach(Permission::KeysRead).own); // base member grant still applies
    }

    #[test]
    fn a_global_grant_on_a_team_row_reaches_everything() {
        // A per-team custom role carrying `catalog:read: all`: the catalog
        // is gateway-wide, so the reach is everything, not the row's team —
        // and two such users on different teams are level with each other.
        let via = |team: &str, id: &str| Principal {
            kind: PrincipalKind::User,
            user_id: Some(id.into()),
            role: Some("no-such-role".into()),
            teams: vec![team.into()],
            team_grants: [(
                team.to_string(),
                compile_team_grants(&grants(&[(Permission::CatalogRead, Scope::All)])),
            )]
            .into(),
            ..Principal::default()
        };
        let a = via("a", "ua");
        let b = via("b", "ub");
        assert!(a.reach(Permission::CatalogRead).everything);
        assert!(reach_beyond(&b, &a).is_empty());
        assert!(reach_beyond(&a, &b).is_empty());
    }

    #[test]
    fn bare_team_id_keeps_the_base_role() {
        // The old `teams: [platform]` form is unchanged: no override anywhere.
        let team_roles: BTreeMap<String, Option<String>> =
            BTreeMap::from([("platform".to_string(), None)]);
        let p = crate::adminauth::build_principal(
            "alice",
            "team_admin",
            &team_roles,
            &Default::default(),
        );
        assert!(p.team_grants.is_empty());
        assert_eq!(
            p.reach(Permission::KeysRead).teams,
            BTreeSet::from(["platform".into()])
        );
    }

    #[test]
    fn an_empty_or_unknown_team_role_still_replaces_the_base_role() {
        // The grant ceiling counts a named override alone; resolving it must
        // agree, or a role that grants nothing hands the base role back.
        let custom: CustomRoles = vec![("noop".to_string(), Vec::new())];
        let team_roles: BTreeMap<String, Option<String>> = BTreeMap::from([
            ("empty".to_string(), Some("noop".to_string())),
            ("gone".to_string(), Some("deleted-role".to_string())),
            ("plain".to_string(), None),
        ]);
        let p = crate::adminauth::build_principal("alice", "team_admin", &team_roles, &custom);
        for team in ["empty", "gone"] {
            assert!(!p.grants_in_team(team).contains_key(&Permission::KeysWrite));
            assert!(!p.reach(Permission::KeysWrite).teams.contains(team));
            assert!(!p.reach(Permission::UsersWrite).teams.contains(team));
        }
        assert_eq!(
            p.reach(Permission::KeysWrite).teams,
            BTreeSet::from(["plain".into()])
        );
    }

    // --------------------------------------------------------------- //
    // The escalation rules
    // --------------------------------------------------------------- //

    #[test]
    fn global_only_permissions_are_not_team_assignable() {
        for permission in [
            Permission::ConfigWrite,
            Permission::ReloadWrite,
            Permission::TenancyWrite,
            Permission::ProvidersRead,
        ] {
            assert!(!team_assignable(permission), "{}", permission.value());
        }
        // The two documented exceptions: global, read-only, no tenant data.
        assert!(team_assignable(Permission::CatalogRead));
        assert!(team_assignable(Permission::PlaygroundUse));
    }

    #[test]
    fn compile_team_grants_drops_rather_than_collapses() {
        let compiled = compile_team_grants(&builtin_grants("admin").unwrap());
        assert!(!compiled.contains_key(&Permission::ConfigWrite));
        assert!(!compiled.contains_key(&Permission::TenancyWrite));
        assert!(!compiled.contains_key(&Permission::ReloadWrite));
        // What IS team-enforceable survives, narrowed to the team.
        assert_eq!(compiled[&Permission::KeysWrite], Scope::Team);
    }

    #[test]
    fn compile_team_grants_keeps_own_scope_personal() {
        // `own` is about the user, not the team: keeping it lets an explicit
        // per-team `member` grant personal key rights inside a demoted team.
        let compiled = compile_team_grants(&grants(&[
            (Permission::KeysWrite, Scope::Own),
            (Permission::CostsRead, Scope::All),
            (Permission::AuditRead, Scope::Team),
        ]));
        assert_eq!(compiled[&Permission::KeysWrite], Scope::Own);
        // `all` narrows to the team; `team` passes through unchanged.
        assert_eq!(compiled[&Permission::CostsRead], Scope::Team);
        assert_eq!(compiled[&Permission::AuditRead], Scope::Team);
    }

    /// The lifecycle ceiling ignores exactly two grant classes that confer no
    /// authority over another account: personal (`own`) rows and the read-only
    /// globals every built-in role carries. Everything else — a team-wide or
    /// global write grant, or broader read reach — still refuses.
    #[test]
    fn lifecycle_reach_ignores_personal_and_baseline_grants() {
        // A caller granted ONLY global `tenancy:write`: it holds none of the
        // baseline read globals, yet it may administer an ordinary member
        // (whose `own` key grants and `catalog:read`/`playground:use` are not
        // authority over anyone else).
        let tenancy_only = Principal {
            kind: PrincipalKind::User,
            user_id: Some("tenancy-mgr".into()),
            custom_grants: Some(
                [(Permission::TenancyWrite, Scope::All)]
                    .into_iter()
                    .collect(),
            ),
            ..Principal::default()
        };
        let member = Principal {
            user_id: Some("other".into()),
            ..user("member", &["a"])
        };
        assert!(lifecycle_reach_beyond(&member, &tenancy_only).is_empty());
        // The strict credential ceiling still sees those grants, which is why
        // the two functions are not interchangeable.
        assert!(!reach_beyond(&member, &tenancy_only).is_empty());

        // An admin is genuinely out of reach for the same caller.
        let admin = Principal {
            user_id: Some("root".into()),
            ..user("admin", &["a"])
        };
        assert!(!lifecycle_reach_beyond(&admin, &tenancy_only).is_empty());

        // A team lead is out of reach for a team the caller does not lead,
        // and level inside a team it does.
        let lead_a = user("team_admin", &["a"]);
        let lead_b = Principal {
            user_id: Some("lead-b".into()),
            ..user("team_admin", &["b"])
        };
        assert!(!lifecycle_reach_beyond(&lead_b, &lead_a).is_empty());
        // Self passes on identity alone, exactly like the strict ceiling.
        assert!(lifecycle_reach_beyond(&lead_a, &lead_a).is_empty());
    }

    #[test]
    fn reach_beyond_compares_concrete_teams() {
        // A key logs in as its user: what the user reaches, the key holder
        // reaches. The lead of team A mints for a peer of A who is the lead
        // of team B: keys:write over B is beyond the caller.
        let lead_a = user("team_admin", &["a"]);
        let member_a = user("member", &["a"]);
        assert!(reach_beyond(&member_a, &lead_a).is_empty());
        assert!(reach_beyond(&lead_a, &lead_a).is_empty());
        // Self-service: an own-scoped member's own rows are theirs to reach.
        assert!(reach_beyond(&member_a, &member_a).is_empty());
        let member_ab = Principal {
            user_id: Some("other".into()),
            ..user("member", &["a", "b"])
        };
        assert!(reach_beyond(&member_ab, &member_ab).is_empty());
        // …but another member's own rows in a team the caller is not in are
        // not (own-scoped callers never get this far; the rule stays whole).
        assert!(!reach_beyond(&member_ab, &member_a).is_empty());
        let lead_b = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u2".into()),
            role: Some("member".into()),
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "b".to_string(),
                compile_team_grants(&builtin_grants("team_admin").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        let beyond = reach_beyond(&lead_b, &lead_a);
        assert!(
            beyond.contains(&"keys:write in team b".to_string()),
            "{beyond:?}"
        );
        assert!(!beyond.iter().any(|b| b.ends_with("team a")), "{beyond:?}");
        // Whole-gateway grants are beyond any team lead; nothing is beyond
        // an admin.
        let admin = Principal {
            user_id: Some("ops".into()),
            ..user("admin", &["a"])
        };
        let beyond = reach_beyond(&admin, &lead_a);
        assert!(
            beyond.contains(&"config:write:all".to_string()),
            "{beyond:?}"
        );
        assert!(reach_beyond(&lead_b, &admin).is_empty());
        assert!(reach_beyond(&admin, &Principal::master()).is_empty());
    }

    #[test]
    fn validate_team_role_rejects_admin() {
        let err = validate_team_role("admin", &builtin_grants("admin").unwrap()).unwrap_err();
        assert!(err.contains("no endpoint filters by team"), "{err}");
    }

    #[test]
    fn team_admin_stays_assignable_per_team() {
        validate_team_role("team_admin", &builtin_grants("team_admin").unwrap()).unwrap();
    }

    #[test]
    fn own_scoped_roles_are_assignable_per_team() {
        // `member` carries `own` grants (personal key rights) and the
        // two global read-only exceptions — no team-wide authority, so they can
        // ride on a membership and demote a broader base role.
        validate_team_role("member", &builtin_grants("member").unwrap()).unwrap();
    }

    #[test]
    fn permission_scopes_and_team_assignable_agree() {
        // Guard against a new permission being added without deciding this.
        for permission in Permission::ALL {
            if permission_scopes(permission).contains(&Scope::Team) {
                assert!(team_assignable(permission), "{}", permission.value());
            }
        }
    }

    #[test]
    fn escalating_grants_reports_missing_and_narrower() {
        let holder = grants(&[
            (Permission::KeysRead, Scope::Own),
            (Permission::CostsRead, Scope::Team),
        ]);
        let granted = grants(&[
            (Permission::KeysRead, Scope::Team), // holder only has `own` -> escalation
            (Permission::CostsRead, Scope::Team), // equal -> fine
            (Permission::AuditRead, Scope::Team), // not held at all -> escalation
        ]);
        assert_eq!(
            escalating_grants(&granted, &holder),
            vec!["audit:read:team".to_string(), "keys:read:team".to_string()]
        );
    }

    #[test]
    fn grants_in_team_ignores_other_teams() {
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("member".into()),
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&builtin_grants("team_admin").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        assert!(p.grants_in_team("a").contains_key(&Permission::UsersWrite));
        assert!(!p.grants_in_team("b").contains_key(&Permission::UsersWrite));
    }

    #[test]
    fn grants_in_team_ignores_base_team_grants_outside_the_caller_s_teams() {
        // A `team`-scoped base grant applies only where the principal is a
        // member — the rule `reach()` already enforces. Returning it for any
        // team let a caller holding `users:write: all` plus `keys:write: team`
        // manage membership in a team they are not in while appearing to hold
        // `keys:write` there.
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("custom".into()),
            teams: vec!["mine".into()],
            custom_grants: Some(grants(&[
                (Permission::UsersWrite, Scope::All),
                (Permission::KeysWrite, Scope::Team),
            ])),
            ..Principal::default()
        };
        assert_eq!(
            p.grants_in_team("mine")[&Permission::KeysWrite],
            Scope::Team
        );
        assert!(!p
            .grants_in_team("other")
            .contains_key(&Permission::KeysWrite));
        // `all` grants still reach everywhere.
        assert_eq!(
            p.grants_in_team("other")[&Permission::UsersWrite],
            Scope::All
        );
    }

    #[test]
    fn membership_conferred_is_the_override_or_the_base_team_grants() {
        let base = builtin_grants("team_admin").unwrap();
        let conferred = membership_conferred(&base, None);
        // keys:write at `team` is conferred by the membership; catalog:read at
        // `all` already covered every team before joining.
        assert_eq!(conferred[&Permission::KeysWrite], Scope::Team);
        assert!(!conferred.contains_key(&Permission::CatalogRead));
        // An override replaces the base role: a `member` membership confers no
        // team authority at all (its keys grants are `own`, which is personal).
        let member = compile_team_grants(&builtin_grants("member").unwrap());
        assert!(membership_conferred(&base, Some(&member)).is_empty());
        // A team-scoped override grant is exactly what it says.
        let override_ = compile_team_grants(&grants(&[(Permission::CostsRead, Scope::All)]));
        let conferred = membership_conferred(&base, Some(&override_));
        assert_eq!(conferred[&Permission::CostsRead], Scope::Team);
        assert!(!conferred.contains_key(&Permission::KeysWrite));
        // A team-scoped override grant counts even when the base role holds
        // it at `team` already: team authority in *this* team is new.
        let lead = compile_team_grants(&builtin_grants("team_admin").unwrap());
        assert_eq!(
            membership_conferred(&base, Some(&lead))[&Permission::KeysWrite],
            Scope::Team
        );
    }

    #[test]
    fn membership_conferred_counts_personal_and_global_grants_the_base_lacks() {
        // `auditor` holds no keys or playground rights: a per-team `member`
        // hands them personal key rights and the playground — new authority
        // the ceiling must see.
        let base = builtin_grants("auditor").unwrap();
        let member = compile_team_grants(&builtin_grants("member").unwrap());
        let conferred = membership_conferred(&base, Some(&member));
        assert_eq!(conferred[&Permission::KeysWrite], Scope::Own);
        assert_eq!(conferred[&Permission::KeysRead], Scope::Own);
        assert_eq!(conferred[&Permission::PlaygroundUse], Scope::All);
        assert_eq!(conferred[&Permission::CatalogRead], Scope::All);
        // `costs:read: all` on the base covers the override's `own`.
        assert!(!conferred.contains_key(&Permission::CostsRead));
        // A caller holding none of them is refused.
        let caller = grants(&[(Permission::UsersWrite, Scope::Team)]);
        assert!(escalating_grants(&conferred, &caller).contains(&"keys:write:own".to_owned()));
    }

    #[test]
    fn a_per_team_role_replaces_the_base_role_inside_its_team() {
        // `team_admin` everywhere, `member` in `a`: the demotion is real.
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("team_admin".into()),
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&builtin_grants("member").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        // `b` keeps the base role.
        assert_eq!(p.grants_in_team("b")[&Permission::KeysWrite], Scope::Team);
        assert!(p.grants_in_team("b").contains_key(&Permission::UsersWrite));
        assert_eq!(
            p.reach(Permission::KeysWrite).teams,
            BTreeSet::from(["b".into()])
        );
        // `a` is member-only: own keys, no team-wide authority.
        assert_eq!(p.grants_in_team("a")[&Permission::KeysWrite], Scope::Own);
        assert!(!p.grants_in_team("a").contains_key(&Permission::UsersWrite));
        let reach = p.reach(Permission::KeysWrite);
        assert!(!reach.own);
        assert_eq!(reach.own_in, BTreeSet::from(["a".into()]));
        assert!(reach.covers("a", "u"));
        assert!(!reach.covers("a", "someone-else"));
        assert!(!reach.teams.contains("a"));
        assert!(!p.reach(Permission::UsersWrite).teams.contains("a"));
        assert!(!p.reach(Permission::KeysRead).teams.contains("a"));
    }

    #[test]
    fn grants_drop_base_team_grants_overridden_everywhere() {
        // `team_admin` demoted to `member` in its only team: the merged view
        // must not still claim users:write / keys:write at `team`.
        let demoted = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("team_admin".into()),
            teams: vec!["a".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&builtin_grants("member").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        assert!(!demoted.can(Permission::UsersWrite));
        assert_eq!(demoted.scope_for(Permission::KeysWrite), Some(Scope::Own));
        assert!(demoted.can(Permission::CatalogRead));
        // Still a team admin in one un-overridden team: the base grant stays.
        let partly = Principal {
            teams: vec!["a".into(), "b".into()],
            ..demoted
        };
        assert_eq!(partly.scope_for(Permission::UsersWrite), Some(Scope::Team));
    }

    #[test]
    fn a_per_team_own_grant_stays_inside_its_team() {
        // Base `auditor` grants no keys:write; `member` in `a` grants it at
        // `own`. That is self-service in `a` — not in `b`, whose role (the
        // base auditor) never granted it.
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("auditor".into()),
            teams: vec!["a".into(), "b".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&builtin_grants("member").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        let reach = p.reach(Permission::KeysWrite);
        assert!(!reach.own);
        assert!(reach.own_covers_team("a"));
        assert!(!reach.own_covers_team("b"));
        assert!(reach.covers("a", "u"));
        assert!(!reach.covers("b", "u"));
        assert!(!reach.empty());
    }

    #[test]
    fn a_per_team_role_cannot_strip_global_grants() {
        // Base `admin`: every grant is `all`-scoped, so a per-team `member`
        // assignment changes nothing outside the team (and no team-scoped grant
        // of the base role exists to replace).
        let p = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            role: Some("admin".into()),
            teams: vec!["a".into()],
            team_grants: [(
                "a".to_string(),
                compile_team_grants(&builtin_grants("member").unwrap()),
            )]
            .into(),
            ..Principal::default()
        };
        assert_eq!(p.grants_in_team("a")[&Permission::ConfigWrite], Scope::All);
        assert!(p.reach(Permission::ConfigWrite).everything);
        assert!(p.reach(Permission::KeysWrite).everything);
    }

    #[test]
    fn validate_team_role_assignments_prefixes_the_location() {
        let custom_roles = CustomRoles::new();
        let assignments = vec![(
            "membership of user u in team a".to_string(),
            "admin".to_string(),
        )];
        let err = validate_team_role_assignments(&assignments, &custom_roles).unwrap_err();
        assert!(err.starts_with("membership of user u in team a:"), "{err}");
    }
}
