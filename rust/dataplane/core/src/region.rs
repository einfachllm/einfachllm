//! Where a provider, an MCP server, an A2A agent or a SaaS guardrail step
//! processes data, and which of those places a caller may reach.
//!
//! A region is a continent, or `local` for the operator's own servers. The
//! deployment opens every openable region by default (`settings.open_regions`,
//! all seven unless narrowed); an organization either follows that default
//! or carries its own list (`organizations.allowed_regions`). Nothing else
//! widens or narrows it: the region rule reads the authenticated principal's
//! organization and the live settings only.
//!
//! `unassigned` is what a pre-continent `other` region became: a place nobody
//! has named yet. It is never openable, so such a target stays unreachable
//! until an admin picks its continent.

/// Every region a target may declare, in display order.
pub const REGIONS: &[&str] = &[
    "local",
    "eu",
    "north_america",
    "south_america",
    "asia",
    "oceania",
    "africa",
    "unassigned",
];

/// The regions an organization or the deployment can open: every region but
/// `unassigned`.
pub const OPENABLE: &[&str] = &[
    "local",
    "eu",
    "north_america",
    "south_america",
    "asia",
    "oceania",
    "africa",
];

/// The deployment's default when `settings.open_regions` is not set: every
/// openable region (`local` and all six continents), so deployments anywhere
/// in the world work out of the box. Operators can narrow `governance.open_regions`
/// or an organization's `allowed_regions` when data residency requires it.
pub const DEFAULT_OPEN: &[&str] = OPENABLE;

/// The pre-continent spelling of a non-EU region. Accepted on input and
/// read as `unassigned`, so an upgraded deployment keeps loading.
pub const LEGACY_OTHER: &str = "other";

/// Map a stored or submitted region onto the current set: the legacy
/// `other` becomes `unassigned`; anything else is returned unchanged.
pub fn normalize(region: &str) -> &str {
    if region == LEGACY_OTHER {
        "unassigned"
    } else {
        region
    }
}

/// A set of openable regions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegionSet(u8);

impl RegionSet {
    pub const EMPTY: RegionSet = RegionSet(0);

    pub fn all() -> RegionSet {
        RegionSet((1u8 << OPENABLE.len()) - 1)
    }

    fn bit(region: &str) -> Option<u8> {
        OPENABLE.iter().position(|r| *r == region).map(|i| 1u8 << i)
    }

    /// The set of the given names; `None` if any is not an openable region.
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Option<RegionSet> {
        let mut bits = 0;
        for name in names {
            bits |= Self::bit(name.as_ref())?;
        }
        Some(RegionSet(bits))
    }

    pub fn contains(self, region: &str) -> bool {
        Self::bit(region).is_some_and(|b| self.0 & b != 0)
    }

    pub fn intersect(self, other: RegionSet) -> RegionSet {
        RegionSet(self.0 & other.0)
    }

    pub fn union(self, other: RegionSet) -> RegionSet {
        RegionSet(self.0 | other.0)
    }

    /// The names in this set, in display order.
    pub fn names(self) -> Vec<&'static str> {
        OPENABLE
            .iter()
            .filter(|r| self.contains(r))
            .copied()
            .collect()
    }
}

/// A caller's region ceiling: its organization's own list, or the
/// deployment default when the organization follows it. Narrowing two
/// ceilings (an agent chain) intersects them, and a ceiling that followed
/// the default at any hop keeps following it, so a later change of the
/// default still binds the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegionCeiling {
    set: RegionSet,
    follows_default: bool,
}

impl RegionCeiling {
    /// The deployment default, whatever it is when a request is checked.
    pub const DEFAULT: RegionCeiling = RegionCeiling {
        set: RegionSet((1u8 << 7) - 1),
        follows_default: true,
    };

    /// Nothing open: the fail-closed ceiling for an unreadable list.
    pub const CLOSED: RegionCeiling = RegionCeiling {
        set: RegionSet::EMPTY,
        follows_default: false,
    };

    /// An organization's own list.
    pub fn own(set: RegionSet) -> RegionCeiling {
        RegionCeiling {
            set,
            follows_default: false,
        }
    }

    /// Read an organization's `allowed_regions` column: NULL (or no
    /// organization) follows the default; a JSON list of openable regions is
    /// the organization's own; anything else fails closed.
    pub fn from_column(text: Option<&str>) -> RegionCeiling {
        let Some(text) = text else {
            return RegionCeiling::DEFAULT;
        };
        match serde_json::from_str::<Vec<String>>(text) {
            Ok(names) => RegionSet::parse(&names)
                .map(RegionCeiling::own)
                .unwrap_or(RegionCeiling::CLOSED),
            Err(_) => RegionCeiling::CLOSED,
        }
    }

    pub fn narrow(self, other: RegionCeiling) -> RegionCeiling {
        RegionCeiling {
            set: self.set.intersect(other.set),
            follows_default: self.follows_default || other.follows_default,
        }
    }

    /// The regions open under this ceiling, given the deployment default.
    pub fn effective(self, default: RegionSet) -> RegionSet {
        if self.follows_default {
            self.set.intersect(default)
        } else {
            self.set
        }
    }

    /// Whether a target in `region` is reachable under this ceiling.
    /// `unassigned`, and any name that is no openable region, never is.
    pub fn allows(self, default: RegionSet, region: &str) -> bool {
        self.effective(default).contains(normalize(region))
    }

    /// Whether this ceiling follows the deployment default.
    pub fn follows_default(self) -> bool {
        self.follows_default
    }

    /// An organization's `allowed_regions` as the admin API shows it: `null`
    /// when it follows the default, else its own list in display order (an
    /// unreadable column shows as the empty list it is enforced as).
    pub fn column_json(text: Option<&str>) -> serde_json::Value {
        let ceiling = RegionCeiling::from_column(text);
        if ceiling.follows_default {
            serde_json::Value::Null
        } else {
            serde_json::json!(ceiling.set.names())
        }
    }
}

/// The `allowed_regions` column for an organization's own list: the regions
/// deduplicated, in display order, as a JSON array. `Err` names the first
/// entry that is no openable region (`unassigned` included: nothing opens it).
pub fn column_value<S: AsRef<str>>(names: &[S]) -> Result<String, String> {
    for name in names {
        if !OPENABLE.contains(&name.as_ref()) {
            return Err(name.as_ref().to_owned());
        }
    }
    let set = RegionSet::parse(names).unwrap_or(RegionSet::EMPTY);
    Ok(serde_json::json!(set.names()).to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_org_list_is_stored_canonical_and_shown_back() {
        assert_eq!(
            column_value(&["eu", "local", "eu"]).unwrap(),
            r#"["local","eu"]"#
        );
        assert_eq!(column_value::<&str>(&[]).unwrap(), "[]");
        assert_eq!(column_value(&["unassigned"]).unwrap_err(), "unassigned");
        assert_eq!(column_value(&["mars"]).unwrap_err(), "mars");
        assert_eq!(RegionCeiling::column_json(None), serde_json::Value::Null);
        assert_eq!(
            RegionCeiling::column_json(Some(r#"["asia","eu"]"#)),
            serde_json::json!(["eu", "asia"])
        );
        assert_eq!(
            RegionCeiling::column_json(Some("garbage")),
            serde_json::json!([])
        );
    }

    use super::*;

    fn set(names: &[&str]) -> RegionSet {
        RegionSet::parse(names).expect("openable")
    }

    #[test]
    fn unassigned_and_legacy_other_are_never_open() {
        let everything = RegionCeiling::own(RegionSet::all());
        assert!(!everything.allows(RegionSet::all(), "unassigned"));
        assert!(!everything.allows(RegionSet::all(), "other"));
        assert!(RegionSet::parse(&["unassigned"]).is_none());
        assert_eq!(normalize("other"), "unassigned");
    }

    #[test]
    fn the_default_ceiling_follows_the_live_default() {
        assert_eq!(DEFAULT_OPEN, OPENABLE);
        let default = set(DEFAULT_OPEN);
        assert!(RegionCeiling::DEFAULT.allows(default, "eu"));
        assert!(RegionCeiling::DEFAULT.allows(default, "asia"));
        assert!(RegionCeiling::DEFAULT.allows(default, "north_america"));
        let eu_only = set(&["local", "eu"]);
        assert!(RegionCeiling::DEFAULT.allows(eu_only, "eu"));
        assert!(!RegionCeiling::DEFAULT.allows(eu_only, "north_america"));
    }

    #[test]
    fn an_own_list_ignores_the_default() {
        let own = RegionCeiling::own(set(&["north_america"]));
        assert!(own.allows(set(&["local", "eu"]), "north_america"));
        assert!(!own.allows(set(&["local", "eu"]), "eu"));
    }

    #[test]
    fn narrowing_intersects_and_keeps_following_the_default() {
        let own = RegionCeiling::own(set(&["eu", "asia"]));
        let narrowed = own.narrow(RegionCeiling::DEFAULT);
        assert!(narrowed.allows(set(&["local", "eu"]), "eu"));
        assert!(!narrowed.allows(set(&["local", "eu"]), "asia"));
        assert!(narrowed.allows(set(&["eu", "asia"]), "asia"));
    }

    #[test]
    fn an_unreadable_column_fails_closed() {
        assert_eq!(RegionCeiling::from_column(None), RegionCeiling::DEFAULT);
        assert_eq!(
            RegionCeiling::from_column(Some("not json")),
            RegionCeiling::CLOSED
        );
        assert_eq!(
            RegionCeiling::from_column(Some(r#"["eu","mars"]"#)),
            RegionCeiling::CLOSED
        );
        assert_eq!(
            RegionCeiling::from_column(Some(r#"["eu","local"]"#)),
            RegionCeiling::own(set(&["local", "eu"]))
        );
    }
}
