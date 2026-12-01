//! Reference validation for DB-authored tenancy against config-owned names.
//! ``tenancy_config_warnings`` never fails
//! a reload (dangling references degrade, they do not deadlock the YAML edit
//! against a DB row).

use super::schema::{Config, UNLIMITED_POLICY};

/// `name` must be a defined limit policy (or the reserved opt-out).
pub fn validate_limit_policy(config: &Config, name: Option<&str>) -> Result<(), String> {
    match name {
        None | Some(UNLIMITED_POLICY) => Ok(()),
        Some(name) => {
            if config.settings.limit_policy_names.iter().any(|n| n == name) {
                Ok(())
            } else {
                Err(format!(
                    "unknown limit_policy {}: no limit policy of that name exists",
                    crate::textfmt::quote(name)
                ))
            }
        }
    }
}

/// `name` must be a defined guardrail policy.
pub fn validate_guardrail_policy(config: &Config, name: Option<&str>) -> Result<(), String> {
    match name {
        None => Ok(()),
        Some(name) => {
            if config
                .settings
                .guardrail_policy_names
                .iter()
                .any(|n| n == name)
            {
                Ok(())
            } else {
                Err(format!(
                    "unknown guardrail_policy {}: not defined in settings.guardrail_policies",
                    crate::textfmt::quote(name)
                ))
            }
        }
    }
}

/// Every entry must be a known access group, model name, or alias name.
pub fn validate_allowed_models(config: &Config, entries: &[String]) -> Result<(), String> {
    let known: std::collections::HashSet<&str> = config
        .models
        .models
        .iter()
        .flat_map(|m| {
            m.access_groups
                .iter()
                .map(|g| g.as_str())
                .chain(std::iter::once(m.name.as_str()))
        })
        .chain(config.models.aliases.iter().map(|a| a.name.as_str()))
        .collect();
    let mut unknown: Vec<String> = entries
        .iter()
        .filter(|e| !known.contains(e.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        unknown.dedup();
        let rendered: Vec<String> = unknown.iter().map(|u| crate::textfmt::quote(u)).collect();
        return Err(format!(
            "unknown allowed_models entries {}: each must be an access group, model name, or alias name",
            rendered.join(", ")
        ));
    }
    Ok(())
}

/// A role must be a builtin or defined in settings.custom_roles.
pub fn validate_role(config: &Config, role: &str) -> Result<(), String> {
    let builtin = super::schema::ROLE_VALUES;
    if builtin.contains(&role)
        || config
            .settings
            .custom_roles
            .iter()
            .any(|(name, _)| name == role)
    {
        Ok(())
    } else {
        Err(format!(
            "unknown role {}: not a builtin role and not in settings.custom_roles",
            crate::textfmt::quote(role)
        ))
    }
}

/// One team's reference-checkable fields, as the reload summary reads them
/// from the DB.
pub struct TeamRefs<'a> {
    pub team_id: &'a str,
    pub limit_policy: Option<&'a str>,
    pub member_limit_policy: Option<&'a str>,
    pub guardrail_policy: Option<&'a str>,
    pub allowed_models: &'a [String],
}

/// Dangling-reference warnings for the reload summary; never fails.
pub fn tenancy_config_warnings(config: &Config, teams: &[TeamRefs<'_>]) -> Vec<String> {
    let mut warnings = Vec::new();
    for team in teams {
        for result in [
            validate_limit_policy(config, team.limit_policy),
            validate_limit_policy(config, team.member_limit_policy),
            validate_guardrail_policy(config, team.guardrail_policy),
            validate_allowed_models(config, team.allowed_models),
        ] {
            if let Err(message) = result {
                warnings.push(format!(
                    "team {}: {}",
                    crate::textfmt::quote(team.team_id),
                    message
                ));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::yaml;

    fn config_with(yaml_text: &str) -> Config {
        crate::config::loader::load_from_parts(
            &yaml::parse("providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n").unwrap(),
            &yaml::parse("models:\n  - name: m\n    provider: p\n    upstream_model: u\n").unwrap(),
            None,
            &yaml::parse(yaml_text).unwrap(),
            &yaml::parse("{}").unwrap(),
            &yaml::parse("{}").unwrap(),
        )
        .expect("config")
    }

    #[test]
    fn limit_policy_refs() {
        let config = config_with("limit_policies:\n  std:\n    rpm: 1\n");
        assert!(validate_limit_policy(&config, None).is_ok());
        assert!(validate_limit_policy(&config, Some("unlimited")).is_ok());
        assert!(validate_limit_policy(&config, Some("std")).is_ok());
        assert_eq!(
            validate_limit_policy(&config, Some("ghost")).unwrap_err(),
            "unknown limit_policy 'ghost': no limit policy of that name exists"
        );
    }

    #[test]
    fn role_refs() {
        let config = config_with("{}");
        assert!(validate_role(&config, "admin").is_ok());
        assert_eq!(
            validate_role(&config, "wizard").unwrap_err(),
            "unknown role 'wizard': not a builtin role and not in settings.custom_roles"
        );
    }

    #[test]
    fn allowed_models() {
        let config = config_with("{}");
        assert!(validate_allowed_models(&config, &["m".to_string()]).is_ok());
        let err = validate_allowed_models(&config, &["nope".to_string(), "m".to_string()]);
        assert_eq!(
            err.unwrap_err(),
            "unknown allowed_models entries 'nope': each must be an access group, model name, or alias name"
        );
    }

    #[test]
    fn warnings_name_the_team() {
        let config = config_with("{}");
        let teams = vec![TeamRefs {
            team_id: "t",
            limit_policy: Some("ghost"),
            member_limit_policy: None,
            guardrail_policy: None,
            allowed_models: &[],
        }];
        assert_eq!(
            tenancy_config_warnings(&config, &teams),
            vec!["team 't': unknown limit_policy 'ghost': no limit policy of that name exists"]
        );
    }
}
