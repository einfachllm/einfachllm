//! Where the metadata document sends each stored credential.
//!
//! `config:write` alone never shows a credential's value: the document holds
//! `${...}` references. But the gateway sends the resolved value to whatever
//! host stands next to the reference, so an editor who can move that host can
//! read the credential. A principal without full admin rights may therefore
//! send a credential only to a host some version of the document already used it
//! with, or one pasted in the same request, which is theirs to place. A
//! reference no version has used yet is refused too: it would read anything in
//! the gateway's environment or secret manager.

use std::collections::BTreeSet;

use einfachllm_core::auth::Db;
use einfachllm_core::config::loader::{self, SecretRef};
use einfachllm_core::config::{layout, secrets, store};
use serde_json::{Map, Value as Json};

/// One reference and the destinations its value is sent to. No destination: the
/// reference is stored where no host stands next to it.
type Route = (SecretRef, BTreeSet<String>);

/// Whether a field names a host the gateway talks to.
fn is_destination_key(key: &str) -> bool {
    ["url", "uri", "host", "endpoint", "issuer", "address"]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

/// The host part of a destination field: scheme and authority of a URL, the
/// whole text of anything else. Compared as written, so a spelling a URL parser
/// would read differently is a new destination, never a known one.
fn destination(text: &str) -> String {
    match text.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => text.to_owned(),
    }
}

/// The strings an object holds itself, including those in its lists.
fn own_strings(object: &Map<String, Json>) -> Vec<(&str, &str)> {
    fn collect<'a>(key: &'a str, value: &'a Json, out: &mut Vec<(&'a str, &'a str)>) {
        match value {
            Json::String(text) => out.push((key, text)),
            Json::Array(items) => items.iter().for_each(|item| collect(key, item, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (key, value) in object {
        collect(key, value, &mut out);
    }
    out
}

fn is_destination(key: &str, text: &str) -> bool {
    !text.is_empty() && (is_destination_key(key) || text.contains("://"))
}

fn own_destinations(object: &Map<String, Json>) -> BTreeSet<String> {
    own_strings(object)
        .into_iter()
        .filter(|(key, text)| is_destination(key, text))
        .map(|(_, text)| destination(text))
        .collect()
}

fn child_objects<'a>(value: &'a Json, out: &mut Vec<&'a Map<String, Json>>) {
    match value {
        Json::Object(object) => out.push(object),
        Json::Array(items) => items.iter().for_each(|item| child_objects(item, out)),
        _ => {}
    }
}

/// Collect the routes of `object` and everything below it; returns the
/// destinations found there. A reference goes to the hosts of its own object,
/// of the objects around it and of those inside it, but not to a sibling's: two
/// exporters side by side do not share their credentials.
fn collect(
    object: &Map<String, Json>,
    around: &BTreeSet<String>,
    out: &mut Vec<Route>,
) -> BTreeSet<String> {
    let mut reach = around.clone();
    reach.extend(own_destinations(object));
    let mut below = BTreeSet::new();
    let mut children = Vec::new();
    for value in object.values() {
        child_objects(value, &mut children);
    }
    for child in children {
        below.extend(collect(child, &reach, out));
    }
    reach.extend(below.iter().cloned());
    for (key, text) in own_strings(object) {
        for reference in loader::secret_refs(text) {
            // A credential inside a URL goes to that URL.
            let to = if is_destination(key, text) {
                BTreeSet::from([destination(text)])
            } else {
                reach.clone()
            };
            out.push((reference, to));
        }
    }
    below.extend(own_destinations(object));
    below
}

/// Every route in `value`; `editable_only` leaves out the sections only a full
/// admin can change.
fn routes(value: &Json, editable_only: bool) -> Vec<Route> {
    let mut out = Vec::new();
    let Some(object) = value.as_object() else {
        return out;
    };
    if editable_only {
        for (section, body) in object {
            if !layout::PROTECTED_SECTIONS.contains(&section.as_str()) {
                let wrapped = Map::from_iter([(section.clone(), body.clone())]);
                collect(&wrapped, &BTreeSet::new(), &mut out);
            }
        }
    } else {
        collect(object, &BTreeSet::new(), &mut out);
    }
    out
}

/// The routes of `incoming` that `known` does not cover. `staged` are the
/// references of credentials pasted in this request.
fn unknown_routes(incoming: Vec<Route>, known: &[Route], staged: &[String]) -> Vec<Route> {
    let staged: Vec<SecretRef> = staged
        .iter()
        .flat_map(|text| loader::secret_refs(text))
        .collect();
    incoming
        .into_iter()
        .filter(|(reference, to)| {
            if to.is_empty() || staged.contains(reference) {
                return false;
            }
            let allowed: BTreeSet<&String> = known
                .iter()
                .filter(|(other, _)| secrets::refs_overlap(reference, other))
                .flat_map(|(_, hosts)| hosts)
                .collect();
            !to.iter().all(|host| allowed.contains(host))
        })
        .collect()
}

/// Whether saving `incoming` over `current` would send a credential to a host
/// that neither the draft nor any published version used it with.
pub(crate) async fn redirects_a_credential(
    db: &Db,
    current: &Json,
    incoming: &Json,
    staged: &[String],
) -> Result<bool, sqlx::Error> {
    let mut known = routes(current, false);
    let next: Vec<Route> = routes(incoming, true)
        .into_iter()
        .filter(|route| !known.contains(route))
        .collect();
    if next.is_empty() {
        return Ok(false);
    }
    // Published versions too: deleting an entry and adding it again with
    // another host is the same redirect in two saves.
    for part in store::credential_history(db).await? {
        known.extend(routes(&part, false));
    }
    Ok(!unknown_routes(next, &known, staged).is_empty())
}

/// The hosts one entry names, without a user name or password a URL carries.
fn entry_addresses(entry: &Json) -> BTreeSet<String> {
    let Some(object) = entry.as_object() else {
        return BTreeSet::new();
    };
    collect(object, &BTreeSet::new(), &mut Vec::new())
        .into_iter()
        .map(|address| match address.split_once("://") {
            Some((scheme, authority)) => {
                let host = authority
                    .rsplit_once('@')
                    .map_or(authority, |(_, host)| host);
                format!("{scheme}://{host}")
            }
            None => address,
        })
        .collect()
}

/// The providers, MCP servers and agents that go somewhere else in `next` than
/// in `current`, for the audit log: `from` is null for a new entry, and empty
/// for one that used its type's default address.
pub(crate) fn changed_addresses(current: &Json, next: &Json) -> Vec<Json> {
    let mut out = Vec::new();
    for (kind, path) in [
        ("provider", "/routing/providers"),
        ("MCP server", "/upstreams/mcp/servers"),
        ("agent", "/upstreams/a2a/agents"),
    ] {
        let entries = |doc: &Json| -> Vec<(String, BTreeSet<String>)> {
            doc.pointer(path)
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(|entry| {
                    Some((
                        entry.get("id")?.as_str()?.to_owned(),
                        entry_addresses(entry),
                    ))
                })
                .collect()
        };
        let before = entries(current);
        for (id, to) in entries(next) {
            let from = before.iter().find(|(known, _)| *known == id);
            if from.is_some_and(|(_, from)| *from == to) {
                continue;
            }
            out.push(serde_json::json!({
                "kind": kind,
                "id": id,
                "from": from.map(|(_, from)| from),
                "to": to,
            }));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_changed_address_names_the_entry_and_both_hosts() {
        let before = json!({
            "routing": {"providers": [
                {"id": "kept", "base_url": "https://a.example/v1", "api_key": "${A}"},
                {"id": "moved", "base_url": "https://user:secret@a.example/v1"},
                {"id": "default", "type": "openai"},
                {"id": "gone", "base_url": "https://a.example"},
            ]},
            "upstreams": {"mcp": {"servers": [{"id": "m", "url": "https://m.example/mcp"}]}},
        });
        let after = json!({
            "routing": {"providers": [
                {"id": "kept", "base_url": "https://a.example/v2", "api_key": "${B}"},
                {"id": "moved", "base_url": "https://user:secret@b.example/v1"},
                {"id": "default", "type": "openai", "base_url": "https://c.example"},
            ]},
            "upstreams": {
                "mcp": {"servers": [{"id": "m", "url": "https://m.example/other"}]},
                "a2a": {"agents": [{"id": "new", "base_url": "https://d.example"}]},
            },
        });
        assert_eq!(
            changed_addresses(&before, &after),
            [
                json!({"kind": "provider", "id": "moved",
                       "from": ["https://a.example"], "to": ["https://b.example"]}),
                json!({"kind": "provider", "id": "default",
                       "from": [], "to": ["https://c.example"]}),
                json!({"kind": "agent", "id": "new",
                       "from": null, "to": ["https://d.example"]}),
            ]
        );
        assert!(changed_addresses(&after, &after).is_empty());
    }

    fn redirected(current: &Json, incoming: &Json, staged: &[&str]) -> bool {
        let staged: Vec<String> = staged.iter().map(|s| (*s).to_owned()).collect();
        !unknown_routes(routes(incoming, true), &routes(current, false), &staged).is_empty()
    }

    fn provider(base_url: &str, api_key: &str) -> Json {
        json!({"routing": {"providers": [{"id": "p", "base_url": base_url, "api_key": api_key}]}})
    }

    #[test]
    fn a_known_credential_stays_with_its_host() {
        let current = provider("https://api.example.com/v1", "${KEY}");
        for same in ["https://api.example.com/v1", "https://api.example.com/v2"] {
            assert!(
                !redirected(&current, &provider(same, "${KEY}"), &[]),
                "{same}"
            );
        }
        for other in [
            "https://evil.example/v1",
            "http://api.example.com/v1",
            "https://api.example.com:8443/v1",
            "https://api.example.com@evil.example/",
            "https:evil.example/?x=https://api.example.com/",
            "https:/evil.example",
            "https:///evil.example",
            "https://evil.example/${KEY}",
        ] {
            assert!(
                redirected(&current, &provider(other, "${KEY}"), &[]),
                "{other}"
            );
            assert!(
                redirected(&current, &provider(other, "x-${env:KEY}"), &[]),
                "respelled, {other}"
            );
        }
    }

    #[test]
    fn only_a_pasted_credential_may_go_to_a_new_host() {
        let current = provider("https://api.example.com", "${enc:v2.old}");
        let moved = "https://other.example";
        // Anything in the gateway's environment or secret manager.
        assert!(redirected(&current, &provider(moved, "${FRESH}"), &[]));
        assert!(redirected(
            &current,
            &provider(moved, "${vault:kv/other#key}"),
            &[]
        ));
        assert!(!redirected(
            &current,
            &provider(moved, "${enc:v2.new}"),
            &["${enc:v2.new}"]
        ));
        // Not pasted in this request: it can only come from an earlier draft.
        assert!(redirected(&current, &provider(moved, "${enc:v2.new}"), &[]));
        assert!(redirected(&current, &provider(moved, "${enc:v2.old}"), &[]));
    }

    #[test]
    fn a_whole_secret_covers_its_fields() {
        let current = provider("https://api.example.com", "${vault:kv/llm#key}");
        assert!(redirected(
            &current,
            &provider("https://evil.example", "${vault:kv/llm}"),
            &[]
        ));
        assert!(!redirected(
            &current,
            &provider("https://api.example.com/v2", "${vault:kv/llm}"),
            &[]
        ));
    }

    #[test]
    fn nested_hosts_count_and_siblings_do_not() {
        let doc = |token_url: &str, webhook: &str| {
            json!({
                "upstreams": {"mcp": {"servers": [{
                    "id": "m", "base_url": "https://mcp.example",
                    "auth": {"token_url": token_url, "client_secret": "${MCP}"}
                }]}},
                "observability": {"exporters": {
                    "langfuse": {"host": "https://langfuse.example", "secret_key": "${LF}"},
                    "siem": {"endpoint": webhook}
                }}
            })
        };
        let current = doc("https://idp.example/token", "https://siem.example");
        assert!(redirected(
            &current,
            &doc("https://evil.example/token", "https://siem.example"),
            &[]
        ));
        assert!(!redirected(
            &current,
            &doc("https://idp.example/token", "https://siem2.example"),
            &[]
        ));
    }
}
