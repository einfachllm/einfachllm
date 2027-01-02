//! Where the metadata document sends each stored credential.
//!
//! `config:write` alone never shows a credential's value: the document holds
//! `${...}` references. But the gateway sends the resolved value to whatever
//! host stands next to the reference, so an editor who can move that host can
//! read the credential. Every principal, the master key included, may therefore
//! send a credential only to a host it was already used with, or one pasted in
//! the same request, which is theirs to place. A reference to the environment or
//! a secret manager that no version has used yet is for full admins only: it
//! would read anything the gateway can.
//!
//! The sign-ins an MCP server holds are stored outside the document. Publishing
//! a move deletes them (`store::publish_in`), and only a full admin may make it.

use std::collections::BTreeSet;

use einfachllm_core::auth::Db;
use einfachllm_core::config::loader::{self, SecretRef};
use einfachllm_core::config::store::{self, destination};
use einfachllm_core::config::{layout, secrets};
use serde_json::{Map, Value as Json};

/// One reference and the destinations its value is sent to. No destination: the
/// reference is stored where no host stands next to it.
type Route = (SecretRef, BTreeSet<String>);

/// Who is saving, which decides how strictly a host counts as new.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Editor {
    /// The master key or a full admin.
    Full,
    /// `config:write` without every permission.
    Limited,
}

/// Whether a field names a host the gateway talks to.
fn is_destination_key(key: &str) -> bool {
    ["url", "uri", "host", "endpoint", "issuer", "address"]
        .iter()
        .any(|suffix| key.ends_with(suffix))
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

fn is_destination(key: &str, text: &str, editor: Editor) -> bool {
    // The browser is sent to `redirect_url`, never a credential: a full admin
    // may give the gateway a new public address.
    if text.is_empty() || (editor == Editor::Full && key == "redirect_url") {
        return false;
    }
    is_destination_key(key) || text.contains("://")
}

/// Whether `value` is an MCP server's `auth` whose client secret goes to its
/// own URLs only. The tokens it obtains are stored, and a move deletes them;
/// a `client_credentials` token is minted anew and does follow `base_url`.
fn signs_users_in(key: &str, value: &Json) -> bool {
    key == "auth" && value.get("flow").and_then(Json::as_str) == Some("authorization_code")
}

fn own_destinations(object: &Map<String, Json>, editor: Editor) -> BTreeSet<String> {
    own_strings(object)
        .into_iter()
        .filter(|(key, text)| is_destination(key, text, editor))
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
    editor: Editor,
    out: &mut Vec<Route>,
) -> BTreeSet<String> {
    let mut reach = around.clone();
    reach.extend(own_destinations(object, editor));
    let mut below = BTreeSet::new();
    let nowhere = BTreeSet::new();
    for (key, value) in object {
        let around = if editor == Editor::Full && signs_users_in(key, value) {
            &nowhere
        } else {
            &reach
        };
        let mut children = Vec::new();
        child_objects(value, &mut children);
        for child in children {
            below.extend(collect(child, around, editor, out));
        }
    }
    reach.extend(below.iter().cloned());
    for (key, text) in own_strings(object) {
        for reference in loader::secret_refs(text) {
            // A credential inside a URL goes to that URL.
            let to = if is_destination(key, text, editor) {
                BTreeSet::from([destination(text)])
            } else {
                reach.clone()
            };
            out.push((reference, to));
        }
    }
    below.extend(own_destinations(object, editor));
    below
}

/// Every route in `value`; `editable_only` leaves out the sections only a full
/// admin can change.
fn routes(value: &Json, editable_only: bool, editor: Editor) -> Vec<Route> {
    let mut out = Vec::new();
    let Some(object) = value.as_object() else {
        return out;
    };
    if editable_only {
        for (section, body) in object {
            if !layout::PROTECTED_SECTIONS.contains(&section.as_str()) {
                let wrapped = Map::from_iter([(section.clone(), body.clone())]);
                collect(&wrapped, &BTreeSet::new(), editor, &mut out);
            }
        }
    } else {
        collect(object, &BTreeSet::new(), editor, &mut out);
    }
    out
}

/// Whether the gateway itself stores the credential, which means somebody
/// pasted it. It has a host from that moment, before any publish.
fn is_pasted((scheme, _, _): &SecretRef) -> bool {
    ["enc", "local"]
        .iter()
        .any(|own| scheme.eq_ignore_ascii_case(own))
}

/// The routes of `incoming` that `known` does not cover. `staged` are the
/// references of credentials pasted in this request.
fn unknown_routes(
    incoming: Vec<Route>,
    known: &[Route],
    staged: &[String],
    editor: Editor,
) -> Vec<Route> {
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
            let mut used = known
                .iter()
                .filter(|(other, _)| secrets::refs_overlap(reference, other))
                .peekable();
            if editor == Editor::Full && used.peek().is_none() && !is_pasted(reference) {
                return false;
            }
            let allowed: BTreeSet<&String> = used.flat_map(|(_, hosts)| hosts).collect();
            !to.iter().all(|host| allowed.contains(host))
        })
        .collect()
}

/// Whether `incoming` moves an MCP server that uses stored sign-ins to hosts
/// neither the draft nor the published version has for it.
fn moves_sign_ins(stored: &store::Stored, incoming: &Json) -> bool {
    let known = [&stored.draft, &stored.active].map(store::sign_in_hosts);
    store::sign_in_hosts(incoming).iter().any(|(id, hosts)| {
        let mut before = known
            .iter()
            .filter_map(|servers| servers.get(id))
            .peekable();
        before.peek().is_some() && !before.any(|known| known == hosts)
    })
}

/// Whether saving `incoming` would send a credential to a host it was not used
/// with. The published versions say where that is, and the draft too for a
/// pasted credential and for anyone but a full admin. A full admin may still
/// correct the host of an external reference nothing was published with.
pub(crate) async fn redirects_a_credential(
    db: &Db,
    stored: &store::Stored,
    incoming: &Json,
    staged: &[String],
    editor: Editor,
) -> Result<bool, sqlx::Error> {
    let limited = editor == Editor::Limited;
    if limited && moves_sign_ins(stored, incoming) {
        return Ok(true);
    }
    let current = routes(&stored.draft, false, editor);
    let next: Vec<Route> = routes(incoming, limited, editor)
        .into_iter()
        .filter(|route| !current.contains(route))
        .collect();
    if next.is_empty() {
        return Ok(false);
    }
    // Every published version: deleting an entry and adding it again with
    // another host is the same redirect in two saves.
    let mut known = current;
    known.retain(|(reference, _)| limited || is_pasted(reference));
    for part in store::credential_history(db, limited).await? {
        known.extend(routes(&part, false, editor));
    }
    Ok(!unknown_routes(next, &known, staged, editor).is_empty())
}

/// The hosts one entry names, without a user name or password a URL carries.
fn entry_addresses(entry: &Json) -> BTreeSet<String> {
    let Some(object) = entry.as_object() else {
        return BTreeSet::new();
    };
    collect(object, &BTreeSet::new(), Editor::Full, &mut Vec::new())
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
        let editor = Editor::Limited;
        let known = routes(current, false, editor);
        !unknown_routes(routes(incoming, true, editor), &known, &staged, editor).is_empty()
    }

    fn redirected_by_admin(published: &Json, incoming: &Json, staged: &[&str]) -> bool {
        let staged: Vec<String> = staged.iter().map(|s| (*s).to_owned()).collect();
        let editor = Editor::Full;
        let known = routes(published, false, editor);
        !unknown_routes(routes(incoming, false, editor), &known, &staged, editor).is_empty()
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

    #[test]
    fn a_full_admin_moves_no_used_credential_either() {
        let published = provider("https://api.example.com", "${vault:kv/llm#key}");
        let moved = "https://other.example";
        for used in ["${vault:kv/llm#key}", "${vault:kv/llm}"] {
            assert!(
                redirected_by_admin(&published, &provider(moved, used), &[]),
                "{used}"
            );
        }
        assert!(!redirected_by_admin(
            &published,
            &provider("https://api.example.com/v2", "${vault:kv/llm#key}"),
            &[]
        ));
        assert!(!redirected_by_admin(
            &published,
            &provider(moved, "${enc:v2.new}"),
            &["${enc:v2.new}"]
        ));
        // A reference no published version uses is how a new provider is added;
        // a pasted credential is only ever placed by the request that brings it.
        assert!(!redirected_by_admin(
            &published,
            &provider(moved, "${FRESH}"),
            &[]
        ));
        for pasted in ["${enc:v2.gone}", "${local:gone}"] {
            assert!(
                redirected_by_admin(&published, &provider(moved, pasted), &[]),
                "{pasted}"
            );
        }
    }

    #[test]
    fn a_credential_used_without_a_host_is_still_used() {
        let published = json!({"routing": {"providers": [
            {"id": "b", "aws_region": "eu-central-1", "aws_secret_access_key": "${AWS_KEY}"}
        ]}});
        assert!(redirected_by_admin(
            &published,
            &provider("https://other.example", "${AWS_KEY}"),
            &[]
        ));
    }

    #[test]
    fn protected_sections_count_for_a_full_admin() {
        let sso = |issuer: &str, redirect: &str| {
            json!({"access": {"sso": {
                "issuer": issuer, "redirect_url": redirect, "client_secret": "${SSO}"
            }}})
        };
        let published = sso("https://idp.example", "https://gw.example/cb");
        assert!(redirected_by_admin(
            &published,
            &sso("https://other.example", "https://gw.example/cb"),
            &[]
        ));
        assert!(!redirected_by_admin(
            &published,
            &sso("https://idp.example", "https://new-gw.example/cb"),
            &[]
        ));
    }

    fn mcp(flow: &str, base_url: &str, token_url: &str, secret: &str) -> Json {
        json!({"upstreams": {"mcp": {"servers": [{
            "id": "m", "base_url": base_url,
            "auth": {"flow": flow, "token_url": token_url, "client_secret": secret}
        }]}}})
    }

    #[test]
    fn a_client_secret_follows_its_token_url_not_the_server() {
        let (base, moved) = ("https://mcp.example/mcp", "https://other.example/mcp");
        let token = "https://idp.example/token";
        let signs_in = mcp("authorization_code", base, token, "${MCP}");
        assert!(!redirected_by_admin(
            &signs_in,
            &mcp("authorization_code", moved, token, "${MCP}"),
            &[]
        ));
        assert!(redirected_by_admin(
            &signs_in,
            &mcp(
                "authorization_code",
                base,
                "https://other.example/token",
                "${MCP}"
            ),
            &[]
        ));
        // The minted token is sent to the server, so the server counts here.
        assert!(redirected_by_admin(
            &mcp("client_credentials", base, token, "${MCP}"),
            &mcp("client_credentials", moved, token, "${MCP}"),
            &[]
        ));
    }

    #[test]
    fn a_limited_editor_moves_no_server_with_sign_ins() {
        let token = "https://idp.example/token";
        let at = |base: &str, token: &str| mcp("authorization_code", base, token, "");
        let stored = |draft: Json, active: Json| store::Stored {
            draft,
            active,
            revision: 1,
            active_version: 1,
        };
        let known = at("https://mcp.example/mcp", token);
        let moved = at("https://other.example/mcp", token);
        let both = stored(known.clone(), known.clone());
        assert!(moves_sign_ins(&both, &moved));
        assert!(moves_sign_ins(
            &both,
            &at("https://mcp.example/mcp", "https://other.example/token")
        ));
        assert!(!moves_sign_ins(&both, &at("https://mcp.example/v2", token)));
        // Deleted from the draft first, then added again elsewhere.
        assert!(moves_sign_ins(&stored(json!({}), known.clone()), &moved));
        // A server nobody has signed in to.
        assert!(!moves_sign_ins(&stored(json!({}), json!({})), &moved));
    }
}
