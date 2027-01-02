//! The config schema.
//!
//! Every model validates its raw [`Value`] with the lenient coercions of
//! [`super::checks`] and, on success, hands back a typed struct carrying what
//! downstream consumers read (the loader's extras checks, cross-file
//! references, the editing surface). Field order and rule order decide which
//! problems are reported, and in what order.

use super::checks::{
    check_email, coerce_bool, coerce_float, coerce_int, coerce_str, Kind, Seg, VErr, VErrs,
};
use super::yaml::Value;

type Entries = Vec<(Value, Value)>;

// ---------------------------------------------------------------------------
// field readers
// ---------------------------------------------------------------------------

fn as_dict(v: &Value) -> Option<&Entries> {
    v.as_dict()
}

fn key_of<'a>(entries: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    Value::get(entries, name)
}

fn missing_err(entries: &Entries, name: &str) -> VErr {
    VErr {
        loc: vec![Seg::Field(name.to_string())],
        msg: String::new(),
        kind: Kind::Missing,
        input: Some(Value::Dict(entries.clone())),
    }
}

fn push_field_err(errs: &mut VErrs, name: &str, v: &Value, kind: Kind) {
    errs.push(VErr {
        loc: vec![Seg::Field(name.to_string())],
        msg: String::new(),
        kind,
        input: Some(v.clone()),
    });
}

fn f_req<'a>(errs: &mut VErrs, entries: &'a Entries, name: &str) -> Option<&'a Value> {
    match key_of(entries, name) {
        Some(v) => Some(v),
        None => {
            errs.push(missing_err(entries, name));
            None
        }
    }
}

pub fn f_str(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = f_req(errs, entries, name)?;
    match coerce_str(v) {
        Ok(s) => Some(s.to_string()),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// Optional string: absent → `None`, an error is
/// recorded on a present-but-invalid value.
pub fn f_opt_str(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = key_of(entries, name)?;
    match coerce_str(v) {
        Ok(s) => Some(s.to_string()),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// Nullable `str | None`: like `f_opt_str`, but an explicit YAML `null` is
/// the field's `None`, not a string-type error. For defaulted non-nullable
/// fields `null` stays an error, so those keep using `f_opt_str`.
pub fn f_nullable_str(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    match coerce_str(v) {
        Ok(s) => Some(s.to_string()),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

pub fn f_opt_bool(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<bool> {
    let v = key_of(entries, name)?;
    match coerce_bool(v) {
        Ok(b) => Some(b),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// Nullable bounded float: an explicit YAML `null` is the field's `None`.
pub fn f_nullable_f64_bounded(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    bounds: Bounds,
) -> Option<f64> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    let checked = coerce_float(v).and_then(|f| match check_bounds(f, &bounds) {
        Some(res) => Err(res),
        None => Ok(f),
    });
    match checked {
        Ok(f) => Some(f),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// Numeric bounds (`ge`/`gt`/`le`/`lt`), checked in that order.
#[derive(Default, Clone, Copy)]
pub struct Bounds {
    pub ge: Option<f64>,
    pub gt: Option<f64>,
    pub le: Option<f64>,
    pub lt: Option<f64>,
}

fn check_bounds(v: f64, b: &Bounds) -> Option<Kind> {
    // NaN is unordered: every comparison is false, so without an explicit
    // guard it would sail through any bound. It is rejected against the
    // tightest upper bound first (le, then lt), else the lower (ge, gt).
    if v.is_nan() {
        if let Some(le) = b.le {
            return Some(Kind::LessEqual(le));
        }
        if let Some(lt) = b.lt {
            return Some(Kind::LessThan(lt));
        }
        if let Some(ge) = b.ge {
            return Some(Kind::GreaterEqual(ge));
        }
        if let Some(gt) = b.gt {
            return Some(Kind::GreaterThan(gt));
        }
        return None;
    }
    if let Some(ge) = b.ge {
        if v < ge {
            return Some(Kind::GreaterEqual(ge));
        }
    }
    if let Some(le) = b.le {
        if v > le {
            return Some(Kind::LessEqual(le));
        }
    }
    if let Some(gt) = b.gt {
        if v <= gt {
            return Some(Kind::GreaterThan(gt));
        }
    }
    if let Some(lt) = b.lt {
        if v >= lt {
            return Some(Kind::LessThan(lt));
        }
    }
    None
}

pub fn f_opt_f64_bounded(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    bounds: Bounds,
) -> Option<f64> {
    let v = key_of(entries, name)?;
    let checked = coerce_float(v).and_then(|f| match check_bounds(f, &bounds) {
        Some(res) => Err(res),
        None => Ok(f),
    });
    match checked {
        Ok(f) => Some(f),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// The snapshot stores these counters as `u32`; the schema refuses what
/// the snapshot could not hold, so a saved config never fails only at reload.
const U32_MAX: i64 = u32::MAX as i64;
/// Ceilings on the sink and alert timers. `Duration::from_secs_f64` panics
/// past ~5.8e11 seconds, on the task that would have delivered the alert or
/// run the sweep, so an absurd value is refused at validation instead.
const MAX_TIMEOUT_SECONDS: f64 = 3600.0;
const MAX_SWEEP_SECONDS: f64 = 30.0 * 86_400.0;
/// Ceiling on every other setting that becomes a timer, timeout or cache
/// lifetime: one year, the bound `budget_spend_cache_ttl_seconds` already
/// had. `Duration::from_secs_f64` panics on a value past ~1.8e19 seconds, and
/// these are read on the request path (a breaker cooldown, a deadline), at
/// boot (the keepalive expiry) or under a lock (a target's read timeout), so
/// a finite but absurd value would fail every request or every start.
/// `DpConfig::validate` re-checks the snapshot's copies against it.
pub const MAX_DURATION_SECONDS: f64 = 31_536_000.0;
/// An invite link is a password-setting credential: at most 30 days.
pub const MAX_INVITE_TTL_HOURS: i64 = 30 * 24;

pub fn f_opt_i64_bound(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    ge: Option<i64>,
    gt: Option<i64>,
    le: Option<i64>,
) -> Option<i64> {
    let v = key_of(entries, name)?;
    let checked = coerce_int(v).and_then(|i| {
        if let Some(ge) = ge {
            if i < ge {
                return Err(Kind::GreaterEqual(ge as f64));
            }
        }
        if let Some(le) = le {
            if i > le {
                return Err(Kind::LessEqual(le as f64));
            }
        }
        if let Some(gt) = gt {
            if i <= gt {
                return Err(Kind::GreaterThan(gt as f64));
            }
        }
        Ok(i)
    });
    match checked {
        Ok(i) => Some(i),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}

/// Nullable bounded int: an explicit YAML `null` is the field's `None`.
pub fn f_nullable_i64_bound(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    ge: Option<i64>,
    gt: Option<i64>,
    le: Option<i64>,
) -> Option<i64> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    let checked = coerce_int(v).and_then(|i| {
        if let Some(ge) = ge {
            if i < ge {
                return Err(Kind::GreaterEqual(ge as f64));
            }
        }
        if let Some(le) = le {
            if i > le {
                return Err(Kind::LessEqual(le as f64));
            }
        }
        if let Some(gt) = gt {
            if i <= gt {
                return Err(Kind::GreaterThan(gt as f64));
            }
        }
        Ok(i)
    });
    match checked {
        Ok(i) => Some(i),
        Err(res) => {
            push_field_err(errs, name, v, res);
            None
        }
    }
}
pub fn f_enum(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    variants: &[&str],
) -> Option<String> {
    let v = f_req(errs, entries, name)?;
    match v {
        Value::Str(s) if variants.contains(&s.as_str()) => Some(s.clone()),
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::Enum(variants.iter().map(|s| s.to_string()).collect()),
                input: Some(other.clone()),
            });
            None
        }
    }
}

/// A region (`crate::region::REGIONS`): a continent, `local`, or
/// `unassigned`. The pre-continent `other` is accepted and read as
/// `unassigned`, so an upgraded deployment keeps loading; it stays
/// unreachable until an admin names its continent.
pub fn f_region(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = f_req(errs, entries, name)?;
    match v {
        Value::Str(s)
            if crate::region::REGIONS.contains(&s.as_str()) || s == crate::region::LEGACY_OTHER =>
        {
            Some(crate::region::normalize(s).to_owned())
        }
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::Enum(
                    crate::region::REGIONS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                ),
                input: Some(other.clone()),
            });
            None
        }
    }
}

pub fn f_opt_enum(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    variants: &[&str],
) -> Option<String> {
    let v = key_of(entries, name)?;
    match v {
        Value::Str(s) if variants.contains(&s.as_str()) => Some(s.clone()),
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::Enum(variants.iter().map(|s| s.to_string()).collect()),
                input: Some(other.clone()),
            });
            None
        }
    }
}

/// Nullable enum: an explicit YAML `null` is the field's `None`.
pub fn f_nullable_enum(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    variants: &[&str],
) -> Option<String> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    match v {
        Value::Str(s) if variants.contains(&s.as_str()) => Some(s.clone()),
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::Enum(variants.iter().map(|s| s.to_string()).collect()),
                input: Some(other.clone()),
            });
            None
        }
    }
}

/// A `Literal[...]` field (same rendering as an enum, different type code).
pub fn f_opt_literal(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    variants: &[&str],
) -> Option<String> {
    let v = key_of(entries, name)?;
    match v {
        Value::Str(s) if variants.contains(&s.as_str()) => Some(s.clone()),
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::Literal(variants.iter().map(|s| s.to_string()).collect()),
                input: Some(other.clone()),
            });
            None
        }
    }
}

/// `list[str]` with a default; absent → `None`.
pub fn f_opt_str_list(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<Vec<String>> {
    let v = key_of(entries, name)?;
    str_list_value(errs, name, v)
}

fn str_list_value(errs: &mut VErrs, name: &str, v: &Value) -> Option<Vec<String>> {
    match v {
        Value::List(items) => {
            let mut out = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match coerce_str(item) {
                    Ok(s) => out.push(s.to_string()),
                    Err(res) => {
                        errs.push(VErr {
                            loc: vec![Seg::Field(name.to_string()), Seg::Index(i)],
                            msg: String::new(),
                            kind: res,
                            input: Some(item.clone()),
                        });
                    }
                }
            }
            Some(out)
        }
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            None
        }
    }
}

/// `EmailStr` (required / optional).
pub fn f_email(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = f_req(errs, entries, name)?;
    email_value(errs, name, v)
}

/// Nullable `EmailStr | None`: an explicit YAML `null` is the field's `None`.
pub fn f_nullable_email(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<String> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    email_value(errs, name, v)
}

fn email_value(errs: &mut VErrs, name: &str, v: &Value) -> Option<String> {
    let s = match coerce_str(v) {
        Ok(s) => s,
        Err(res) => {
            push_field_err(errs, name, v, res);
            return None;
        }
    };
    match check_email(s) {
        Ok(()) => Some(s.to_string()),
        Err(kind) => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind,
                input: Some(v.clone()),
            });
            None
        }
    }
}

/// A nested model field with a default: absent → `None`, and the caller
/// applies the default only when no error was recorded.
pub fn f_model<T>(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    model: &'static str,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<T> {
    let v = key_of(entries, name)?;
    model_value(errs, name, model, v, validate)
}

/// Nullable nested model (`Model | None`): an explicit YAML `null` is the
/// field's `None`, not a model-type error.
pub fn f_nullable_model<T>(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    model: &'static str,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<T> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    model_value(errs, name, model, v, validate)
}

fn model_value<T>(
    errs: &mut VErrs,
    name: &str,
    model: &'static str,
    v: &Value,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<T> {
    if as_dict(v).is_some() {
        match validate(v) {
            Ok(t) => Some(t),
            Err(child) => {
                relocate(errs, name, child);
                None
            }
        }
    } else {
        errs.push(VErr {
            loc: vec![Seg::Field(name.to_string())],
            msg: String::new(),
            kind: Kind::ModelType(model),
            input: Some(v.clone()),
        });
        None
    }
}

/// `list[Model]` with an optional `min_length`.
pub fn f_model_list<T>(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    min: Option<usize>,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<Vec<T>> {
    let v = f_req(errs, entries, name)?;
    model_list_value(errs, name, min, v, validate)
}

/// `list[Model]` with a default (absent → empty), no min_length.
pub fn f_opt_model_list<T>(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<Vec<T>> {
    let v = key_of(entries, name)?;
    model_list_value(errs, name, None, v, validate)
}

fn model_list_value<T>(
    errs: &mut VErrs,
    name: &str,
    min: Option<usize>,
    v: &Value,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Option<Vec<T>> {
    let items = match v {
        Value::List(items) => items,
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            return None;
        }
    };
    // too_short keys off the raw list length; item errors are collected
    // regardless (the items present are validated).
    if let Some(min) = min {
        if items.len() < min {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::TooShort {
                    min,
                    actual: items.len(),
                },
                input: Some(v.clone()),
            });
        }
    }
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        match validate(item) {
            Ok(t) => out.push(t),
            Err(child) => {
                for mut err in child.errors {
                    err.loc.insert(0, Seg::Index(i));
                    err.loc.insert(0, Seg::Field(name.to_string()));
                    errs.push(err);
                }
            }
        }
    }
    Some(out)
}

fn relocate(errs: &mut VErrs, name: &str, child: VErrs) {
    for mut err in child.errors {
        err.loc.insert(0, Seg::Field(name.to_string()));
        errs.push(err);
    }
}

/// A dict-typed field's values nest under field → key.
fn relocate_dict(errs: &mut VErrs, field: &str, key: &str, child: VErrs) {
    for mut err in child.errors {
        err.loc.insert(0, Seg::Field(key.to_string()));
        err.loc.insert(0, Seg::Field(field.to_string()));
        errs.push(err);
    }
}

/// A string-keyed mapping's raw entries; a non-string key records a
/// "must be a string" error at that key and skips the entry.
pub fn f_opt_dict<'a>(
    errs: &mut VErrs,
    entries: &'a Entries,
    name: &str,
) -> Option<Vec<(String, &'a Value)>> {
    let v = key_of(entries, name)?;
    dict_value(errs, name, v)
}

fn dict_value<'a>(errs: &mut VErrs, name: &str, v: &'a Value) -> Option<Vec<(String, &'a Value)>> {
    let entries = match v {
        Value::Dict(d) => d,
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::DictType,
                input: Some(other.clone()),
            });
            return None;
        }
    };
    let mut out = Vec::new();
    for (k, val) in entries {
        match k {
            Value::Str(s) => out.push((s.clone(), val)),
            other => {
                errs.push(VErr {
                    loc: vec![
                        Seg::Field(name.to_string()),
                        Seg::Field(key_segment(other)),
                        Seg::Field("[key]".to_string()),
                    ],
                    msg: String::new(),
                    kind: Kind::StringType,
                    input: Some(other.clone()),
                });
            }
        }
    }
    Some(out)
}

/// A non-string mapping key as a path segment (`1`, `true`).
fn key_segment(v: &Value) -> String {
    super::checks::key_text(v)
}

/// `extra="forbid"`: after the field readers, every key not in `known` is an
/// error, in input order.
fn extras(errs: &mut VErrs, entries: &Entries, known: &[&str]) {
    for (k, v) in entries {
        let name = match k {
            Value::Str(s) => s.clone(),
            other => key_segment(other),
        };
        if !known.contains(&name.as_str()) {
            errs.push(VErr {
                loc: vec![Seg::Field(name)],
                msg: String::new(),
                kind: Kind::ExtraForbidden,
                input: Some(v.clone()),
            });
        }
    }
}

fn model_type_err(model: &'static str, input: &Value) -> VErr {
    VErr {
        loc: Vec::new(),
        msg: String::new(),
        kind: Kind::ModelType(model),
        input: Some(input.clone()),
    }
}

fn require_unique(errs: &mut VErrs, input: &Value, values: Vec<String>, label: &str) {
    let mut seen = std::collections::HashSet::new();
    for value in values {
        if !seen.insert(value.clone()) {
            errs.push(VErr::value_error(
                format!(
                    "duplicate {label}: {}",
                    super::super::textfmt::quote(&value)
                ),
                input.clone(),
            ));
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// providers.yaml
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Provider {
    pub id: String,
    pub type_: String,
    pub region: String,
    pub base_url: String,
    pub api_key: Option<String>,
    pub protocol: String,
    pub max_concurrency: Option<i64>,
    pub first_byte_timeout_seconds: Option<f64>,
    pub read_timeout_seconds: Option<f64>,
    pub degraded_after_seconds: Option<f64>,
    pub cache_ratio: Option<f64>,
    pub limit_policy: Option<String>,
    /// A `budget` policy (a Policies-page record) capping this provider's
    /// money windows.
    pub budget_policy: Option<String>,
    pub aws_region: Option<String>,
    pub aws_access_key_id: Option<String>,
    pub aws_secret_access_key: Option<String>,
    pub aws_session_token: Option<String>,
    pub azure_tenant_id: Option<String>,
    pub azure_client_id: Option<String>,
    pub azure_client_secret: Option<String>,
    pub azure_authority_host: Option<String>,
    pub google_service_account_json: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProvidersConfig {
    pub providers: Vec<Provider>,
}

const PROVIDER_FIELDS: &[&str] = &[
    "id",
    "type",
    "region",
    "base_url",
    "api_key",
    "protocol",
    "max_concurrency",
    "first_byte_timeout_seconds",
    "read_timeout_seconds",
    "degraded_after_seconds",
    "cache_ratio",
    "limit_policy",
    "budget_policy",
    "aws_region",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "azure_tenant_id",
    "azure_client_id",
    "azure_client_secret",
    "azure_authority_host",
    "google_service_account_json",
];

pub fn validate_provider(input: &Value) -> Result<Provider, VErrs> {
    let mut errs = VErrs::new("Provider");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("Provider", input));
        return Err(errs);
    };
    let id = f_str_min(&mut errs, entries, "id", 1);
    let type_ = f_enum(&mut errs, entries, "type", &["local", "cloud"]);
    let region = f_region(&mut errs, entries, "region");
    let base_url = f_str(&mut errs, entries, "base_url");
    let api_key = f_nullable_str(&mut errs, entries, "api_key");
    let protocol = f_opt_enum(
        &mut errs,
        entries,
        "protocol",
        &[
            "openai",
            "anthropic",
            "bedrock",
            "bedrock_converse",
            "azure",
            "vertex",
        ],
    )
    .unwrap_or_else(|| "openai".to_string());
    let max_concurrency = f_nullable_i64_bound(
        &mut errs,
        entries,
        "max_concurrency",
        Some(1),
        None,
        Some(U32_MAX),
    );
    let first_byte = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "first_byte_timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    );
    let read_timeout = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "read_timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    );
    let degraded_after = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "degraded_after_seconds",
        Bounds {
            gt: Some(0.0),
            ..Bounds::default()
        },
    );
    let cache_ratio = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "cache_ratio",
        Bounds {
            ge: Some(0.0),
            le: Some(1.0),
            ..Bounds::default()
        },
    );
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    let budget_policy = f_nullable_str(&mut errs, entries, "budget_policy");
    let aws_region = f_nullable_str(&mut errs, entries, "aws_region");
    let aws_access_key_id = f_nullable_str(&mut errs, entries, "aws_access_key_id");
    let aws_secret_access_key = f_nullable_str(&mut errs, entries, "aws_secret_access_key");
    let aws_session_token = f_nullable_str(&mut errs, entries, "aws_session_token");
    let azure_tenant_id = f_nullable_str(&mut errs, entries, "azure_tenant_id");
    let azure_client_id = f_nullable_str(&mut errs, entries, "azure_client_id");
    let azure_client_secret = f_nullable_str(&mut errs, entries, "azure_client_secret");
    let azure_authority_host = f_nullable_str(&mut errs, entries, "azure_authority_host");
    let google_service_account_json =
        f_nullable_str(&mut errs, entries, "google_service_account_json");
    extras(&mut errs, entries, PROVIDER_FIELDS);
    // The same check MCP servers get. A base_url without a scheme is a
    // typo the gateway cannot route to on any protocol, and on `bedrock`
    // the signer has to parse it for the host it signs.
    if let Some(base_url) = base_url.as_deref() {
        check_http_url(&mut errs, "base_url", base_url, input);
    }
    if let Some(authority) = azure_authority_host.as_deref() {
        check_http_url(&mut errs, "azure_authority_host", authority, input);
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    let provider = Provider {
        id: id.expect("id"),
        type_: type_.expect("type"),
        region: region.expect("region"),
        base_url: base_url.expect("base_url"),
        api_key,
        protocol,
        max_concurrency,
        first_byte_timeout_seconds: first_byte,
        read_timeout_seconds: read_timeout,
        degraded_after_seconds: degraded_after,
        cache_ratio,
        limit_policy,
        budget_policy,
        aws_region,
        aws_access_key_id,
        aws_secret_access_key,
        aws_session_token,
        azure_tenant_id,
        azure_client_id,
        azure_client_secret,
        azure_authority_host,
        google_service_account_json,
    };
    if let Some(msg) = bedrock_credentials(&provider)
        .or_else(|| azure_credentials(&provider))
        .or_else(|| google_credentials(&provider))
    {
        errs.push(VErr::value_error(msg, input.clone()));
        return Err(errs);
    }
    Ok(provider)
}

/// The Bedrock Runtime protocols: InvokeModel (`bedrock`, Anthropic models)
/// and the Converse API (`bedrock_converse`, every model). Both are SigV4-
/// signed with the same static credentials and dispatched in the same
/// region, so every credential and border rule applies to both.
pub fn is_bedrock_protocol(protocol: &str) -> bool {
    matches!(protocol, "bedrock" | "bedrock_converse")
}

fn bedrock_credentials(p: &Provider) -> Option<String> {
    let aws_fields = ["aws_region", "aws_access_key_id", "aws_secret_access_key"];
    if !is_bedrock_protocol(&p.protocol) {
        let mut stray = Vec::new();
        for f in aws_fields {
            if field_of(p, f).is_some() {
                stray.push(f.to_string());
            }
        }
        if p.aws_session_token.is_some() {
            stray.push("aws_session_token".to_string());
        }
        if !stray.is_empty() {
            // The plain field names, unquoted.
            let names: Vec<String> = stray.to_vec();
            return Some(format!(
                "provider {}: {} apply only to protocols 'bedrock' and 'bedrock_converse'",
                super::super::textfmt::quote(&p.id),
                names.join(", ")
            ));
        }
        return None;
    }
    // Empty counts as missing: an empty region signs a credential scope
    // with no region and an empty key signs with no key, which AWS answers
    // with a 403 that names none of this.
    let mut missing = Vec::new();
    for f in aws_fields {
        if field_of(p, f).unwrap_or("").is_empty() {
            missing.push(f.to_string());
        }
    }
    if !missing.is_empty() {
        let names: Vec<String> = missing.to_vec();
        return Some(format!(
            "provider {}: protocol {} requires {}",
            super::super::textfmt::quote(&p.id),
            super::super::textfmt::quote(&p.protocol),
            names.join(", ")
        ));
    }
    if p.api_key.is_some() {
        return Some(format!(
            "provider {}: 'api_key' is not used on protocol {} — \
             credentials are the aws_* fields",
            super::super::textfmt::quote(&p.id),
            super::super::textfmt::quote(&p.protocol)
        ));
    }
    if p.region == "eu" && !p.aws_region.as_deref().unwrap_or("").starts_with("eu-") {
        return Some(format!(
            "provider {}: region 'eu' but aws_region {} is outside the EU",
            super::super::textfmt::quote(&p.id),
            super::super::textfmt::quote(p.aws_region.as_deref().unwrap_or(""))
        ));
    }
    None
}

/// An `azure` provider authenticates with exactly one of: the resource's
/// `api_key` (sent as `api-key`), or a Microsoft Entra ID service principal
/// (`azure_tenant_id` + `azure_client_id` + `azure_client_secret`, minted
/// into a bearer token). Neither, both, or a partial principal is refused,
/// as is any `azure_*` field on another protocol.
fn azure_credentials(p: &Provider) -> Option<String> {
    let id = super::super::textfmt::quote(&p.id);
    let set: Vec<&str> = AZURE_FIELDS
        .iter()
        .copied()
        .filter(|f| field_of(p, f).is_some())
        .collect();
    if p.protocol != "azure" {
        if set.is_empty() {
            return None;
        }
        return Some(format!(
            "provider {id}: {} apply only to protocol 'azure'",
            set.join(", ")
        ));
    }
    let principal = ["azure_tenant_id", "azure_client_id", "azure_client_secret"];
    let given: Vec<&str> = principal
        .iter()
        .copied()
        .filter(|f| !field_of(p, f).unwrap_or("").is_empty())
        .collect();
    let has_key = !p.api_key.as_deref().unwrap_or("").is_empty();
    if given.is_empty() {
        if p.azure_authority_host.is_some() {
            return Some(format!(
                "provider {id}: 'azure_authority_host' applies only to Entra ID \
                 credentials (azure_tenant_id, azure_client_id, azure_client_secret)"
            ));
        }
        if !has_key {
            return Some(format!(
                "provider {id}: protocol 'azure' requires api_key, or azure_tenant_id, \
                 azure_client_id and azure_client_secret"
            ));
        }
        return None;
    }
    if given.len() < principal.len() {
        let missing: Vec<&str> = principal
            .iter()
            .copied()
            .filter(|f| !given.contains(f))
            .collect();
        return Some(format!(
            "provider {id}: Entra ID credentials also require {}",
            missing.join(", ")
        ));
    }
    if has_key {
        return Some(format!(
            "provider {id}: give either api_key or Entra ID credentials \
             (azure_tenant_id, azure_client_id, azure_client_secret), not both"
        ));
    }
    // The tenant lands in the token endpoint's path: a GUID or a domain,
    // nothing that could add a segment or a query. A `..` is a segment of
    // its own — it would climb out of the tenant directory rather than name
    // a tenant; so is a lone `.`, and a leading or trailing dot is no domain.
    let tenant = p.azure_tenant_id.as_deref().unwrap_or("");
    if tenant.contains("..")
        || tenant.starts_with('.')
        || tenant.ends_with('.')
        || !tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Some(format!(
            "provider {id}: azure_tenant_id must be a tenant GUID or domain"
        ));
    }
    None
}

const AZURE_FIELDS: &[&str] = &[
    "azure_tenant_id",
    "azure_client_id",
    "azure_client_secret",
    "azure_authority_host",
];

/// A `vertex` provider authenticates with its Google service-account key
/// (`google_service_account_json`), which the gateway mints into an OAuth2
/// bearer; `api_key` is not used. A missing key, an `api_key`, or a
/// `google_service_account_json` on another protocol is refused. The key is
/// checked to parse as a JSON object carrying the two fields the token mint
/// reads (`client_email`, `private_key`); the private key itself is never
/// inspected beyond that it is a non-empty string.
fn google_credentials(p: &Provider) -> Option<String> {
    let id = super::super::textfmt::quote(&p.id);
    if p.protocol != "vertex" {
        if p.google_service_account_json.is_some() {
            return Some(format!(
                "provider {id}: 'google_service_account_json' applies only to protocol 'vertex'"
            ));
        }
        return None;
    }
    if !p.api_key.as_deref().unwrap_or("").is_empty() {
        return Some(format!(
            "provider {id}: 'api_key' is not used on protocol 'vertex' — \
             credentials are google_service_account_json"
        ));
    }
    let key = p.google_service_account_json.as_deref().unwrap_or("");
    if key.trim().is_empty() {
        return Some(format!(
            "provider {id}: protocol 'vertex' requires google_service_account_json"
        ));
    }
    let parsed: serde_json::Value = match serde_json::from_str(key) {
        Ok(parsed) => parsed,
        Err(_) => {
            return Some(format!(
                "provider {id}: google_service_account_json is not a JSON object"
            ))
        }
    };
    if !parsed.is_object() {
        return Some(format!(
            "provider {id}: google_service_account_json is not a JSON object"
        ));
    }
    // The adapter mints only with a service-account key; an OAuth client or
    // `authorized_user` file would load and then fail on every request.
    if let Some(kind) = parsed.get("type") {
        if kind.as_str().map(str::trim) != Some("service_account") {
            return Some(format!(
                "provider {id}: google_service_account_json is not a service-account key \
                 (its 'type' must be 'service_account')"
            ));
        }
    }
    if let Some(why) = super::vertex::base_url_problem(&p.base_url) {
        return Some(format!(
            "provider {id}: on protocol 'vertex' the base_url {why}"
        ));
    }
    for field in ["client_email", "private_key"] {
        if !parsed
            .get(field)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| !v.is_empty())
        {
            return Some(format!(
                "provider {id}: google_service_account_json is missing a non-empty '{field}'"
            ));
        }
    }
    None
}

fn field_of<'p>(p: &'p Provider, name: &str) -> Option<&'p str> {
    match name {
        "aws_region" => p.aws_region.as_deref(),
        "aws_access_key_id" => p.aws_access_key_id.as_deref(),
        "aws_secret_access_key" => p.aws_secret_access_key.as_deref(),
        "azure_tenant_id" => p.azure_tenant_id.as_deref(),
        "azure_client_id" => p.azure_client_id.as_deref(),
        "azure_client_secret" => p.azure_client_secret.as_deref(),
        "azure_authority_host" => p.azure_authority_host.as_deref(),
        "google_service_account_json" => p.google_service_account_json.as_deref(),
        _ => None,
    }
}

pub fn validate_providers(input: &Value) -> Result<ProvidersConfig, VErrs> {
    let mut errs = VErrs::new("ProvidersConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ProvidersConfig", input));
        return Err(errs);
    };
    let providers = f_model_list(&mut errs, entries, "providers", Some(1), validate_provider);
    extras(&mut errs, entries, &["providers"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let providers = providers.expect("providers");
    let mut errs2 = VErrs::new("ProvidersConfig");
    require_unique(
        &mut errs2,
        input,
        providers.iter().map(|p| p.id.clone()).collect(),
        "provider id",
    );
    if !errs2.is_empty() {
        return Err(errs2);
    }
    Ok(ProvidersConfig { providers })
}

// ---------------------------------------------------------------------------
// mcp.yaml / a2a.yaml
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct McpOAuth {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scope: Option<String>,
    pub flow: String,
    pub authorization_url: Option<String>,
    pub redirect_url: Option<String>,
}

fn validate_mcp_oauth(input: &Value) -> Result<McpOAuth, VErrs> {
    let mut errs = VErrs::new("McpOAuth");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("McpOAuth", input));
        return Err(errs);
    };
    let token_url = f_str(&mut errs, entries, "token_url");
    let client_id = f_str(&mut errs, entries, "client_id");
    let client_secret = f_str(&mut errs, entries, "client_secret");
    let scope = f_nullable_str(&mut errs, entries, "scope");
    let flow = f_opt_enum(
        &mut errs,
        entries,
        "flow",
        &["client_credentials", "authorization_code"],
    )
    .unwrap_or_else(|| "client_credentials".to_string());
    let authorization_url = f_nullable_str(&mut errs, entries, "authorization_url");
    let redirect_url = f_nullable_str(&mut errs, entries, "redirect_url");
    extras(
        &mut errs,
        entries,
        &[
            "token_url",
            "client_id",
            "client_secret",
            "scope",
            "flow",
            "authorization_url",
            "redirect_url",
        ],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    let (token_url, client_id, client_secret) = (
        token_url.expect("token_url"),
        client_id.expect("client_id"),
        client_secret.expect("client_secret"),
    );
    check_http_url(&mut errs, "token_url", &token_url, input);
    for (field, value) in [
        ("authorization_url", &authorization_url),
        ("redirect_url", &redirect_url),
    ] {
        if let Some(value) = value {
            check_http_url(&mut errs, field, value, input);
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    if flow == "authorization_code" {
        if authorization_url.is_none() {
            errs.push(VErr::value_error(
                "auth flow 'authorization_code' requires authorization_url",
                input.clone(),
            ));
            return Err(errs);
        }
    } else if authorization_url.is_some() || redirect_url.is_some() {
        errs.push(VErr::value_error(
            "authorization_url/redirect_url only apply to flow 'authorization_code'",
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(McpOAuth {
        token_url,
        client_id,
        client_secret,
        scope,
        flow,
        authorization_url,
        redirect_url,
    })
}

#[derive(Clone, Debug)]
pub struct McpServer {
    pub id: String,
    pub region: String,
    pub transport: String,
    pub base_url: String,
    pub api_key: Option<String>,
    pub auth: Option<McpOAuth>,
    /// Deprecated: the tool catalog supersedes this ceiling. Still enforced
    /// (catalog AND allowed_tools) until a later release removes it.
    pub allowed_tools: Vec<String>,
    /// The status a newly discovered tool gets: `allow` (default) keeps
    /// today's behaviour, `pending` hides it until an admin approves.
    pub new_tools: String,
    /// What happens when an approved tool's fingerprint changes: `keep`
    /// (default) keeps the approval, `pending` sends it back to review.
    pub on_tool_change: String,
    pub tool_call_price: Option<f64>,
    /// Config order, like the gateway's `dict[str, float]`.
    pub tool_prices: Vec<(String, f64)>,
    pub limit_policy: Option<String>,
    /// Argument rules for `tools/call`, config order kept.
    pub arg_rules: Vec<McpArgRule>,
    /// `transport: stdio` only: the process to run and its arguments.
    pub command: Option<String>,
    pub args: Vec<String>,
    /// Extra environment for the child, `${...}` refs resolved like every
    /// other config string.
    pub env: Vec<(String, String)>,
}

/// One `arg_rules` entry: an argument-policy rule for `tools/call`.
#[derive(Clone, Debug)]
pub struct McpArgRule {
    /// fnmatch pattern over the bare upstream tool name.
    pub tool: String,
    /// Dotted path into the call's `arguments` object.
    pub argument: String,
    /// Regex the string value must match.
    pub pattern: String,
    pub action: String,
}

const MCP_FIELDS: &[&str] = &[
    "id",
    "region",
    "transport",
    "base_url",
    "api_key",
    "auth",
    "allowed_tools",
    "new_tools",
    "on_tool_change",
    "tool_call_price",
    "tool_prices",
    "limit_policy",
    "arg_rules",
    "command",
    "args",
    "env",
];

fn validate_mcp_server(input: &Value) -> Result<McpServer, VErrs> {
    let mut errs = VErrs::new("McpServer");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("McpServer", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let region = f_region(&mut errs, entries, "region");
    let transport = f_opt_enum(
        &mut errs,
        entries,
        "transport",
        &["streamable_http", "stdio"],
    )
    .unwrap_or_else(|| "streamable_http".to_string());
    let base_url = f_nullable_str(&mut errs, entries, "base_url");
    let command = f_nullable_str(&mut errs, entries, "command");
    let args = f_opt_str_list(&mut errs, entries, "args").unwrap_or_default();
    let raw_env = f_opt_dict(&mut errs, entries, "env").unwrap_or_default();
    // Env values are strings (plain text or `${...}` references); anything
    // else is a type error, like an enum value would be.
    let mut env: Vec<(String, String)> = Vec::new();
    for (key, value) in raw_env {
        match value.as_str() {
            Some(text) => env.push((key.clone(), text.to_owned())),
            None => errs.push(VErr {
                loc: vec![Seg::Field("env".to_string()), Seg::Field(key.clone())],
                msg: String::new(),
                kind: Kind::StringType,
                input: Some(value.clone()),
            }),
        }
    }
    let api_key = f_nullable_str(&mut errs, entries, "api_key");
    let auth = f_nullable_model(&mut errs, entries, "auth", "McpOAuth", validate_mcp_oauth);
    let _allowed_tools = f_opt_str_list(&mut errs, entries, "allowed_tools").unwrap_or_default();
    // The catalog defaults preserve today's behaviour: a new tool is
    // callable, a changed tool keeps its approval. The SPA's add-server
    // form proposes pending/pending for new servers; the schema does not.
    let new_tools = f_opt_enum(&mut errs, entries, "new_tools", &["allow", "pending"])
        .unwrap_or_else(|| "allow".to_string());
    let on_tool_change = f_opt_enum(&mut errs, entries, "on_tool_change", &["keep", "pending"])
        .unwrap_or_else(|| "keep".to_string());
    let tool_call_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "tool_call_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let tool_prices = f_opt_dict(&mut errs, entries, "tool_prices").unwrap_or_default();
    // The field is a plain `dict[str, float]` — no per-value bound at the
    // field. A negative price fails the model validator below, at the model
    // loc and with its `Value error` text, exactly like the gateway's.
    let mut tool_price_values: Vec<(String, f64)> = Vec::new();
    for (tool, value) in &tool_prices {
        match coerce_float(value) {
            Ok(f) => tool_price_values.push((tool.clone(), f)),
            Err(res) => errs.push(VErr {
                loc: vec![
                    Seg::Field("tool_prices".to_string()),
                    Seg::Field(tool.clone()),
                ],
                msg: String::new(),
                kind: res,
                input: Some((*value).clone()),
            }),
        }
    }
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    let arg_rules =
        f_opt_model_list(&mut errs, entries, "arg_rules", validate_arg_rule).unwrap_or_default();
    extras(&mut errs, entries, MCP_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    let id = id.expect("id");
    let region = region.expect("region");
    match transport.as_str() {
        "stdio" => {
            if base_url.is_some() {
                errs.push(VErr::value_error(
                    format!(
                        "mcp server {}: base_url does not apply to transport 'stdio' — set command",
                        super::super::textfmt::quote(&id)
                    ),
                    input.clone(),
                ));
            }
            if api_key.is_some() || auth.is_some() {
                errs.push(VErr::value_error(
                    format!(
                        "mcp server {}: a stdio transport takes no bearer — api_key/auth do not \
                         apply",
                        super::super::textfmt::quote(&id)
                    ),
                    input.clone(),
                ));
            }
            if region != "local" {
                errs.push(VErr::value_error(
                    format!(
                        "mcp server {}: a stdio transport runs on this host, so its region is \
                         'local'",
                        super::super::textfmt::quote(&id)
                    ),
                    input.clone(),
                ));
            }
            match &command {
                Some(command) if !command.trim().is_empty() => {}
                _ => errs.push(VErr::value_error(
                    format!(
                        "mcp server {}: transport 'stdio' requires command",
                        super::super::textfmt::quote(&id)
                    ),
                    input.clone(),
                )),
            }
        }
        _ => {
            let Some(base_url) = &base_url else {
                errs.push(VErr::value_error(
                    "base_url must be an absolute http(s) URL",
                    input.clone(),
                ));
                if !errs.is_empty() {
                    return Err(errs);
                }
                unreachable!("value_error above always fills errs");
            };
            check_http_url(&mut errs, "base_url", base_url, input);
            for (field, present) in [
                ("command", command.is_some()),
                ("args", !args.is_empty()),
                ("env", !env.is_empty()),
            ] {
                if present {
                    errs.push(VErr::value_error(
                        format!(
                            "mcp server {}: {field} applies to transport 'stdio' only",
                            super::super::textfmt::quote(&id)
                        ),
                        input.clone(),
                    ));
                }
            }
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    // The `id` rule (field rules run before the model rules; the error
    // carries the field's raw value).
    if !mcp_id_ok(&id) {
        errs.push(VErr {
            loc: vec![Seg::Field("id".to_string())],
            msg: format!(
                "mcp server id {} must match [a-z0-9][a-z0-9-]* (it prefixes tool names as '{{id}}__{{tool}}')",
                super::super::textfmt::quote(&id)
            ),
            kind: Kind::ValueError,
            input: key_of(entries, "id").cloned().or_else(|| Some(Value::Str(id.clone()))),
        });
        return Err(errs);
    }
    // Model validators, in declaration order; the first failure stops.
    if api_key.is_some() && auth.is_some() {
        errs.push(VErr::value_error(
            format!(
                "mcp server {}: set either 'api_key' (static bearer) or 'auth' (oauth), not both",
                super::super::textfmt::quote(&id)
            ),
            input.clone(),
        ));
        return Err(errs);
    }
    let allowed_tools = _allowed_tools;
    for (tool, _price) in &tool_price_values {
        if *_price < 0.0 {
            errs.push(VErr::value_error(
                format!(
                    "mcp server {}: tool_prices[{}] must be >= 0",
                    super::super::textfmt::quote(&id),
                    super::super::textfmt::quote(tool)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
        if !_price.is_finite() {
            errs.push(VErr::value_error(
                format!(
                    "mcp server {}: tool_prices[{}] must be finite",
                    super::super::textfmt::quote(&id),
                    super::super::textfmt::quote(tool)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
    }
    // A price no budget arithmetic can hold: an infinite hold releases to
    // NaN and disables the scope's budget on that pod.
    if tool_call_price.is_some_and(|p| !p.is_finite()) {
        errs.push(VErr::value_error(
            format!(
                "mcp server {}: tool_call_price must be finite",
                super::super::textfmt::quote(&id)
            ),
            input.clone(),
        ));
        return Err(errs);
    }
    if !allowed_tools.is_empty() {
        let mut unknown: Vec<String> = tool_prices
            .iter()
            .map(|(t, _)| t.clone())
            .filter(|t| !allowed_tools.contains(t))
            .collect();
        if !unknown.is_empty() {
            unknown.sort();
            unknown.dedup();
            errs.push(VErr::value_error(
                format!(
                    "mcp server {}: tool_prices names tools not in allowed_tools: {}",
                    super::super::textfmt::quote(&id),
                    super::super::textfmt::quote_list(&unknown)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
    }
    Ok(McpServer {
        id,
        region,
        transport,
        base_url: base_url.unwrap_or_default(),
        api_key,
        auth,
        allowed_tools,
        new_tools,
        on_tool_change,
        tool_call_price,
        tool_prices: tool_price_values,
        limit_policy,
        arg_rules,
        command,
        args,
        env: env.into_iter().collect(),
    })
}

/// An upstream or IdP URL: absolute, `http` or `https`, with a host. A bare
/// path, another scheme, or text an OAuth client secret would be posted to
/// in the clear over a typo is a config error, not a runtime surprise.
fn check_http_url(errs: &mut VErrs, field: &str, value: &str, input: &Value) {
    let ok = url::Url::parse(value)
        .ok()
        .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
    if !ok {
        errs.push(VErr::value_error(
            format!("{field} must be an absolute http(s) URL"),
            input.clone(),
        ));
    }
}

fn mcp_id_ok(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A dotted path of non-empty `[A-Za-z0-9_-]` segments, none all-digits:
/// lookup is object-key only, so a purely numeric segment could only be the
/// illusion of an array index (an object key named `0` is not worth the
/// ambiguity). Shared with the draft-rule test endpoint, so a draft is
/// judged by exactly the rule the publish will apply.
pub fn argument_path_ok(path: &str) -> bool {
    path.split('.').all(|segment| {
        !segment.is_empty()
            && !segment.bytes().all(|b| b.is_ascii_digit())
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// One `arg_rules` entry: `tool` (fnmatch over the bare tool name) +
/// `argument` (dotted path into the call's arguments) + `pattern` (regex) +
/// `action` (`block` | `log`, default `block`). A pattern that does not
/// compile is a config error — a bad regex must fail the load, never the
/// first request.
fn validate_arg_rule(input: &Value) -> Result<McpArgRule, VErrs> {
    let mut errs = VErrs::new("McpArgRule");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("McpArgRule", input));
        return Err(errs);
    };
    let tool = f_str(&mut errs, entries, "tool");
    let argument = f_str(&mut errs, entries, "argument");
    let pattern = f_str(&mut errs, entries, "pattern");
    let action = f_opt_enum(&mut errs, entries, "action", &["block", "log"])
        .unwrap_or_else(|| "block".to_string());
    extras(
        &mut errs,
        entries,
        &["tool", "argument", "pattern", "action"],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    let (tool, argument, pattern) = (
        tool.expect("tool"),
        argument.expect("argument"),
        pattern.expect("pattern"),
    );
    if tool.is_empty() {
        errs.push(VErr::value_error("tool must not be empty", input.clone()));
    }
    if argument.is_empty() || !argument_path_ok(&argument) {
        errs.push(VErr::value_error(
            "argument must be a dotted path of non-empty segments (letters, digits, '_', '-')",
            input.clone(),
        ));
    }
    if let Err(err) = crate::mcp_arg::compile_check(&pattern) {
        errs.push(VErr::value_error(
            format!("pattern does not compile: {err}"),
            input.clone(),
        ));
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(McpArgRule {
        tool,
        argument,
        pattern,
        action,
    })
}

pub fn validate_mcp(input: &Value) -> Result<McpConfig, VErrs> {
    validate_mcp_with_stdio(input, stdio_enabled())
}

/// The stdio gate, read once per process: the deployment owner's explicit
/// consent to run configured MCP servers as child processes on this host.
/// Without it a stdio server is a config error — at load, in a draft, and at
/// boot — so a config:write principal cannot turn command execution on by
/// themselves.
fn stdio_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("EINFACHLLM_ENABLE_MCP_STDIO")
            .ok()
            .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
    })
}

pub fn validate_mcp_with_stdio(input: &Value, stdio_allowed: bool) -> Result<McpConfig, VErrs> {
    let mut errs = VErrs::new("McpConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("McpConfig", input));
        return Err(errs);
    };
    let servers =
        f_opt_model_list(&mut errs, entries, "servers", validate_mcp_server).unwrap_or_default();
    extras(&mut errs, entries, &["servers"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let mut errs2 = VErrs::new("McpConfig");
    require_unique(
        &mut errs2,
        input,
        servers.iter().map(|s| s.id.clone()).collect(),
        "mcp server id",
    );
    if !errs2.is_empty() {
        return Err(errs2);
    }
    for server in &servers {
        if server.transport == "stdio" && !stdio_allowed {
            errs2.push(VErr::value_error(
                format!(
                    "mcp server {}: transport 'stdio' requires \
                     EINFACHLLM_ENABLE_MCP_STDIO=1 in the gateway's environment",
                    super::super::textfmt::quote(&server.id)
                ),
                input.clone(),
            ));
        }
    }
    if !errs2.is_empty() {
        return Err(errs2);
    }
    Ok(McpConfig { servers })
}

#[derive(Clone, Debug)]
pub struct McpConfig {
    pub servers: Vec<McpServer>,
}

#[derive(Clone, Debug)]
pub struct A2aAgent {
    pub id: String,
    pub region: String,
    pub base_url: String,
    pub card_url: Option<String>,
    pub api_key: Option<String>,
    pub message_price: Option<f64>,
    pub limit_policy: Option<String>,
}

const A2A_FIELDS: &[&str] = &[
    "id",
    "region",
    "base_url",
    "card_url",
    "api_key",
    "message_price",
    "limit_policy",
];

fn validate_a2a_agent(input: &Value) -> Result<A2aAgent, VErrs> {
    let mut errs = VErrs::new("A2aAgent");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("A2aAgent", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let region = f_region(&mut errs, entries, "region");
    let base_url = f_str(&mut errs, entries, "base_url");
    let card_url = f_nullable_str(&mut errs, entries, "card_url");
    let api_key = f_nullable_str(&mut errs, entries, "api_key");
    let message_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "message_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    extras(&mut errs, entries, A2A_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    let id = id.expect("id");
    if !mcp_id_ok(&id) {
        errs.push(VErr {
            loc: vec![Seg::Field("id".to_string())],
            msg: format!(
                "a2a agent id {} must match [a-z0-9][a-z0-9-]* (it is the /a2a/{{id}} path segment)",
                super::super::textfmt::quote(&id)
            ),
            kind: Kind::ValueError,
            input: key_of(entries, "id").cloned().or_else(|| Some(Value::Str(id.clone()))),
        });
        return Err(errs);
    }
    if message_price.is_some_and(|p| !p.is_finite()) {
        errs.push(VErr::value_error(
            format!(
                "a2a agent {}: message_price must be finite",
                super::super::textfmt::quote(&id)
            ),
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(A2aAgent {
        id,
        region: region.expect("region"),
        base_url: base_url.expect("base_url"),
        card_url,
        api_key,
        message_price,
        limit_policy,
    })
}

#[derive(Clone, Debug)]
pub struct A2aConfig {
    pub agents: Vec<A2aAgent>,
}

pub fn validate_a2a(input: &Value) -> Result<A2aConfig, VErrs> {
    let mut errs = VErrs::new("A2aConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("A2aConfig", input));
        return Err(errs);
    };
    let agents =
        f_opt_model_list(&mut errs, entries, "agents", validate_a2a_agent).unwrap_or_default();
    extras(&mut errs, entries, &["agents"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let mut errs2 = VErrs::new("A2aConfig");
    require_unique(
        &mut errs2,
        input,
        agents.iter().map(|a| a.id.clone()).collect(),
        "a2a agent id",
    );
    if !errs2.is_empty() {
        return Err(errs2);
    }
    Ok(A2aConfig { agents })
}

// ---------------------------------------------------------------------------
// models.yaml
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ModelMapping {
    pub name: String,
    /// A one-line note for the catalog (`/v1/models`, the admin catalog):
    /// what the model is for. Optional; never read by routing.
    pub description: Option<String>,
    pub provider: String,
    pub upstream_model: String,
    pub input_price: Option<f64>,
    pub output_price: Option<f64>,
    /// Per-token-kind prices, per 1M: cached prompt tokens (else
    /// `input_price * cache_ratio`), cache writes (else `input_price`) and
    /// reasoning tokens (else `output_price`).
    pub cached_input_price: Option<f64>,
    pub cache_write_price: Option<f64>,
    pub reasoning_output_price: Option<f64>,
    #[allow(dead_code)]
    pub context_length: Option<i64>,
    #[allow(dead_code)]
    pub max_output_tokens: Option<i64>,
    pub reference_input_price: Option<f64>,
    #[allow(dead_code)]
    pub reference_output_price: Option<f64>,
    /// A `budget` policy capping this model's money windows.
    pub budget_policy: Option<String>,
    /// A flat-rate subscription model: its per-token prices are 0 because
    /// billing happens outside the gateway. Informational — the catalog and
    /// the config editor carry it; routing never reads it.
    pub subscription: bool,
    pub access_groups: Vec<String>,
    pub limit_policy: Option<String>,
    #[allow(dead_code)]
    pub capabilities: Vec<String>,
    #[allow(dead_code)]
    pub parameter_override: Vec<(Value, Value)>,
    #[allow(dead_code)]
    pub parameter_drop: Vec<String>,
}

const MODEL_FIELDS: &[&str] = &[
    "name",
    "description",
    "provider",
    "upstream_model",
    "input_price",
    "output_price",
    "cached_input_price",
    "cache_write_price",
    "reasoning_output_price",
    "context_length",
    "max_output_tokens",
    "reference_input_price",
    "reference_output_price",
    "subscription",
    "access_groups",
    "limit_policy",
    "budget_policy",
    "capabilities",
    "parameter_override",
    "parameter_drop",
];

/// The `capabilities` a model entry may declare. The router demotes a
/// target that declares some but lacks one a request needs; the feature
/// endpoints refuse a target that declares some but not theirs.
///
/// Not all of these are chat features: `embeddings`, `rerank`,
/// `transcriptions`, `speech` and `images` name a wire endpoint the target
/// serves, and `responses` says an OpenAI-protocol target answers
/// `/v1/responses` natively. Declaring `responses` is how a model keeps its
/// other declared capabilities (which demote it for chat parameters it does not
/// support) while still getting the Responses passthrough rather than the
/// Responses ↔ Chat translation (`responses_native` in `proxy.rs`). Leaving
/// `capabilities` empty reaches the endpoint natively too, at the cost of
/// declaring nothing about the model.
pub const CAPABILITIES: &[&str] = &[
    "tools",
    "vision",
    "json_schema",
    "reasoning",
    "audio",
    "embeddings",
    "rerank",
    "transcriptions",
    "speech",
    "images",
    "responses",
];

const RESERVED_PARAMS: &[&str] = &["model", "stream", "messages", "input", "query", "documents"];

fn validate_model_mapping(input: &Value) -> Result<ModelMapping, VErrs> {
    let mut errs = VErrs::new("ModelMapping");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ModelMapping", input));
        return Err(errs);
    };
    let name = f_str_min(&mut errs, entries, "name", 1);
    let description = f_nullable_str(&mut errs, entries, "description");
    let provider = f_str_min(&mut errs, entries, "provider", 1);
    let upstream_model = f_str_min(&mut errs, entries, "upstream_model", 1);
    let input_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "input_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let output_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "output_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let mut price = |name: &str| {
        f_nullable_f64_bounded(
            &mut errs,
            entries,
            name,
            Bounds {
                ge: Some(0.0),
                ..Bounds::default()
            },
        )
    };
    let cached_input_price = price("cached_input_price");
    let cache_write_price = price("cache_write_price");
    let reasoning_output_price = price("reasoning_output_price");
    let context_length =
        f_nullable_i64_bound(&mut errs, entries, "context_length", Some(1), None, None);
    let max_output_tokens =
        f_nullable_i64_bound(&mut errs, entries, "max_output_tokens", Some(1), None, None);
    let reference_input_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "reference_input_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let reference_output_price = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "reference_output_price",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    let subscription = f_opt_bool(&mut errs, entries, "subscription").unwrap_or(false);
    let access_groups = f_opt_str_list(&mut errs, entries, "access_groups").unwrap_or_default();
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    let budget_policy = f_nullable_str(&mut errs, entries, "budget_policy");
    // `list[Capability]`: each item is an enum value (not a plain str).
    let mut capabilities: Vec<String> = Vec::new();
    if let Some(items) = key_of(entries, "capabilities").and_then(|c| c.as_list()) {
        for (i, item) in items.iter().enumerate() {
            match item {
                Value::Str(s) if CAPABILITIES.contains(&s.as_str()) => capabilities.push(s.clone()),
                other => errs.push(VErr {
                    loc: vec![Seg::Field("capabilities".to_string()), Seg::Index(i)],
                    msg: String::new(),
                    kind: Kind::Enum(CAPABILITIES.iter().map(|c| (*c).into()).collect()),
                    input: Some(other.clone()),
                }),
            }
        }
    } else if let Some(v) = key_of(entries, "capabilities") {
        if !matches!(v, Value::List(_)) {
            errs.push(VErr {
                loc: vec![Seg::Field("capabilities".to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(v.clone()),
            });
        }
    }
    let parameter_override: Vec<(Value, Value)> =
        f_opt_dict(&mut errs, entries, "parameter_override")
            .map(|pairs| {
                pairs
                    .into_iter()
                    .map(|(k, v)| (Value::Str(k), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
    let parameter_drop = f_opt_str_list(&mut errs, entries, "parameter_drop").unwrap_or_default();
    extras(&mut errs, entries, MODEL_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    // Field rules: reserved keys. The two rules run independently and both
    // errors are collected, so neither check
    // returns early on the other's behalf.
    let override_keys: Vec<String> = parameter_override
        .iter()
        .filter_map(|(k, _)| k.as_str().map(|s| s.to_string()))
        .collect();
    let mut reserved: Vec<String> = override_keys
        .iter()
        .filter(|k| RESERVED_PARAMS.contains(&k.as_str()))
        .cloned()
        .collect();
    if !reserved.is_empty() {
        reserved.sort();
        errs.push(VErr {
            loc: vec![Seg::Field("parameter_override".to_string())],
            msg: format!(
                "parameter_override must not set reserved key(s): {}",
                super::super::textfmt::quote_list(&reserved)
            ),
            kind: Kind::ValueError,
            input: Some(
                key_of(entries, "parameter_override")
                    .cloned()
                    .unwrap_or(Value::Null),
            ),
        });
    }
    let mut reserved: Vec<String> = parameter_drop
        .iter()
        .filter(|k| RESERVED_PARAMS.contains(&k.as_str()))
        .cloned()
        .collect();
    if !reserved.is_empty() {
        reserved.sort();
        errs.push(VErr {
            loc: vec![Seg::Field("parameter_drop".to_string())],
            msg: format!(
                "parameter_drop must not name reserved key(s): {}",
                super::super::textfmt::quote_list(&reserved)
            ),
            kind: Kind::ValueError,
            input: Some(
                key_of(entries, "parameter_drop")
                    .cloned()
                    .unwrap_or(Value::Null),
            ),
        });
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(ModelMapping {
        name: name.expect("name"),
        description,
        provider: provider.expect("provider"),
        upstream_model: upstream_model.expect("upstream_model"),
        input_price,
        output_price,
        cached_input_price,
        cache_write_price,
        reasoning_output_price,
        context_length,
        max_output_tokens,
        reference_input_price,
        reference_output_price,
        subscription,
        access_groups,
        limit_policy,
        budget_policy,
        capabilities,
        parameter_override,
        parameter_drop,
    })
}

#[derive(Clone, Debug)]
pub struct AliasTarget {
    #[allow(dead_code)]
    pub model: String,
    #[allow(dead_code)]
    pub weight: i64,
    /// Under `routing: decision`, which requests this target is for: the
    /// text the decision model chooses by.
    pub when: Option<String>,
}

fn validate_alias_target(input: &Value) -> Result<AliasTarget, VErrs> {
    let mut errs = VErrs::new("AliasTarget");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AliasTarget", input));
        return Err(errs);
    };
    let model = f_str_min(&mut errs, entries, "model", 1);
    let weight =
        f_opt_i64_bound(&mut errs, entries, "weight", Some(1), None, Some(U32_MAX)).unwrap_or(1);
    let when = f_nullable_str_min(&mut errs, entries, "when", 1);
    extras(&mut errs, entries, &["model", "weight", "when"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(AliasTarget {
        model: model.expect("model"),
        weight,
        when,
    })
}

#[derive(Clone, Debug, Default)]
pub struct AliasPolicy {
    #[allow(dead_code)]
    pub fallback: bool,
    #[allow(dead_code)]
    pub local_first: bool,
    #[allow(dead_code)]
    pub session_affinity: bool,
}

fn validate_alias_policy(input: &Value) -> Result<AliasPolicy, VErrs> {
    let mut errs = VErrs::new("AliasPolicy");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AliasPolicy", input));
        return Err(errs);
    };
    // `allow_non_eu` was the alias's own sovereignty ceiling before regions
    // became continents; the organization's region list is the only ceiling
    // now. A stored or seeded alias may still carry it: accepted, ignored.
    let _ = f_opt_bool(&mut errs, entries, "allow_non_eu");
    let fallback = f_opt_bool(&mut errs, entries, "fallback").unwrap_or(false);
    let local_first = f_opt_bool(&mut errs, entries, "local_first").unwrap_or(false);
    let session_affinity = f_opt_bool(&mut errs, entries, "session_affinity").unwrap_or(false);
    extras(
        &mut errs,
        entries,
        &[
            "allow_non_eu",
            "fallback",
            "local_first",
            "session_affinity",
        ],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(AliasPolicy {
        fallback,
        local_first,
        session_affinity,
    })
}

/// `routing: decision`: the decision model that picks the target.
#[derive(Clone, Debug)]
pub struct AliasDecision {
    /// A `models` entry whose server answers `POST /v1/systemone`.
    pub model: String,
    /// The question put to it; `None` = the gateway's own wording.
    pub instructions: Option<String>,
    /// How long a request waits for the decision before config order applies.
    pub timeout_seconds: f64,
    /// Answers below this confidence are ignored; `None` = every answer counts.
    pub min_confidence: Option<f64>,
}

fn validate_alias_decision(input: &Value) -> Result<AliasDecision, VErrs> {
    let mut errs = VErrs::new("AliasDecision");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AliasDecision", input));
        return Err(errs);
    };
    let model = f_str_min(&mut errs, entries, "model", 1);
    let instructions = f_nullable_str_min(&mut errs, entries, "instructions", 1);
    let timeout_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(30.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(1.0);
    let min_confidence = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "min_confidence",
        Bounds {
            ge: Some(0.0),
            le: Some(1.0),
            ..Bounds::default()
        },
    );
    extras(
        &mut errs,
        entries,
        &["model", "instructions", "timeout_seconds", "min_confidence"],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(AliasDecision {
        model: model.expect("model"),
        instructions,
        timeout_seconds,
        min_confidence,
    })
}

/// What `routing: decision` needs, and what only means something under it.
fn decision_problem(
    routing: &str,
    decision: Option<&AliasDecision>,
    targets: &[AliasTarget],
    policy: &AliasPolicy,
) -> Option<String> {
    if routing != "decision" {
        if decision.is_some() {
            return Some("sets `decision`, which requires `routing: decision`".into());
        }
        if targets.iter().any(|t| t.when.is_some()) {
            return Some("sets `when` on a target, which requires `routing: decision`".into());
        }
        return None;
    }
    let Some(decision) = decision else {
        return Some("has `routing: decision` but no `decision.model`".into());
    };
    if targets.len() < 2 {
        return Some("has `routing: decision` but fewer than two targets to choose from".into());
    }
    let undescribed = targets
        .iter()
        .find(|t| t.when.as_deref().is_none_or(|w| w.trim().is_empty()));
    if let Some(target) = undescribed {
        return Some(format!(
            "has `routing: decision` but target {} has no `when` to choose it by",
            super::super::textfmt::quote(&target.model)
        ));
    }
    if targets.iter().any(|t| t.model == decision.model) {
        return Some(format!(
            "lists its decision model {} as a target",
            super::super::textfmt::quote(&decision.model)
        ));
    }
    // It picks the leader itself and would overrule the decision.
    if policy.local_first {
        return Some("has `routing: decision`, which cannot be combined with `local_first`".into());
    }
    None
}

#[derive(Clone, Debug)]
pub struct Alias {
    pub name: String,
    /// As on a model entry: a catalog note, never read by routing.
    pub description: Option<String>,
    pub targets: Vec<AliasTarget>,
    pub routing: String,
    /// Set exactly when `routing` is `decision`.
    pub decision: Option<AliasDecision>,
    /// A limit policy (a Policies-page record) capping this alias's
    /// per-minute traffic: the client dispatches the alias name, so the
    /// model-scope buckets follow it, not the targets'.
    pub limit_policy: Option<String>,
    /// A `budget` policy capping this alias's money windows.
    pub budget_policy: Option<String>,
    #[allow(dead_code)]
    pub policy: AliasPolicy,
}

/// What to write instead of a strategy that no longer exists. Stored aliases
/// were migrated; a script or a seed file may still send the old name.
fn removed_routing(value: &Value) -> Option<String> {
    let Value::Str(name) = value else {
        return None;
    };
    let instead = match name.as_str() {
        "round_robin" | "least_busy" | "latency" => "use `balanced`",
        "cost" => "use `priority` and list the cheapest target first",
        _ => return None,
    };
    Some(format!("`routing: {name}` no longer exists: {instead}"))
}

fn validate_alias(input: &Value) -> Result<Alias, VErrs> {
    let mut errs = VErrs::new("Alias");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("Alias", input));
        return Err(errs);
    };
    let name = f_str_min(&mut errs, entries, "name", 1);
    let description = f_nullable_str(&mut errs, entries, "description");
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    let budget_policy = f_nullable_str(&mut errs, entries, "budget_policy");
    // `targets` has a mode="before" coercion: plain strings become targets.
    let targets_raw = key_of(entries, "targets").cloned();
    let targets = match targets_raw {
        Some(Value::List(items)) => {
            let coerced: Vec<Value> = items
                .into_iter()
                .map(|item| match item {
                    Value::Str(s) => Value::Dict(vec![(Value::Str("model".into()), Value::Str(s))]),
                    other => other,
                })
                .collect();
            model_list_value(
                &mut errs,
                "targets",
                Some(1),
                &Value::List(coerced),
                validate_alias_target,
            )
        }
        Some(ref other) => {
            errs.push(VErr {
                loc: vec![Seg::Field("targets".to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            None
        }
        None => {
            errs.push(missing_err(entries, "targets"));
            None
        }
    };
    if let Some(message) = key_of(entries, "routing").and_then(removed_routing) {
        errs.push(VErr::value_error(message, input.clone()));
        return Err(errs);
    }
    let routing = f_opt_enum(
        &mut errs,
        entries,
        "routing",
        &["priority", "balanced", "weighted", "decision"],
    )
    .unwrap_or_else(|| "priority".to_string());
    let decision = f_nullable_model(
        &mut errs,
        entries,
        "decision",
        "AliasDecision",
        validate_alias_decision,
    );
    let policy = f_model(
        &mut errs,
        entries,
        "policy",
        "AliasPolicy",
        validate_alias_policy,
    )
    .unwrap_or_default();
    extras(
        &mut errs,
        entries,
        &[
            "name",
            "description",
            "targets",
            "routing",
            "decision",
            "limit_policy",
            "budget_policy",
            "policy",
        ],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    let name = name.expect("name");
    let targets = targets.expect("targets");
    if routing != "weighted" && targets.iter().any(|t| t.weight != 1) {
        errs.push(VErr::value_error(
            format!(
                "alias {} sets target weights but routing is {} — weights require `routing: weighted`",
                super::super::textfmt::quote(&name),
                super::super::textfmt::quote(&routing)
            ),
            input.clone(),
        ));
        return Err(errs);
    }
    if let Some(problem) = decision_problem(&routing, decision.as_ref(), &targets, &policy) {
        errs.push(VErr::value_error(
            format!("alias {} {problem}", super::super::textfmt::quote(&name)),
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(Alias {
        name,
        description,
        targets,
        routing,
        decision,
        limit_policy,
        budget_policy,
        policy,
    })
}

#[derive(Clone, Debug)]
pub struct ModelsConfig {
    pub models: Vec<ModelMapping>,
    pub aliases: Vec<Alias>,
}

pub fn validate_models(input: &Value) -> Result<ModelsConfig, VErrs> {
    let mut errs = VErrs::new("ModelsConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ModelsConfig", input));
        return Err(errs);
    };
    let models = f_model_list(
        &mut errs,
        entries,
        "models",
        Some(1),
        validate_model_mapping,
    );
    let aliases =
        f_opt_model_list(&mut errs, entries, "aliases", validate_alias).unwrap_or_default();
    extras(&mut errs, entries, &["models", "aliases"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let models = models.expect("models");
    // The combined model rule: one error at a time, in a fixed order.
    let mut verrs = VErrs::new("ModelsConfig");
    require_unique(
        &mut verrs,
        input,
        models.iter().map(|m| m.name.clone()).collect(),
        "model name",
    );
    if verrs.is_empty() {
        require_unique(
            &mut verrs,
            input,
            aliases.iter().map(|a| a.name.clone()).collect(),
            "alias name",
        );
    }
    if verrs.is_empty() {
        'outer: for alias in &aliases {
            if models.iter().any(|m| m.name == alias.name) {
                verrs.push(VErr::value_error(
                    format!(
                        "alias {} collides with a model name",
                        super::super::textfmt::quote(&alias.name)
                    ),
                    input.clone(),
                ));
                break;
            }
            // A team's `models` entry naming a group expands to the group's
            // models, so a group sharing an alias's name would make the alias
            // impossible to grant (a same-named *model* is the documented
            // shadowing; an alias is not in any group).
            if models
                .iter()
                .any(|m| m.access_groups.iter().any(|g| g == &alias.name))
            {
                verrs.push(VErr::value_error(
                    format!(
                        "alias {} collides with an access group name",
                        super::super::textfmt::quote(&alias.name)
                    ),
                    input.clone(),
                ));
                break;
            }
            if let Some(decision) = &alias.decision {
                if !models.iter().any(|m| m.name == decision.model) {
                    verrs.push(VErr::value_error(
                        format!(
                            "alias {} names unknown decision model {}",
                            super::super::textfmt::quote(&alias.name),
                            super::super::textfmt::quote(&decision.model)
                        ),
                        input.clone(),
                    ));
                    break;
                }
            }
            for (i, target) in alias.targets.iter().enumerate() {
                if !models.iter().any(|m| m.name == target.model) {
                    let reason = if aliases.iter().any(|a| a.name == target.model) {
                        "targets alias"
                    } else {
                        "targets unknown model"
                    };
                    verrs.push(VErr::value_error(
                        format!(
                            "alias {} {reason} {}",
                            super::super::textfmt::quote(&alias.name),
                            super::super::textfmt::quote(&target.model)
                        ),
                        input.clone(),
                    ));
                    break 'outer;
                }
                if alias.targets[..i].iter().any(|t| t.model == target.model) {
                    verrs.push(VErr::value_error(
                        format!(
                            "alias {} lists target {} more than once",
                            super::super::textfmt::quote(&alias.name),
                            super::super::textfmt::quote(&target.model)
                        ),
                        input.clone(),
                    ));
                    break 'outer;
                }
            }
        }
    }
    if !verrs.is_empty() {
        return Err(verrs);
    }
    Ok(ModelsConfig { models, aliases })
}

/// Optional `str` with `min_length` (`StringTooShort`).
pub fn f_opt_str_min(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    min: usize,
) -> Option<String> {
    let v = key_of(entries, name)?;
    str_min_value(errs, name, min, v)
}

/// Nullable `str | None` with `min_length`: an explicit YAML `null` is the
/// field's `None`.
pub fn f_nullable_str_min(
    errs: &mut VErrs,
    entries: &Entries,
    name: &str,
    min: usize,
) -> Option<String> {
    let v = key_of(entries, name)?;
    if matches!(v, Value::Null) {
        return None;
    }
    str_min_value(errs, name, min, v)
}

fn str_min_value(errs: &mut VErrs, name: &str, min: usize, v: &Value) -> Option<String> {
    let s = match coerce_str(v) {
        Ok(s) => s,
        Err(res) => {
            push_field_err(errs, name, v, res);
            return None;
        }
    };
    if s.chars().count() < min {
        errs.push(VErr {
            loc: vec![Seg::Field(name.to_string())],
            msg: String::new(),
            kind: Kind::StringTooShort(min),
            input: Some(v.clone()),
        });
        return None;
    }
    Some(s.to_string())
}

// ---------------------------------------------------------------------------
// tenancy.yaml
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Organization {
    pub id: String,
    #[allow(dead_code)]
    pub name: String,
    /// The org's own region list (`crate::region`); `None` follows the
    /// deployment's `open_regions`. A seed's legacy `allow_non_eu: true`
    /// reads as every continent, what it allowed before regions were
    /// continents.
    pub allowed_regions: Option<Vec<String>>,
    /// The org's `budget` policy reference (its money windows).
    pub budget_policy: Option<String>,
    /// The org's rate-policy reference.
    pub limit_policy: Option<String>,
}

pub fn validate_organization(input: &Value) -> Result<Organization, VErrs> {
    let mut errs = VErrs::new("Organization");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("Organization", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let name = f_str(&mut errs, entries, "name");
    let allow_non_eu = f_opt_bool(&mut errs, entries, "allow_non_eu").unwrap_or(false);
    // `null` (what the seed export writes for an org that follows the
    // deployment default) is the same as leaving the field out.
    let mut allowed_regions = match key_of(entries, "allowed_regions") {
        Some(Value::Null) => None,
        _ => f_opt_str_list(&mut errs, entries, "allowed_regions"),
    };
    if let Some(names) = &allowed_regions {
        for (i, name) in names.iter().enumerate() {
            if !crate::region::OPENABLE.contains(&name.as_str()) {
                errs.push(VErr {
                    loc: vec![Seg::Field("allowed_regions".to_string()), Seg::Index(i)],
                    msg: String::new(),
                    kind: Kind::Enum(
                        crate::region::OPENABLE
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                    ),
                    input: Some(Value::Str(name.clone())),
                });
            }
        }
    } else if allow_non_eu {
        allowed_regions = Some(
            crate::region::OPENABLE
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
    }
    let budget_policy = f_nullable_str(&mut errs, entries, "budget_policy");
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    extras(
        &mut errs,
        entries,
        &[
            "id",
            "name",
            "allow_non_eu",
            "allowed_regions",
            "budget_policy",
            "limit_policy",
        ],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(Organization {
        id: id.expect("id"),
        name: name.expect("name"),
        allowed_regions,
        budget_policy,
        limit_policy,
    })
}

#[derive(Clone, Debug)]
pub struct Team {
    pub id: String,
    pub org: String,
    #[allow(dead_code)]
    pub name: String,
    pub limit_policy: Option<String>,
    pub guardrail_policy: Option<String>,
    pub allowed_models: Vec<String>,
    #[allow(dead_code)]
    pub member_limit_policy: Option<String>,
    /// The team's own `budget` policy reference and its per-member one.
    pub budget_policy: Option<String>,
    pub member_budget_policy: Option<String>,
    #[allow(dead_code)]
    pub use_case: Option<String>,
    #[allow(dead_code)]
    pub risk_class: Option<String>,
    #[allow(dead_code)]
    pub annex_iii: bool,
    #[allow(dead_code)]
    pub owner: Option<String>,
    #[allow(dead_code)]
    pub contact: Option<String>,
    #[allow(dead_code)]
    pub audit_content: bool,
    /// The team's consent to export captured content to the Langfuse mirror.
    /// Team-only: no key-level counterpart exists, so no single key can widen
    /// what the team keeps local.
    pub allow_content_export_langfuse: bool,
}

const TEAM_FIELDS: &[&str] = &[
    "id",
    "org",
    "name",
    "limit_policy",
    "guardrail_policy",
    "allowed_models",
    "member_limit_policy",
    "budget_policy",
    "member_budget_policy",
    "use_case",
    "risk_class",
    "annex_iii",
    "owner",
    "contact",
    "audit_content",
    "allow_content_export_langfuse",
];

/// Team fields an older release accepted; see [`validate_team`].
pub const REMOVED_TEAM_LIMITS: &[&str] = &["rpm_limit", "tpm_limit", "mcp_rpm_limit"];

/// The inline money columns that became `budget` policies. Named separately
/// from the per-minute removals so the refusal says where the *money* went:
/// a team's own `budget_limit` and its per-member `member_budget` (+ period)
/// are `budget_policy` / `member_budget_policy` references now.
pub const REMOVED_TEAM_BUDGETS: &[&str] =
    &["budget_limit", "member_budget", "member_budget_period"];

/// The org's inline money column, now a `budget_policy` reference.
pub const REMOVED_ORG_BUDGETS: &[&str] = &["budget_limit", "clear_budget_limit"];

pub fn validate_team(input: &Value) -> Result<Team, VErrs> {
    let mut errs = VErrs::new("Team");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("Team", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let org = f_str(&mut errs, entries, "org");
    let name = f_str(&mut errs, entries, "name");
    // The per-minute team ceilings are limit policies now. Said by name
    // rather than as an unknown field, so a seed or a tenancy sync written
    // for an older release tells its author what to change.
    for field in REMOVED_TEAM_LIMITS {
        if let Some(value) = key_of(entries, field) {
            errs.push(VErr::value_error(
                format!(
                    "team field {field} was removed: per-minute ceilings are limit \
                     policies — reference one with limit_policy"
                ),
                value.clone(),
            ));
        }
    }
    // The inline money columns are budget policies now. Refused by name, with
    // an explanation, like the per-minute removals above.
    for field in REMOVED_TEAM_BUDGETS {
        if let Some(value) = key_of(entries, field) {
            errs.push(VErr::value_error(
                format!(
                    "team field {field} was removed: money ceilings are budget policies \
                     — reference one with budget_policy"
                ),
                value.clone(),
            ));
        }
    }
    let limit_policy = f_nullable_str(&mut errs, entries, "limit_policy");
    let guardrail_policy = f_nullable_str(&mut errs, entries, "guardrail_policy");
    let allowed_models = f_opt_str_list(&mut errs, entries, "allowed_models").unwrap_or_default();
    let budget_policy = f_nullable_str(&mut errs, entries, "budget_policy");
    let member_budget_policy = f_nullable_str(&mut errs, entries, "member_budget_policy");
    let member_limit_policy = f_nullable_str(&mut errs, entries, "member_limit_policy");
    let use_case = f_nullable_str(&mut errs, entries, "use_case");
    let risk_class = f_nullable_enum(
        &mut errs,
        entries,
        "risk_class",
        &["high", "limited", "minimal"],
    );
    let annex_iii = f_opt_bool(&mut errs, entries, "annex_iii").unwrap_or(false);
    let owner = f_nullable_str(&mut errs, entries, "owner");
    let contact = f_nullable_str(&mut errs, entries, "contact");
    let audit_content = f_opt_bool(&mut errs, entries, "audit_content").unwrap_or(false);
    let allow_content_export_langfuse =
        f_opt_bool(&mut errs, entries, "allow_content_export_langfuse").unwrap_or(false);
    let known: Vec<&str> = TEAM_FIELDS
        .iter()
        .chain(REMOVED_TEAM_LIMITS)
        .chain(REMOVED_TEAM_BUDGETS)
        .copied()
        .collect();
    extras(&mut errs, entries, &known);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(Team {
        id: id.expect("id"),
        org: org.expect("org"),
        name: name.expect("name"),
        limit_policy,
        guardrail_policy,
        allowed_models,
        member_limit_policy,
        budget_policy,
        member_budget_policy,
        use_case,
        risk_class,
        annex_iii,
        owner,
        contact,
        audit_content,
        allow_content_export_langfuse,
    })
}

/// One team a user belongs to: a bare team id or `{id, role}`.
#[derive(Clone, Debug)]
pub enum TeamRef {
    Name(String),
    Member { id: String, role: Option<String> },
}

impl TeamRef {
    pub fn id(&self) -> &str {
        match self {
            TeamRef::Name(id) | TeamRef::Member { id, .. } => id,
        }
    }

    pub fn role(&self) -> Option<&str> {
        match self {
            TeamRef::Name(_) => None,
            TeamRef::Member { role, .. } => role.as_deref(),
        }
    }
}

fn validate_team_membership(input: &Value) -> Result<(String, Option<String>), VErrs> {
    let mut errs = VErrs::new("TeamMembership");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("TeamMembership", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let role = f_nullable_str(&mut errs, entries, "role");
    extras(&mut errs, entries, &["id", "role"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok((id.expect("id"), role))
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: String,
    pub org: String,
    pub type_: String,
    pub role: String,
    pub email: Option<String>,
    pub teams: Vec<TeamRef>,
    /// Marks a service user as an agent (agent identity). `None`: the file
    /// says nothing about it, and a sync leaves an existing mark alone.
    pub agent: Option<UserAgent>,
}

/// The agent row of a declared service user: who answers for it, the A2A
/// agent it is reachable as, a description, and whose members may delegate
/// to it (Stage B).
#[derive(Clone, Debug, PartialEq)]
pub struct UserAgent {
    pub owner: String,
    pub a2a_agent: Option<String>,
    pub description: Option<String>,
    pub delegation_teams: Vec<String>,
    /// Stage C: the agent acts only within a chain.
    pub chain_only: bool,
}

/// The longest agent description accepted, in characters (the admin API's
/// bound).
pub const AGENT_DESCRIPTION_MAX: usize = 1000;

const USER_AGENT_FIELDS: &[&str] = &[
    "owner",
    "a2a_agent",
    "description",
    "delegation_teams",
    "chain_only",
];

fn validate_user_agent(input: &Value) -> Result<UserAgent, VErrs> {
    let mut errs = VErrs::new("UserAgent");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("UserAgent", input));
        return Err(errs);
    };
    let owner = f_str(&mut errs, entries, "owner");
    let a2a_agent = f_nullable_str(&mut errs, entries, "a2a_agent");
    let description = f_nullable_str(&mut errs, entries, "description");
    let delegation_teams =
        f_opt_str_list(&mut errs, entries, "delegation_teams").unwrap_or_default();
    let chain_only = f_opt_bool(&mut errs, entries, "chain_only").unwrap_or(false);
    extras(&mut errs, entries, USER_AGENT_FIELDS);
    // The admin API's rule (`agent_fields_shape`), so the seed stores nothing
    // the API would refuse.
    if let Some(text) = &description {
        if text.chars().count() > AGENT_DESCRIPTION_MAX
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            errs.push(VErr::value_error(
                format!(
                    "an agent description is at most {AGENT_DESCRIPTION_MAX} characters, \
                     without control characters other than line breaks"
                ),
                input.clone(),
            ));
        }
    }
    if errs.is_empty() {
        require_unique(
            &mut errs,
            input,
            delegation_teams.clone(),
            "delegation team",
        );
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(UserAgent {
        owner: owner.expect("owner"),
        a2a_agent,
        description,
        delegation_teams,
        chain_only,
    })
}

impl User {
    pub fn team_ids(&self) -> Vec<String> {
        self.teams.iter().map(|t| t.id().to_string()).collect()
    }
}

const USER_FIELDS: &[&str] = &["id", "org", "type", "role", "email", "teams", "agent"];

pub fn validate_user(input: &Value) -> Result<User, VErrs> {
    let mut errs = VErrs::new("User");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("User", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let org = f_str(&mut errs, entries, "org");
    let type_ = f_opt_enum(&mut errs, entries, "type", &["human", "service"])
        .unwrap_or_else(|| "human".into());
    let role = f_opt_str(&mut errs, entries, "role").unwrap_or_else(|| "member".to_string());
    let email = f_nullable_email(&mut errs, entries, "email");
    let teams = teams_value(&mut errs, entries);
    let agent = f_nullable_model(
        &mut errs,
        entries,
        "agent",
        "UserAgent",
        validate_user_agent,
    );
    extras(&mut errs, entries, USER_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    let user = User {
        id: id.expect("id"),
        org: org.expect("org"),
        type_,
        role,
        email,
        teams: teams.unwrap_or_default(),
        agent,
    };
    // An agent owning itself fails the owner rule in the cross references
    // (the owner must be human).
    if user.agent.is_some() && user.type_ != "service" {
        errs.push(VErr::value_error(
            format!(
                "user {}: an agent is a service user — set type to service",
                super::super::textfmt::quote(&user.id)
            ),
            input.clone(),
        ));
    }
    human_needs_email(
        &mut errs,
        input,
        &user.id,
        &user.type_,
        user.email.as_deref(),
    );
    if errs.is_empty() {
        require_unique(
            &mut errs,
            input,
            user.team_ids(),
            &format!(
                "team membership for user {}",
                super::super::textfmt::quote(&user.id)
            ),
        );
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(user)
}

fn human_needs_email(errs: &mut VErrs, input: &Value, id: &str, type_: &str, email: Option<&str>) {
    if type_ == "human" && email.is_none() {
        errs.push(VErr::value_error(
            format!(
                "human user {} must have an email",
                super::super::textfmt::quote(id)
            ),
            input.clone(),
        ));
    }
}

fn teams_value(errs: &mut VErrs, entries: &Entries) -> Option<Vec<TeamRef>> {
    let v = key_of(entries, "teams")?;
    let items = match v {
        Value::List(items) => items,
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field("teams".to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            return None;
        }
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        // A team name, or a membership object (`{id, role}`): an object's
        // own errors are reported at its fields; anything else is the item.
        match item {
            Value::Str(s) => out.push(TeamRef::Name(s.clone())),
            Value::Dict(_) => match validate_team_membership(item) {
                Ok((id, role)) => out.push(TeamRef::Member { id, role }),
                Err(child) => {
                    for mut err in child.errors {
                        err.loc.insert(0, Seg::Index(i));
                        err.loc.insert(0, Seg::Field("teams".to_string()));
                        errs.push(err);
                    }
                }
            },
            other => errs.push(VErr {
                loc: vec![Seg::Field("teams".to_string()), Seg::Index(i)],
                msg: "must be a team id or an {id, role} object".to_string(),
                kind: Kind::ValueError,
                input: Some(other.clone()),
            }),
        }
    }
    Some(out)
}

#[derive(Clone, Debug)]
pub struct TenancyConfig {
    pub organizations: Vec<Organization>,
    pub teams: Vec<Team>,
    pub users: Vec<User>,
}

pub fn validate_tenancy(input: &Value) -> Result<TenancyConfig, VErrs> {
    let mut errs = VErrs::new("TenancyConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("TenancyConfig", input));
        return Err(errs);
    };
    let organizations = f_model_list(
        &mut errs,
        entries,
        "organizations",
        Some(1),
        validate_organization,
    );
    let teams = f_opt_model_list(&mut errs, entries, "teams", validate_team).unwrap_or_default();
    let users = f_opt_model_list(&mut errs, entries, "users", validate_user).unwrap_or_default();
    extras(&mut errs, entries, &["organizations", "teams", "users"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let organizations = organizations.expect("organizations");
    // Cross references: one error at a time, in a fixed order.
    let mut verrs = VErrs::new("TenancyConfig");
    if let Some(err) = tenancy_refs_error(&organizations, &teams, &users, input) {
        verrs.push(err);
        return Err(verrs);
    }
    Ok(TenancyConfig {
        organizations,
        teams,
        users,
    })
}

/// The tenancy reference checks over already-constructed lists — the form
/// the team-file merge re-validates. Returns the first failure, if any.
pub fn tenancy_refs_error(
    organizations: &[Organization],
    teams: &[Team],
    users: &[User],
    input: &Value,
) -> Option<VErr> {
    let mut verrs = VErrs::new("TenancyConfig");
    require_unique(
        &mut verrs,
        input,
        organizations.iter().map(|o| o.id.clone()).collect(),
        "organization id",
    );
    if verrs.is_empty() {
        require_unique(
            &mut verrs,
            input,
            teams.iter().map(|t| t.id.clone()).collect(),
            "team id",
        );
    }
    if verrs.is_empty() {
        require_unique(
            &mut verrs,
            input,
            users.iter().map(|u| u.id.clone()).collect(),
            "user id",
        );
    }
    if let Some(err) = verrs.errors.into_iter().next() {
        return Some(err);
    }
    for team in teams {
        if !organizations.iter().any(|o| o.id == team.org) {
            return Some(VErr::value_error(
                format!(
                    "team {} references unknown org {}",
                    super::super::textfmt::quote(&team.id),
                    super::super::textfmt::quote(&team.org)
                ),
                input.clone(),
            ));
        }
    }
    for user in users {
        if !organizations.iter().any(|o| o.id == user.org) {
            return Some(VErr::value_error(
                format!(
                    "user {} references unknown org {}",
                    super::super::textfmt::quote(&user.id),
                    super::super::textfmt::quote(&user.org)
                ),
                input.clone(),
            ));
        }
        for team_id in user.team_ids() {
            let Some(team) = teams.iter().find(|t| t.id == team_id) else {
                return Some(VErr::value_error(
                    format!(
                        "user {} references unknown team {}",
                        super::super::textfmt::quote(&user.id),
                        super::super::textfmt::quote(&team_id)
                    ),
                    input.clone(),
                ));
            };
            if team.org != user.org {
                return Some(VErr::value_error(
                    format!(
                        "user {} in org {} cannot belong to team {} which belongs to org {}",
                        super::super::textfmt::quote(&user.id),
                        super::super::textfmt::quote(&user.org),
                        super::super::textfmt::quote(&team_id),
                        super::super::textfmt::quote(&team.org)
                    ),
                    input.clone(),
                ));
            }
        }
    }
    agent_refs_error(teams, users, input)
}

/// The agent blocks against the rest of the file: the owner is a human user
/// declared in the file, in the agent's org (the gateway's own owner rule);
/// every delegation team is a declared team of that org (like a membership);
/// an A2A agent is linked to at most one agent.
fn agent_refs_error(teams: &[Team], users: &[User], input: &Value) -> Option<VErr> {
    let quote = super::super::textfmt::quote;
    let mut linked: Vec<&str> = Vec::new();
    for user in users {
        let Some(agent) = &user.agent else {
            continue;
        };
        let owner = users.iter().find(|u| u.id == agent.owner);
        let refusal = match owner {
            None => Some(format!(
                "agent {} names owner {}, which is not a user of this file",
                quote(&user.id),
                quote(&agent.owner)
            )),
            Some(owner) if owner.org != user.org => Some(format!(
                "agent {} in org {} cannot be owned by {} of org {}",
                quote(&user.id),
                quote(&user.org),
                quote(&owner.id),
                quote(&owner.org)
            )),
            Some(owner) if owner.type_ != "human" => Some(format!(
                "agent {}: owner {} is not a human user",
                quote(&user.id),
                quote(&owner.id)
            )),
            Some(_) => None,
        };
        if let Some(message) = refusal {
            return Some(VErr::value_error(message, input.clone()));
        }
        for team_id in &agent.delegation_teams {
            let Some(team) = teams.iter().find(|t| &t.id == team_id) else {
                return Some(VErr::value_error(
                    format!(
                        "agent {} references unknown delegation team {}",
                        quote(&user.id),
                        quote(team_id)
                    ),
                    input.clone(),
                ));
            };
            if team.org != user.org {
                return Some(VErr::value_error(
                    format!(
                        "agent {} in org {} cannot take delegations from team {} which belongs to org {}",
                        quote(&user.id),
                        quote(&user.org),
                        quote(team_id),
                        quote(&team.org)
                    ),
                    input.clone(),
                ));
            }
        }
        if let Some(a2a) = agent.a2a_agent.as_deref() {
            if linked.contains(&a2a) {
                return Some(VErr::value_error(
                    format!("A2A agent {} is linked to two agents", quote(a2a)),
                    input.clone(),
                ));
            }
            linked.push(a2a);
        }
    }
    None
}

/// ``config/teams/<id>.yaml``: the parsed team file.
#[derive(Clone, Debug)]
pub struct TeamFile {
    pub team: Team,
    pub members: Vec<TeamMemberEntry>,
}

#[derive(Clone, Debug)]
pub struct TeamMemberEntry {
    pub id: String,
    pub type_: String,
    pub email: Option<String>,
    pub role: Option<String>,
}

fn validate_team_member(input: &Value) -> Result<TeamMemberEntry, VErrs> {
    let mut errs = VErrs::new("TeamMember");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("TeamMember", input));
        return Err(errs);
    };
    let id = f_str(&mut errs, entries, "id");
    let type_ = f_opt_enum(&mut errs, entries, "type", &["human", "service"])
        .unwrap_or_else(|| "human".into());
    let email = f_nullable_email(&mut errs, entries, "email");
    let role = f_nullable_str(&mut errs, entries, "role");
    extras(&mut errs, entries, &["id", "type", "email", "role"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    let id = id.expect("id");
    if type_ == "human" && email.is_none() {
        errs.push(VErr::value_error(
            format!(
                "human member {} must have an email",
                super::super::textfmt::quote(&id)
            ),
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(TeamMemberEntry {
        id,
        type_,
        email,
        role,
    })
}

pub fn validate_team_file(input: &Value) -> Result<TeamFile, VErrs> {
    // TeamFile = Team's fields + members.
    let mut errs = VErrs::new("TeamFile");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("TeamFile", input));
        return Err(errs);
    };
    let team_fields_only = entries
        .iter()
        .filter(|(k, _)| !matches!(k, Value::Str(s) if s == "members"))
        .cloned()
        .collect::<Entries>();
    let team = validate_team(&Value::Dict(team_fields_only)).map_err(|mut child| {
        // Relocate child errors verbatim (TeamFile re-declares Team's fields).
        child.model = "TeamFile".to_string();
        child
    })?;
    let members =
        f_opt_model_list(&mut errs, entries, "members", validate_team_member).unwrap_or_default();
    extras(&mut errs, entries, &[TEAM_FIELDS, &["members"]].concat());
    if !errs.is_empty() {
        return Err(errs);
    }
    let mut verrs = VErrs::new("TeamFile");
    require_unique(
        &mut verrs,
        input,
        members.iter().map(|m| m.id.clone()).collect(),
        &format!("member of team {}", super::super::textfmt::quote(&team.id)),
    );
    if !verrs.is_empty() {
        return Err(verrs);
    }
    Ok(TeamFile { team, members })
}

impl TeamFile {
    /// The canonical `User` entries: one membership each, org inherited.
    pub fn users(&self) -> Vec<User> {
        self.members
            .iter()
            .map(|m| User {
                id: m.id.clone(),
                org: self.team.org.clone(),
                type_: m.type_.clone(),
                role: "member".to_string(),
                email: m.email.clone(),
                teams: vec![TeamRef::Member {
                    id: self.team.id.clone(),
                    role: m.role.clone(),
                }],
                agent: None,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// settings: observability / audit / alerts sub-models
// ---------------------------------------------------------------------------

const CALLBACK_FIELDS: &[&str] = &[
    "enabled",
    "default_team_id",
    "batch_size",
    "max_queue",
    "flush_interval_ms",
    "stop_timeout_seconds",
];

/// `CallbackConfig`: one sink's switch and batching knobs. The Rust sinks
/// size themselves — the knobs are carried so a reload can report the
/// section as restart-only when they change, like the gateway does.
#[derive(Clone, Debug, PartialEq)]
pub struct CallbackConfig {
    pub enabled: bool,
    pub default_team_id: String,
    pub batch_size: i64,
    pub max_queue: i64,
    pub flush_interval_ms: i64,
    pub stop_timeout_seconds: Option<f64>,
}

impl Default for CallbackConfig {
    fn default() -> Self {
        CallbackConfig {
            enabled: true,
            default_team_id: "default".to_string(),
            batch_size: 100,
            max_queue: 10_000,
            flush_interval_ms: 200,
            stop_timeout_seconds: None,
        }
    }
}

fn validate_callback(input: &Value) -> Result<CallbackConfig, VErrs> {
    let mut errs = VErrs::new("CallbackConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("CallbackConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(true);
    let default_team_id =
        f_opt_str(&mut errs, entries, "default_team_id").unwrap_or_else(|| "default".into());
    let batch_size =
        f_opt_i64_bound(&mut errs, entries, "batch_size", Some(1), None, None).unwrap_or(100);
    let max_queue =
        f_opt_i64_bound(&mut errs, entries, "max_queue", Some(1), None, None).unwrap_or(10_000);
    let flush_interval_ms =
        f_opt_i64_bound(&mut errs, entries, "flush_interval_ms", Some(0), None, None)
            .unwrap_or(200);
    let stop_timeout_seconds = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "stop_timeout_seconds",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    );
    extras(&mut errs, entries, CALLBACK_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(CallbackConfig {
        enabled,
        default_team_id,
        batch_size,
        max_queue,
        flush_interval_ms,
        stop_timeout_seconds,
    })
}

const OTEL_FIELDS: &[&str] = &["enabled", "endpoint", "metrics", "traces", "propagate"];

#[derive(Clone, Debug, PartialEq)]
pub struct OtelExporterConfig {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub metrics: bool,
    pub traces: bool,
    /// Send a W3C `traceparent` to the upstream on every attempt while
    /// `traces` is on, so a provider that traces (vLLM, a sidecar) joins the
    /// request's trace. Off by default: the header is an identifier leaving
    /// for a third party.
    pub propagate: bool,
}

impl Default for OtelExporterConfig {
    fn default() -> Self {
        OtelExporterConfig {
            enabled: false,
            endpoint: None,
            metrics: true,
            traces: false,
            propagate: false,
        }
    }
}

fn validate_otel(input: &Value) -> Result<OtelExporterConfig, VErrs> {
    let mut errs = VErrs::new("OtelExporterConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("OtelExporterConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let endpoint = f_nullable_str_min(&mut errs, entries, "endpoint", 1);
    let metrics = f_opt_bool(&mut errs, entries, "metrics").unwrap_or(true);
    let traces = f_opt_bool(&mut errs, entries, "traces").unwrap_or(false);
    let propagate = f_opt_bool(&mut errs, entries, "propagate").unwrap_or(false);
    extras(&mut errs, entries, OTEL_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(OtelExporterConfig {
        enabled,
        endpoint,
        metrics,
        traces,
        propagate,
    })
}

const LANGFUSE_FIELDS: &[&str] = &[
    "enabled",
    "host",
    "public_key",
    "secret_key",
    "batch_size",
    "max_queue",
    "include_content",
];

#[derive(Clone, Debug, PartialEq)]
pub struct LangfuseExporterConfig {
    pub enabled: bool,
    pub host: String,
    pub public_key: Option<String>,
    pub secret_key: Option<String>,
    pub batch_size: i64,
    pub max_queue: i64,
    /// The deployment's switch for the content mirror: attach a captured,
    /// post-redaction prompt/response to the generation. Off by default; it
    /// is only half the gate (the team's `allow_content_export_langfuse`
    /// grant is the other), so capture alone never exports.
    pub include_content: bool,
}

impl Default for LangfuseExporterConfig {
    fn default() -> Self {
        LangfuseExporterConfig {
            enabled: false,
            host: "https://cloud.langfuse.com".to_string(),
            public_key: None,
            secret_key: None,
            batch_size: 50,
            max_queue: 10_000,
            include_content: false,
        }
    }
}

fn validate_langfuse(input: &Value) -> Result<LangfuseExporterConfig, VErrs> {
    let mut errs = VErrs::new("LangfuseExporterConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("LangfuseExporterConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let host = f_opt_str_min(&mut errs, entries, "host", 1)
        .unwrap_or_else(|| "https://cloud.langfuse.com".to_string());
    let public_key = f_nullable_str_min(&mut errs, entries, "public_key", 1);
    let secret_key = f_nullable_str_min(&mut errs, entries, "secret_key", 1);
    let batch_size =
        f_opt_i64_bound(&mut errs, entries, "batch_size", Some(1), None, None).unwrap_or(50);
    let max_queue =
        f_opt_i64_bound(&mut errs, entries, "max_queue", Some(1), None, None).unwrap_or(10_000);
    let include_content = f_opt_bool(&mut errs, entries, "include_content").unwrap_or(false);
    extras(&mut errs, entries, LANGFUSE_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    if enabled && (public_key.is_none() || secret_key.is_none()) {
        errs.push(VErr::value_error(
            "the langfuse exporter requires public_key and secret_key when enabled",
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(LangfuseExporterConfig {
        enabled,
        host,
        public_key,
        secret_key,
        batch_size,
        max_queue,
        include_content,
    })
}

const PROMETHEUS_FIELDS: &[&str] = &["enabled", "token", "require_auth"];

#[derive(Clone, Debug, PartialEq)]
pub struct PrometheusExporterConfig {
    pub enabled: bool,
    pub token: Option<String>,
    /// Whether `GET /metrics` needs `Authorization: Bearer <token>`. Defaults
    /// to true, including in `Default`, so an absent block stays closed.
    pub require_auth: bool,
}

impl Default for PrometheusExporterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token: None,
            require_auth: true,
        }
    }
}

fn validate_prometheus(input: &Value) -> Result<PrometheusExporterConfig, VErrs> {
    let mut errs = VErrs::new("PrometheusExporterConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("PrometheusExporterConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let token = f_nullable_str_min(&mut errs, entries, "token", 1);
    let require_auth = f_opt_bool(&mut errs, entries, "require_auth").unwrap_or(true);
    extras(&mut errs, entries, PROMETHEUS_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(PrometheusExporterConfig {
        enabled,
        token,
        require_auth,
    })
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExportersConfig {
    pub otel: OtelExporterConfig,
    pub langfuse: LangfuseExporterConfig,
    pub prometheus: PrometheusExporterConfig,
}

fn validate_exporters(input: &Value) -> Result<ExportersConfig, VErrs> {
    let mut errs = VErrs::new("ExportersConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ExportersConfig", input));
        return Err(errs);
    };
    let otel = f_model(
        &mut errs,
        entries,
        "otel",
        "OtelExporterConfig",
        validate_otel,
    )
    .unwrap_or_default();
    let langfuse = f_model(
        &mut errs,
        entries,
        "langfuse",
        "LangfuseExporterConfig",
        validate_langfuse,
    )
    .unwrap_or_default();
    let prometheus = f_model(
        &mut errs,
        entries,
        "prometheus",
        "PrometheusExporterConfig",
        validate_prometheus,
    )
    .unwrap_or_default();
    extras(&mut errs, entries, &["otel", "langfuse", "prometheus"]);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(ExportersConfig {
        otel,
        langfuse,
        prometheus,
    })
}

const S3_FIELDS: &[&str] = &[
    "enabled",
    "bucket",
    "endpoint_url",
    "region",
    "access_key_id",
    "secret_access_key",
    "prefix",
    "format",
    "compress",
    "interval_seconds",
    "lag_seconds",
];

/// `S3ExportConfig` / `AuditArchiveConfig`: one periodic archive. The two
/// differ only in their defaults (`usage/` hourly vs. `audit/` daily).
#[derive(Clone, Debug, PartialEq)]
pub struct S3ExportConfig {
    pub enabled: bool,
    pub bucket: Option<String>,
    pub endpoint_url: Option<String>,
    pub region: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub prefix: String,
    pub format: String,
    pub compress: bool,
    pub interval_seconds: f64,
    pub lag_seconds: f64,
}

/// The archive-shaped defaults (`prefix`, `interval_seconds`) by model name.
fn s3_defaults(model: &str) -> (&'static str, f64) {
    if model == "AuditArchiveConfig" {
        ("audit/", 86_400.0)
    } else {
        ("usage/", 3600.0)
    }
}

impl S3ExportConfig {
    fn default_for(model: &str) -> Self {
        let (prefix, interval) = s3_defaults(model);
        S3ExportConfig {
            enabled: false,
            bucket: None,
            endpoint_url: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
            prefix: prefix.to_string(),
            format: "jsonl".to_string(),
            compress: true,
            interval_seconds: interval,
            lag_seconds: 900.0,
        }
    }
}

fn validate_s3_export(model: &'static str, input: &Value) -> Result<S3ExportConfig, VErrs> {
    let mut errs = VErrs::new(model);
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err(model, input));
        return Err(errs);
    };
    let (default_prefix, default_interval) = s3_defaults(model);
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let bucket = f_nullable_str_min(&mut errs, entries, "bucket", 1);
    let endpoint_url = f_nullable_str(&mut errs, entries, "endpoint_url");
    let region = f_nullable_str(&mut errs, entries, "region");
    let access_key_id = f_nullable_str(&mut errs, entries, "access_key_id");
    let secret_access_key = f_nullable_str(&mut errs, entries, "secret_access_key");
    let prefix = f_opt_str(&mut errs, entries, "prefix").unwrap_or_else(|| default_prefix.into());
    let format = f_opt_literal(&mut errs, entries, "format", &["jsonl", "csv"])
        .unwrap_or_else(|| "jsonl".into());
    let compress = f_opt_bool(&mut errs, entries, "compress").unwrap_or(true);
    let interval_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "interval_seconds",
        Bounds {
            ge: Some(60.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(default_interval);
    let lag_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "lag_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(900.0);
    extras(&mut errs, entries, S3_FIELDS);
    if let Some(endpoint) = endpoint_url.as_deref() {
        check_http_url(&mut errs, "endpoint_url", endpoint, input);
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    if enabled && bucket.is_none() {
        errs.push(VErr::value_error(
            "observability.s3_export requires a bucket when enabled",
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(S3ExportConfig {
        enabled,
        bucket,
        endpoint_url,
        region,
        access_key_id,
        secret_access_key,
        prefix,
        format,
        compress,
        interval_seconds,
        lag_seconds,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct RollupConfig {
    pub enabled: bool,
    pub interval_seconds: f64,
    pub lag_seconds: f64,
}

impl Default for RollupConfig {
    fn default() -> Self {
        RollupConfig {
            enabled: true,
            interval_seconds: 300.0,
            lag_seconds: 900.0,
        }
    }
}

fn validate_rollup(input: &Value) -> Result<RollupConfig, VErrs> {
    let mut errs = VErrs::new("RollupConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("RollupConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(true);
    let interval_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "interval_seconds",
        Bounds {
            ge: Some(10.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(300.0);
    let lag_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "lag_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(900.0);
    extras(
        &mut errs,
        entries,
        &["enabled", "interval_seconds", "lag_seconds"],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(RollupConfig {
        enabled,
        interval_seconds,
        lag_seconds,
    })
}

const OBSERVABILITY_FIELDS: &[&str] = &[
    "audit_log",
    "usage",
    "inference_audit",
    "exporters",
    "rollup",
    "s3_export",
    "usage_retention_days",
    "server_timing",
];

#[derive(Clone, Debug, PartialEq)]
pub struct ObservabilityConfig {
    pub audit_log: CallbackConfig,
    pub usage: CallbackConfig,
    pub inference_audit: CallbackConfig,
    pub exporters: ExportersConfig,
    pub rollup: RollupConfig,
    pub s3_export: S3ExportConfig,
    pub usage_retention_days: Option<i64>,
    /// Answer a `Server-Timing` header (gateway overhead, upstream TTFB) on
    /// successful `/v1` responses. Off by default: it tells every client how
    /// long the gateway's own checks took.
    pub server_timing: bool,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        ObservabilityConfig {
            audit_log: CallbackConfig::default(),
            usage: CallbackConfig::default(),
            inference_audit: CallbackConfig::default(),
            exporters: ExportersConfig::default(),
            rollup: RollupConfig::default(),
            s3_export: S3ExportConfig::default_for("S3ExportConfig"),
            usage_retention_days: None,
            server_timing: false,
        }
    }
}

fn validate_observability(input: &Value) -> Result<ObservabilityConfig, VErrs> {
    let mut errs = VErrs::new("ObservabilityConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ObservabilityConfig", input));
        return Err(errs);
    };
    let audit_log = f_model(
        &mut errs,
        entries,
        "audit_log",
        "CallbackConfig",
        validate_callback,
    )
    .unwrap_or_default();
    let usage = f_model(
        &mut errs,
        entries,
        "usage",
        "CallbackConfig",
        validate_callback,
    )
    .unwrap_or_default();
    let inference_audit = f_model(
        &mut errs,
        entries,
        "inference_audit",
        "CallbackConfig",
        validate_callback,
    )
    .unwrap_or_default();
    let exporters = f_model(
        &mut errs,
        entries,
        "exporters",
        "ExportersConfig",
        validate_exporters,
    )
    .unwrap_or_default();
    let rollup = f_model(
        &mut errs,
        entries,
        "rollup",
        "RollupConfig",
        validate_rollup,
    )
    .unwrap_or_default();
    let s3_export = f_model(&mut errs, entries, "s3_export", "S3ExportConfig", |v| {
        validate_s3_export("S3ExportConfig", v)
    })
    .unwrap_or_else(|| S3ExportConfig::default_for("S3ExportConfig"));
    let usage_retention_days = f_nullable_i64_bound(
        &mut errs,
        entries,
        "usage_retention_days",
        Some(35),
        None,
        None,
    );
    let server_timing = f_opt_bool(&mut errs, entries, "server_timing").unwrap_or(false);
    extras(&mut errs, entries, OBSERVABILITY_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(ObservabilityConfig {
        audit_log,
        usage,
        inference_audit,
        exporters,
        rollup,
        s3_export,
        usage_retention_days,
        server_timing,
    })
}

const SYSLOG_FIELDS: &[&str] = &["host", "port", "transport", "app_name"];

#[derive(Clone, Debug, PartialEq)]
pub struct AuditSyslogConfig {
    pub host: String,
    pub port: i64,
    pub transport: String,
    pub app_name: String,
}

fn validate_syslog(input: &Value) -> Result<AuditSyslogConfig, VErrs> {
    let mut errs = VErrs::new("AuditSyslogConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AuditSyslogConfig", input));
        return Err(errs);
    };
    let host = f_str_min(&mut errs, entries, "host", 1);
    let port =
        f_opt_i64_bound(&mut errs, entries, "port", Some(1), None, Some(65_535)).unwrap_or(514);
    let transport = f_opt_literal(&mut errs, entries, "transport", &["udp", "tcp"])
        .unwrap_or_else(|| "udp".into());
    let app_name = f_opt_str_min(&mut errs, entries, "app_name", 1)
        .unwrap_or_else(|| "einfachllm".to_string());
    extras(&mut errs, entries, SYSLOG_FIELDS);
    // APP-NAME is one RFC 5424 header field: a space ends it and a CR/LF
    // ends the frame, so either would let the operator's value forge header
    // fields or a second syslog line in every forwarded audit event.
    if app_name.contains(['\r', '\n', ' ']) {
        errs.push(
            VErr::value_error(
                "app_name must not contain spaces, CR or LF (it is one RFC 5424 header field)",
                input.clone(),
            )
            .at(Seg::Field("app_name".to_string())),
        );
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(AuditSyslogConfig {
        host: host.expect("host"),
        port,
        transport,
        app_name,
    })
}

fn f_str_min(errs: &mut VErrs, entries: &Entries, name: &str, min: usize) -> Option<String> {
    let v = f_req(errs, entries, name)?;
    let s = match coerce_str(v) {
        Ok(s) => s,
        Err(res) => {
            push_field_err(errs, name, v, res);
            return None;
        }
    };
    if s.chars().count() < min {
        errs.push(VErr {
            loc: vec![Seg::Field(name.to_string())],
            msg: String::new(),
            kind: Kind::StringTooShort(min),
            input: Some(v.clone()),
        });
        return None;
    }
    Some(s.to_string())
}

const AUDIT_HTTP_FIELDS: &[&str] = &["url", "headers", "timeout_seconds"];

/// A `dict[str, str]` header map: keys are checked by `f_opt_dict`, every
/// value with string semantics (a `[bad]` list is rejected the same way as a
/// non-string key).
fn str_dict_values(
    errs: &mut VErrs,
    field: &str,
    raw: Vec<(String, &Value)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in &raw {
        match coerce_str(value) {
            Ok(s) => out.push((key.clone(), s.to_string())),
            Err(res) => errs.push(VErr {
                loc: vec![Seg::Field(field.to_string()), Seg::Field(key.clone())],
                msg: String::new(),
                kind: res,
                input: Some((*value).clone()),
            }),
        }
    }
    out
}

/// `AuditHttpConfig` and `WebhookAlertConfig`: one HTTP sink — a URL, static
/// headers in config order, a timeout.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpSinkConfig {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub timeout_seconds: f64,
}

fn validate_http_sink(
    model: &'static str,
    fields: &[&str],
    input: &Value,
) -> Result<HttpSinkConfig, VErrs> {
    let mut errs = VErrs::new(model);
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err(model, input));
        return Err(errs);
    };
    let url = f_str_min(&mut errs, entries, "url", 1);
    let headers_raw = f_opt_dict(&mut errs, entries, "headers").unwrap_or_default();
    let headers = str_dict_values(&mut errs, "headers", headers_raw);
    let timeout_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_TIMEOUT_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(10.0);
    extras(&mut errs, entries, fields);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(HttpSinkConfig {
        url: url.expect("url"),
        headers,
        timeout_seconds,
    })
}

fn validate_audit_http(input: &Value) -> Result<HttpSinkConfig, VErrs> {
    validate_http_sink("AuditHttpConfig", AUDIT_HTTP_FIELDS, input)
}

const AUDIT_FIELDS: &[&str] = &[
    "retention_days",
    "inference_retention_days",
    "redact_patterns",
    "expose_content_in_admin",
    "syslog",
    "http",
    "archive",
];

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    pub retention_days: Option<i64>,
    pub inference_retention_days: Option<i64>,
    pub redact_patterns: Vec<String>,
    pub expose_content_in_admin: bool,
    pub syslog: Option<AuditSyslogConfig>,
    pub http: Option<HttpSinkConfig>,
    pub archive: S3ExportConfig,
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            retention_days: None,
            inference_retention_days: None,
            redact_patterns: Vec::new(),
            expose_content_in_admin: false,
            syslog: None,
            http: None,
            archive: S3ExportConfig::default_for("AuditArchiveConfig"),
        }
    }
}

fn validate_audit(input: &Value) -> Result<AuditConfig, VErrs> {
    let mut errs = VErrs::new("AuditConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AuditConfig", input));
        return Err(errs);
    };
    let retention_days =
        f_nullable_i64_bound(&mut errs, entries, "retention_days", Some(1), None, None);
    let inference_retention_days = f_nullable_i64_bound(
        &mut errs,
        entries,
        "inference_retention_days",
        Some(1),
        None,
        None,
    );
    let patterns = f_opt_str_list(&mut errs, entries, "redact_patterns").unwrap_or_default();
    // Compiled here, with the engine that will run them: a pattern the
    // inference audit cannot compile at boot would be skipped, and content
    // the operator asked to redact would be retained as it came.
    for pattern in &patterns {
        if let Err(err) = fancy_regex::Regex::new(pattern) {
            errs.push(VErr::value_error(
                format!("redact_patterns entry {pattern:?} does not compile: {err}"),
                input.clone(),
            ));
        }
    }
    let expose_content_in_admin =
        f_opt_bool(&mut errs, entries, "expose_content_in_admin").unwrap_or(false);
    let syslog = f_nullable_model(
        &mut errs,
        entries,
        "syslog",
        "AuditSyslogConfig",
        validate_syslog,
    );
    let http = f_nullable_model(
        &mut errs,
        entries,
        "http",
        "AuditHttpConfig",
        validate_audit_http,
    );
    let archive = f_model(&mut errs, entries, "archive", "AuditArchiveConfig", |v| {
        validate_audit_archive(v)
    })
    .unwrap_or_else(|| S3ExportConfig::default_for("AuditArchiveConfig"));
    extras(&mut errs, entries, AUDIT_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    for pattern in &patterns {
        // Lookarounds and backreferences are allowed — same regex crate as
        // the guardrail step validation.
        if let Err(_exc) = fancy_regex::Regex::new(pattern) {
            errs.push(VErr {
                loc: vec![Seg::Field("redact_patterns".to_string())],
                msg: format!(
                    "invalid redact_patterns regex {} (regex parse error)",
                    super::super::textfmt::quote(pattern)
                ),
                kind: Kind::ValueError,
                input: Some(
                    key_of(entries, "redact_patterns")
                        .cloned()
                        .unwrap_or(Value::Null),
                ),
            });
            return Err(errs);
        }
    }
    Ok(AuditConfig {
        retention_days,
        inference_retention_days,
        redact_patterns: patterns,
        expose_content_in_admin,
        syslog,
        http,
        archive,
    })
}

fn validate_audit_archive(input: &Value) -> Result<S3ExportConfig, VErrs> {
    // AuditArchiveConfig = S3ExportConfig with audit-shaped defaults.
    validate_s3_export("AuditArchiveConfig", input)
}

const WEBHOOK_FIELDS: &[&str] = &["url", "headers", "timeout_seconds"];

fn validate_webhook(input: &Value) -> Result<HttpSinkConfig, VErrs> {
    validate_http_sink("WebhookAlertConfig", WEBHOOK_FIELDS, input)
}

/// The shared SMTP relay (`settings.smtp`): budget-alert emails and user
/// invites both send through it.
const SMTP_FIELDS: &[&str] = &[
    "host",
    "port",
    "username",
    "password",
    "starttls",
    "from_addr",
    "timeout_seconds",
];

#[derive(Clone, Debug, PartialEq)]
pub struct SmtpConfig {
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    pub password: Option<String>,
    pub starttls: bool,
    pub from_addr: String,
    pub timeout_seconds: f64,
}

/// The SMTP fields of `entries`, validated; `None` once any of them failed.
fn smtp_fields(errs: &mut VErrs, entries: &Entries) -> Option<SmtpConfig> {
    let before = errs.errors.len();
    let host = f_str_min(errs, entries, "host", 1);
    let port = f_opt_i64_bound(errs, entries, "port", Some(1), None, Some(65_535)).unwrap_or(587);
    let username = f_nullable_str(errs, entries, "username");
    let password = f_nullable_str(errs, entries, "password");
    let starttls = f_opt_bool(errs, entries, "starttls").unwrap_or(true);
    let from_addr = f_email(errs, entries, "from_addr");
    let timeout_seconds = f_opt_f64_bounded(
        errs,
        entries,
        "timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_TIMEOUT_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(10.0);
    // The relay logs in only with both halves; one alone would be dropped
    // and every send would fail (or go out unauthenticated) at runtime.
    if username.is_some() != password.is_some() {
        let missing = if username.is_some() {
            "password"
        } else {
            "username"
        };
        errs.push(
            VErr::value_error(
                "username and password are set together or not at all",
                Value::Null,
            )
            .at(Seg::Field(missing.to_string())),
        );
    }
    if errs.errors.len() != before {
        return None;
    }
    Some(SmtpConfig {
        host: host?,
        port,
        username,
        password,
        starttls,
        from_addr: from_addr?,
        timeout_seconds,
    })
}

fn validate_smtp(input: &Value) -> Result<SmtpConfig, VErrs> {
    let mut errs = VErrs::new("SmtpConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("SmtpConfig", input));
        return Err(errs);
    };
    let smtp = smtp_fields(&mut errs, entries);
    extras(&mut errs, entries, SMTP_FIELDS);
    match smtp {
        Some(smtp) if errs.is_empty() => Ok(smtp),
        _ => Err(errs),
    }
}

const EMAIL_ALERT_FIELDS: &[&str] = &[
    "to",
    "host",
    "port",
    "username",
    "password",
    "starttls",
    "from_addr",
    "timeout_seconds",
];

/// `alerts.email`: the recipients, sent through the shared `smtp` relay. The
/// relay may still be spelled inline (`host`, `from_addr`, ...), the format
/// before `smtp` existed; such a block keeps its own relay.
#[derive(Clone, Debug, PartialEq)]
pub struct EmailAlertConfig {
    pub to: Vec<String>,
    /// The relay alerts send through: the inline one, else the shared
    /// `smtp` block. Resolved by `validate_settings`, so it is always set on
    /// a validated `SettingsConfig`.
    pub smtp: Option<SmtpConfig>,
}

fn validate_email_alert(input: &Value) -> Result<EmailAlertConfig, VErrs> {
    let mut errs = VErrs::new("EmailAlertConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("EmailAlertConfig", input));
        return Err(errs);
    };
    let inline = SMTP_FIELDS
        .iter()
        .any(|field| key_of(entries, field).is_some());
    let smtp = if inline {
        smtp_fields(&mut errs, entries)
    } else {
        None
    };
    let to = email_list(&mut errs, entries, "to");
    let to = if to.as_ref().is_some_and(|t| t.is_empty()) {
        errs.push(VErr {
            loc: vec![Seg::Field("to".to_string())],
            msg: String::new(),
            kind: Kind::TooShort { min: 1, actual: 0 },
            input: Some(key_of(entries, "to").cloned().unwrap_or(Value::Null)),
        });
        None
    } else {
        to
    };
    extras(&mut errs, entries, EMAIL_ALERT_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(EmailAlertConfig {
        to: to.expect("to"),
        smtp,
    })
}

/// `list[EmailStr]` (required).
fn email_list(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<Vec<String>> {
    let v = f_req(errs, entries, name)?;
    match v {
        Value::List(items) => {
            let mut out = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match email_item(item) {
                    Ok(s) => out.push(s),
                    Err(kind) => errs.push(VErr {
                        loc: vec![Seg::Field(name.to_string()), Seg::Index(i)],
                        msg: String::new(),
                        kind,
                        input: Some(item.clone()),
                    }),
                }
            }
            Some(out)
        }
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            None
        }
    }
}

fn email_item(v: &Value) -> Result<String, Kind> {
    let s = coerce_str(v)?;
    check_email(s).map(|()| s.to_string())
}

const ALERTS_FIELDS: &[&str] = &[
    "thresholds",
    "webhook",
    "email",
    "sweep_interval_seconds",
    "admin_events",
];

#[derive(Clone, Debug, PartialEq)]
pub struct AlertsConfig {
    pub thresholds: Vec<f64>,
    pub webhook: Option<HttpSinkConfig>,
    pub email: Option<EmailAlertConfig>,
    pub sweep_interval_seconds: f64,
    /// Which admin actions the channels are told about, by
    /// [`crate::admin_alerts::KINDS`] name. Empty = none.
    pub admin_events: Vec<String>,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        AlertsConfig {
            thresholds: vec![0.8, 1.0],
            webhook: None,
            email: None,
            sweep_interval_seconds: 900.0,
            admin_events: Vec::new(),
        }
    }
}

fn validate_alerts(input: &Value) -> Result<AlertsConfig, VErrs> {
    let mut errs = VErrs::new("AlertsConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("AlertsConfig", input));
        return Err(errs);
    };
    let thresholds =
        f_opt_f64_list(&mut errs, entries, "thresholds").unwrap_or_else(|| vec![0.8, 1.0]);
    let webhook = f_nullable_model(
        &mut errs,
        entries,
        "webhook",
        "WebhookAlertConfig",
        validate_webhook,
    );
    let email = f_nullable_model(
        &mut errs,
        entries,
        "email",
        "EmailAlertConfig",
        validate_email_alert,
    );
    let sweep_interval_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "sweep_interval_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_SWEEP_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(900.0);
    let mut admin_events = f_opt_str_list(&mut errs, entries, "admin_events").unwrap_or_default();
    for (i, name) in admin_events.iter().enumerate() {
        if !crate::admin_alerts::KINDS.contains(&name.as_str()) {
            errs.push(VErr {
                loc: vec![Seg::Field("admin_events".to_string()), Seg::Index(i)],
                msg: String::new(),
                kind: Kind::Enum(
                    crate::admin_alerts::KINDS
                        .iter()
                        .map(|kind| (*kind).to_string())
                        .collect(),
                ),
                input: Some(Value::Str(name.clone())),
            });
        }
    }
    admin_events.sort();
    admin_events.dedup();
    extras(&mut errs, entries, ALERTS_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    if !admin_events.is_empty() && webhook.is_none() && email.is_none() {
        errs.push(VErr::value_error(
            "alerts.admin_events needs a channel: configure alerts.webhook or alerts.email",
            input.clone(),
        ));
        return Err(errs);
    }
    // _normalize_thresholds
    if thresholds.is_empty() {
        errs.push(VErr::value_error(
            "alerts.thresholds must not be empty",
            input.clone(),
        ));
        return Err(errs);
    }
    for t in &thresholds {
        if !(0.0 < *t && *t <= 10.0) {
            errs.push(VErr::value_error(
                format!(
                    "alert threshold {} must be in (0, 10]",
                    crate::textfmt::float_text(*t)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
    }
    let mut percents: Vec<i64> = thresholds
        .iter()
        .map(|t| round_to_even(t * 100.0))
        .collect();
    percents.sort_unstable();
    percents.dedup();
    if percents.len() != thresholds.len() {
        errs.push(VErr::value_error(
            "alert thresholds must be distinct at whole-percent precision",
            input.clone(),
        ));
        return Err(errs);
    }
    // Ascending, whatever order the YAML lists them in: a spend that jumps
    // past several at once is delivered lowest first, 80 % before 100 %.
    let mut thresholds = thresholds;
    thresholds.sort_by(f64::total_cmp);
    Ok(AlertsConfig {
        thresholds,
        webhook,
        email,
        sweep_interval_seconds,
        admin_events,
    })
}

/// Round half to even (`0.5` → 0, `1.5` → 2).
fn round_to_even(x: f64) -> i64 {
    let floor = x.floor();
    let diff = x - floor;
    let rounded = if diff > 0.5 || (diff == 0.5 && (floor as i64) % 2 != 0) {
        floor + 1.0
    } else {
        floor
    };
    rounded as i64
}

/// `list[float]` (required); absent → `None`.
fn f_opt_f64_list(errs: &mut VErrs, entries: &Entries, name: &str) -> Option<Vec<f64>> {
    let v = key_of(entries, name)?;
    match v {
        Value::List(items) => {
            let mut out = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match coerce_float(item) {
                    Ok(f) => out.push(f),
                    Err(res) => errs.push(VErr {
                        loc: vec![Seg::Field(name.to_string()), Seg::Index(i)],
                        msg: String::new(),
                        kind: res,
                        input: Some(item.clone()),
                    }),
                }
            }
            Some(out)
        }
        other => {
            errs.push(VErr {
                loc: vec![Seg::Field(name.to_string())],
                msg: String::new(),
                kind: Kind::ListType,
                input: Some(other.clone()),
            });
            None
        }
    }
}

// ---------------------------------------------------------------------------
// settings.yaml
// ---------------------------------------------------------------------------

const MODEL_RATE_LIMIT_FIELDS: &[&str] = &["total", "successful"];

#[derive(Clone, Debug)]
pub struct ModelRateLimit {
    pub total: Option<i64>,
    pub successful: Option<i64>,
}

fn validate_model_rate_limit(input: &Value) -> Result<ModelRateLimit, VErrs> {
    let mut errs = VErrs::new("ModelRateLimit");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ModelRateLimit", input));
        return Err(errs);
    };
    let total = f_nullable_i64_bound(&mut errs, entries, "total", Some(1), None, None);
    let successful = f_nullable_i64_bound(&mut errs, entries, "successful", Some(1), None, None);
    extras(&mut errs, entries, MODEL_RATE_LIMIT_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(ModelRateLimit { total, successful })
}

#[derive(Clone, Debug)]
pub struct LimitPolicy {
    /// Every metered request, `/v1` and MCP and A2A alike. At an MCP-server
    /// or A2A-agent scope: calls to that upstream, across all callers.
    pub rpm: Option<i64>,
    /// LLM tokens only.
    pub tpm: Option<i64>,
    /// A soft per-minute ceiling on *successful* requests, settled on a 2xx.
    pub successful_rpm: Option<i64>,
}

fn validate_limit_policy_value(input: &Value) -> Result<LimitPolicy, VErrs> {
    let mut errs = VErrs::new("LimitPolicy");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("LimitPolicy", input));
        return Err(errs);
    };
    let rpm = f_nullable_i64_bound(&mut errs, entries, "rpm", Some(0), None, None);
    let tpm = f_nullable_i64_bound(&mut errs, entries, "tpm", Some(0), None, None);
    let successful_rpm =
        f_nullable_i64_bound(&mut errs, entries, "successful_rpm", Some(0), None, None);
    // Money left the rate kind: refused by name, with the replacement.
    for field in ["cost", "period"] {
        if let Some(value) = key_of(entries, field) {
            errs.push(VErr::value_error(
                format!(
                    "limit policy field {field} was removed: money ceilings are \
                     governance.budget_policies with windows [{{amount, period}}]"
                ),
                value.clone(),
            ));
        }
    }
    extras(
        &mut errs,
        entries,
        &["rpm", "tpm", "successful_rpm", "cost", "period"],
    );
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(LimitPolicy {
        rpm,
        tpm,
        successful_rpm,
    })
}

const DEFAULT_POLICY_FIELDS: &[&str] = &["key", "member", "member_budget"];

#[derive(Clone, Debug, Default)]
pub struct DefaultLimitPolicies {
    pub member: Option<String>,
    /// The `budget` policy every team member inherits when the team names no
    /// `member_budget_policy` of its own.
    pub member_budget: Option<String>,
}

fn validate_default_policies(input: &Value) -> Result<DefaultLimitPolicies, VErrs> {
    let mut errs = VErrs::new("DefaultLimitPolicies");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("DefaultLimitPolicies", input));
        return Err(errs);
    };
    // Keys carry no limits (D4): the key scope default is refused by name.
    if let Some(value) = key_of(entries, "key") {
        errs.push(VErr::value_error(
            "defaults.key was removed: keys carry no limits — set defaults.member \
             (the team member's policy) instead"
                .to_owned(),
            value.clone(),
        ));
    }
    let member = f_nullable_str(&mut errs, entries, "member");
    let member_budget = f_nullable_str(&mut errs, entries, "member_budget");
    extras(&mut errs, entries, DEFAULT_POLICY_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(DefaultLimitPolicies {
        member,
        member_budget,
    })
}

#[derive(Clone, Debug)]
pub struct GuardrailStep {
    pub type_: String,
    pub mode: String,
    pub entities: Vec<String>,
    pub patterns: Vec<(String, String)>,
    pub terms: Vec<String>,
    pub language: String,
    pub score_threshold: f64,
    pub endpoint: Option<String>,
    pub api_key: Option<String>,
    /// Where a step that sends content off-box (`lakera`) processes it
    /// (`crate::region`): the step runs only for a caller whose
    /// organization has that region open. A SaaS step that names none is
    /// `unassigned` and never runs until one is set; on-box steps carry none.
    pub region: Option<String>,
}

const GUARDRAIL_STEP_FIELDS: &[&str] = &[
    "type",
    "mode",
    "entities",
    "patterns",
    "terms",
    "language",
    "score_threshold",
    "endpoint",
    "api_key",
    "region",
];

fn validate_guardrail_step(input: &Value) -> Result<GuardrailStep, VErrs> {
    let mut errs = VErrs::new("GuardrailStep");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("GuardrailStep", input));
        return Err(errs);
    };
    let type_ = f_str(&mut errs, entries, "type");
    let mode = f_opt_literal(&mut errs, entries, "mode", &["block", "redact", "log"])
        .unwrap_or_else(|| "block".into());
    let entities = f_opt_str_list(&mut errs, entries, "entities").unwrap_or_default();
    let pattern_pairs = f_opt_dict(&mut errs, entries, "patterns").unwrap_or_default();
    let patterns = str_dict_values(&mut errs, "patterns", pattern_pairs);
    let terms = f_opt_str_list(&mut errs, entries, "terms").unwrap_or_default();
    let language = f_opt_str(&mut errs, entries, "language").unwrap_or_else(|| "en".into());
    let score_threshold = f_opt_f64_bounded(
        &mut errs,
        entries,
        "score_threshold",
        Bounds {
            ge: Some(0.0),
            le: Some(1.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(0.5);
    let endpoint = f_nullable_str(&mut errs, entries, "endpoint");
    let api_key = f_nullable_str(&mut errs, entries, "api_key");
    let region = match key_of(entries, "region") {
        Some(Value::Null) | None => None,
        Some(_) => f_region(&mut errs, entries, "region"),
    };
    extras(&mut errs, entries, GUARDRAIL_STEP_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(GuardrailStep {
        type_: type_.expect("type"),
        mode,
        entities,
        patterns,
        terms,
        language,
        score_threshold,
        endpoint,
        api_key,
        region,
    })
}

const GUARDRAIL_POLICY_FIELDS: &[&str] = &["steps"];

fn validate_guardrail_policy_value(input: &Value) -> Result<Vec<GuardrailStep>, VErrs> {
    let mut errs = VErrs::new("GuardrailPolicy");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("GuardrailPolicy", input));
        return Err(errs);
    };
    let steps =
        f_opt_model_list(&mut errs, entries, "steps", validate_guardrail_step).unwrap_or_default();
    extras(&mut errs, entries, GUARDRAIL_POLICY_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(steps)
}

#[derive(Clone, Debug)]
pub struct SsoGroupMapping {
    pub group: String,
    pub team: String,
    pub role: Option<String>,
}

const SSO_MAPPING_FIELDS: &[&str] = &["group", "team", "role"];

fn validate_sso_mapping(input: &Value) -> Result<SsoGroupMapping, VErrs> {
    let mut errs = VErrs::new("SsoGroupMapping");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("SsoGroupMapping", input));
        return Err(errs);
    };
    let group = f_str(&mut errs, entries, "group");
    let team = f_str(&mut errs, entries, "team");
    let role = f_nullable_str(&mut errs, entries, "role");
    extras(&mut errs, entries, SSO_MAPPING_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(SsoGroupMapping {
        group: group.expect("group"),
        team: team.expect("team"),
        role,
    })
}

#[derive(Clone, Debug)]
pub struct SsoConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: Option<String>,
    pub scopes: Vec<String>,
    pub username_claim: String,
    pub groups_claim: String,
    pub email_claim: String,
    pub default_role: String,
    /// Require `email_verified: true` in the ID token when `username_claim`
    /// names `email` (the user id would otherwise be an unverified,
    /// IdP-asserted address another account could claim). `true` by default.
    pub require_email_verified: bool,
    pub group_mappings: Vec<SsoGroupMapping>,
}

const SSO_FIELDS: &[&str] = &[
    "issuer",
    "client_id",
    "client_secret",
    "redirect_url",
    "scopes",
    "username_claim",
    "groups_claim",
    "email_claim",
    "default_role",
    "require_email_verified",
    "group_mappings",
];

fn validate_sso(input: &Value) -> Result<SsoConfig, VErrs> {
    let mut errs = VErrs::new("SsoConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("SsoConfig", input));
        return Err(errs);
    };
    let issuer = f_str_min(&mut errs, entries, "issuer", 1);
    let client_id = f_str_min(&mut errs, entries, "client_id", 1);
    let client_secret = f_nullable_str(&mut errs, entries, "client_secret");
    let redirect_url = f_nullable_str(&mut errs, entries, "redirect_url");
    let scopes = f_opt_str_list(&mut errs, entries, "scopes")
        .unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]);
    let username_claim =
        f_opt_str(&mut errs, entries, "username_claim").unwrap_or_else(|| "upn".into());
    let groups_claim =
        f_opt_str(&mut errs, entries, "groups_claim").unwrap_or_else(|| "groups".into());
    let email_claim =
        f_opt_str(&mut errs, entries, "email_claim").unwrap_or_else(|| "email".into());
    let default_role =
        f_opt_str(&mut errs, entries, "default_role").unwrap_or_else(|| "member".into());
    // Fail closed: verifying the address that becomes the user id is the
    // default, and only an explicit `false` turns it off.
    let require_email_verified =
        f_opt_bool(&mut errs, entries, "require_email_verified").unwrap_or(true);
    // Optional: the team records are the source, this is the upgrade seed.
    let group_mappings =
        f_opt_model_list(&mut errs, entries, "group_mappings", validate_sso_mapping)
            .unwrap_or_default();
    extras(&mut errs, entries, SSO_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    let mut verrs = VErrs::new("SsoConfig");
    require_unique(
        &mut verrs,
        input,
        group_mappings.iter().map(|m| m.group.clone()).collect(),
        "sso group mapping",
    );
    if !verrs.is_empty() {
        return Err(verrs);
    }
    Ok(SsoConfig {
        issuer: issuer.expect("issuer"),
        client_id: client_id.expect("client_id"),
        client_secret,
        redirect_url,
        scopes,
        username_claim,
        groups_claim,
        email_claim,
        default_role,
        require_email_verified,
        group_mappings,
    })
}

pub const DEFAULT_OAUTH_ACCESS_TOKEN_TTL_SECONDS: i64 = 86_400;
pub const DEFAULT_OAUTH_REFRESH_TOKEN_TTL_SECONDS: i64 = 2_592_000;
pub const DEFAULT_OAUTH_DEVICE_CODE_TTL_SECONDS: i64 = 600;

/// Developer SSO Device Flow (RFC 8628) and client-facing MCP OAuth 2.1
/// (RFC 9728 / PKCE / RFC 7591 DCR) settings.
#[derive(Clone, Debug)]
pub struct OAuthConfig {
    pub enabled: bool,
    pub issuer: Option<String>,
    pub access_token_ttl_seconds: i64,
    pub refresh_token_ttl_seconds: i64,
    pub device_code_ttl_seconds: i64,
    pub allow_dynamic_registration: bool,
    /// Websites a self-registered client may send authorization codes to,
    /// by exact host; loopback and app-scheme callbacks need no entry.
    pub trusted_redirect_hosts: Vec<String>,
}

const OAUTH_FIELDS: &[&str] = &[
    "enabled",
    "issuer",
    "access_token_ttl_seconds",
    "refresh_token_ttl_seconds",
    "device_code_ttl_seconds",
    "allow_dynamic_registration",
    "trusted_redirect_hosts",
];

fn validate_oauth(input: &Value) -> Result<OAuthConfig, VErrs> {
    let mut errs = VErrs::new("OAuthConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("OAuthConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let issuer =
        f_nullable_str(&mut errs, entries, "issuer").map(|s| s.trim_end_matches('/').to_owned());
    let access_token_ttl_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "access_token_ttl_seconds",
        Some(60),
        None,
        Some(604_800),
    )
    .unwrap_or(DEFAULT_OAUTH_ACCESS_TOKEN_TTL_SECONDS);
    let refresh_token_ttl_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "refresh_token_ttl_seconds",
        Some(300),
        None,
        Some(7_776_000),
    )
    .unwrap_or(DEFAULT_OAUTH_REFRESH_TOKEN_TTL_SECONDS);
    let device_code_ttl_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "device_code_ttl_seconds",
        Some(60),
        None,
        Some(3_600),
    )
    .unwrap_or(DEFAULT_OAUTH_DEVICE_CODE_TTL_SECONDS);
    let allow_dynamic_registration =
        f_opt_bool(&mut errs, entries, "allow_dynamic_registration").unwrap_or(true);
    let trusted_redirect_hosts: Vec<String> =
        f_opt_str_list(&mut errs, entries, "trusted_redirect_hosts")
            .unwrap_or_default()
            .iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .collect();
    for host in &trusted_redirect_hosts {
        // A URL, a port or a wildcard would never match and read as trusted.
        let exact = url::Url::parse(&format!("https://{host}/"))
            .is_ok_and(|url| url.host_str() == Some(host.as_str()));
        if !exact || host.contains('*') {
            errs.push(VErr::value_error(
                "oauth.trusted_redirect_hosts entries must be exact host names \
                 (no scheme, port, path or wildcard)",
                input.clone(),
            ));
        }
    }
    extras(&mut errs, entries, OAUTH_FIELDS);
    if let Some(url) = issuer.as_deref() {
        check_http_url(&mut errs, "issuer", url, input);
        if url::Url::parse(url).is_ok_and(|u| u.query().is_some() || u.fragment().is_some()) {
            errs.push(VErr::value_error(
                "oauth.issuer must not carry a query or fragment",
                input.clone(),
            ));
        }
        if url::Url::parse(url).is_ok() && !crate::oauth::is_secure_or_loopback(url) {
            errs.push(VErr::value_error(
                "oauth.issuer must use https (http only for a loopback host)",
                input.clone(),
            ));
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(OAuthConfig {
        enabled,
        issuer,
        access_token_ttl_seconds,
        refresh_token_ttl_seconds,
        device_code_ttl_seconds,
        allow_dynamic_registration,
        trusted_redirect_hosts,
    })
}

/// The JWS algorithms a workload issuer may sign with: asymmetric only,
/// the set the SSO verifier accepts.
pub const WORKLOAD_ALGORITHMS: &[&str] = &["RS256", "RS384", "RS512", "ES256", "ES384"];
/// The longest token lifetime an issuer may be configured to accept: 7 days.
pub const MAX_WORKLOAD_TOKEN_LIFETIME_SECONDS: i64 = 7 * 86_400;

/// A trusted issuer of workload tokens (`access.workload_identity.issuers`):
/// a Kubernetes cluster's ServiceAccount issuer, typically. Its key set comes
/// from exactly one of OIDC discovery, a JWKS URI or a static JWKS.
#[derive(Clone, Debug)]
pub struct WorkloadIssuerConfig {
    pub id: String,
    pub issuer: String,
    pub audience: String,
    pub discovery: bool,
    pub jwks_uri: Option<String>,
    pub jwks: Option<serde_json::Value>,
    pub algorithms: Vec<String>,
    pub max_token_lifetime_seconds: i64,
}

const WORKLOAD_ISSUER_FIELDS: &[&str] = &[
    "id",
    "issuer",
    "audience",
    "discovery",
    "jwks_uri",
    "jwks",
    "algorithms",
    "max_token_lifetime_seconds",
];

fn is_http_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && url.split("://").nth(1).is_some_and(|rest| !rest.is_empty())
}

fn validate_workload_issuer(input: &Value) -> Result<WorkloadIssuerConfig, VErrs> {
    let mut errs = VErrs::new("WorkloadIssuerConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("WorkloadIssuerConfig", input));
        return Err(errs);
    };
    let id = f_str_min(&mut errs, entries, "id", 1);
    let issuer = f_str_min(&mut errs, entries, "issuer", 1);
    let audience = f_str_min(&mut errs, entries, "audience", 1);
    let discovery = f_opt_bool(&mut errs, entries, "discovery").unwrap_or(false);
    let jwks_uri = f_nullable_str(&mut errs, entries, "jwks_uri");
    let jwks = match key_of(entries, "jwks") {
        None | Some(Value::Null) => None,
        Some(v @ Value::Dict(_)) => Some(super::loader::to_json(v)),
        Some(other) => {
            errs.push(model_type_err("Jwks", other));
            None
        }
    };
    let algorithms = f_opt_str_list(&mut errs, entries, "algorithms")
        .unwrap_or_else(|| vec!["RS256".into(), "ES256".into()]);
    let max_token_lifetime_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "max_token_lifetime_seconds",
        Some(60),
        None,
        Some(MAX_WORKLOAD_TOKEN_LIFETIME_SECONDS),
    )
    .unwrap_or(86_400);
    extras(&mut errs, entries, WORKLOAD_ISSUER_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    let mut verrs = VErrs::new("WorkloadIssuerConfig");
    let issuer = issuer.expect("issuer");
    let sources =
        usize::from(discovery) + usize::from(jwks_uri.is_some()) + usize::from(jwks.is_some());
    if sources != 1 {
        verrs.push(VErr::value_error(
            "a workload issuer takes exactly one of discovery: true, jwks_uri or jwks",
            input.clone(),
        ));
    }
    if discovery && !is_http_url(&issuer) {
        verrs.push(VErr::value_error(
            "discovery needs an http(s) issuer URL",
            input.clone(),
        ));
    }
    if let Some(uri) = &jwks_uri {
        if !is_http_url(uri) {
            verrs.push(VErr::value_error(
                "jwks_uri must be an http(s) URL",
                input.clone(),
            ));
        }
    }
    if let Some(set) = &jwks {
        let keys = set.get("keys").and_then(serde_json::Value::as_array);
        if keys.is_none_or(|keys| keys.is_empty()) {
            verrs.push(VErr::value_error(
                "jwks must hold a non-empty keys list",
                input.clone(),
            ));
        }
    }
    if algorithms.is_empty() {
        verrs.push(VErr::value_error(
            "algorithms must not be empty",
            input.clone(),
        ));
    }
    for alg in &algorithms {
        if !WORKLOAD_ALGORITHMS.contains(&alg.as_str()) {
            verrs.push(VErr::value_error(
                format!(
                    "algorithm {} is not allowed (one of {})",
                    super::super::textfmt::quote(alg),
                    WORKLOAD_ALGORITHMS.join(", ")
                ),
                input.clone(),
            ));
            break;
        }
    }
    if !verrs.is_empty() {
        return Err(verrs);
    }
    Ok(WorkloadIssuerConfig {
        id: id.expect("id"),
        issuer,
        audience: audience.expect("audience"),
        discovery,
        jwks_uri,
        jwks,
        algorithms,
        max_token_lifetime_seconds,
    })
}

/// A trusted issuer of humans' access tokens for delegation (Stage B,
/// `access.delegation.issuers`): the workload issuer's fields plus the claim
/// that names the human (`docs/delegation.md`).
#[derive(Clone, Debug)]
pub struct DelegationIssuerConfig {
    pub issuer: WorkloadIssuerConfig,
    pub user_claim: String,
}

fn validate_delegation_issuer(input: &Value) -> Result<DelegationIssuerConfig, VErrs> {
    let mut errs = VErrs::new("DelegationIssuerConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("DelegationIssuerConfig", input));
        return Err(errs);
    };
    let user_claim =
        f_opt_str_min(&mut errs, entries, "user_claim", 1).unwrap_or_else(|| "sub".to_owned());
    if !errs.is_empty() {
        return Err(errs);
    }
    // The issuer fields are validated exactly as a workload issuer's.
    let rest: Vec<(Value, Value)> = entries
        .iter()
        .filter(|(key, _)| !matches!(key, Value::Str(name) if name == "user_claim"))
        .cloned()
        .collect();
    let issuer = validate_workload_issuer(&Value::Dict(rest))?;
    Ok(DelegationIssuerConfig { issuer, user_claim })
}

/// The default header a delegated call carries the human's token in.
pub const DEFAULT_DELEGATION_HEADER: &str = "EinfachLLM-On-Behalf-Of";

/// Stage C defaults (`access.chains`): the handle's header, the deepest
/// chain (C5) and a node's longest life (C6).
pub const DEFAULT_CHAIN_HEADER: &str = "EinfachLLM-Chain";
pub const DEFAULT_CHAIN_MAX_DEPTH: i64 = 4;
pub const DEFAULT_CHAIN_MAX_LIFETIME_SECONDS: i64 = 3600;

const SCIM_FIELDS: &[&str] = &["enabled", "token"];

#[derive(Clone, Debug)]
pub struct ScimConfig {
    pub enabled: bool,
    pub token: Option<String>,
}

fn validate_scim(input: &Value) -> Result<ScimConfig, VErrs> {
    let mut errs = VErrs::new("ScimConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("ScimConfig", input));
        return Err(errs);
    };
    let enabled = f_opt_bool(&mut errs, entries, "enabled").unwrap_or(false);
    let token = f_nullable_str(&mut errs, entries, "token");
    extras(&mut errs, entries, SCIM_FIELDS);
    if !errs.is_empty() {
        return Err(errs);
    }
    if enabled && token.as_deref().map(str::len).unwrap_or(0) < 16 {
        errs.push(VErr::value_error(
            "scim.enabled requires a token of at least 16 characters (use a ${...} secret reference)",
            input.clone(),
        ));
        return Err(errs);
    }
    Ok(ScimConfig { enabled, token })
}

/// `SettingsConfig`, validated; the snapshot builder reads every field the
/// gateway's `build_snapshot` reads, and the reload summary compares the
/// restart-only sections.
#[derive(Clone, Debug)]
pub struct SettingsConfig {
    pub end_user_header: String,
    pub agent_header: String,
    pub session_header: String,
    pub key_cache_ttl_seconds: f64,
    pub tenancy_cache_ttl_seconds: f64,
    pub admin_principal_cache_ttl_seconds: f64,
    pub budget_spend_cache_ttl_seconds: f64,
    pub mcp_tools_list_ttl_seconds: f64,
    pub a2a_card_ttl_seconds: f64,
    pub a2a_public_base_url: Option<String>,
    pub first_byte_timeout_seconds: Option<f64>,
    pub upstream_max_connections: i64,
    pub upstream_max_keepalive_connections: i64,
    pub upstream_keepalive_expiry_seconds: f64,
    pub session_cookie_secure: bool,
    pub max_request_body_bytes: i64,
    pub retries_per_target: i64,
    pub retry_backoff_base_seconds: f64,
    pub request_deadline_seconds: Option<f64>,
    pub tpm_default_max_completion_tokens: i64,
    pub circuit_breaker_failures: i64,
    pub circuit_breaker_cooldown_seconds: f64,
    pub circuit_breaker_error_ratio: f64,
    pub circuit_breaker_window_seconds: f64,
    pub provider_cooldown_seconds: f64,
    pub provider_cooldown_sync_seconds: f64,
    /// Background provider probes every this many seconds; `None` = off.
    pub health_check_interval_seconds: Option<f64>,
    pub rate_limit_redis_url: Option<String>,
    pub rate_limit_redis_timeout_seconds: f64,
    pub budget_hold_seconds: f64,
    /// The regions every organization may reach unless it carries its own
    /// list (`crate::region`); every openable region when not set
    /// (`crate::region::DEFAULT_OPEN`).
    pub open_regions: Vec<String>,
    pub observability: ObservabilityConfig,
    pub alerts: AlertsConfig,
    pub audit: AuditConfig,
    /// The shared SMTP relay: alert emails and user invites.
    pub smtp: Option<SmtpConfig>,
    /// How long an invite link stays redeemable.
    pub invite_ttl_hours: i64,
    /// The public origin invite links point at (`https://llm.example`);
    /// `None` = no invite links. Operator config, never the request's Host.
    pub invite_base_url: Option<String>,
    /// Global per-model request ceilings (`total` / `successful` per minute),
    /// keyed by public model or alias name. **First-start seed only**: the
    /// policy import turns each entry into a limit policy attached to the
    /// model or alias (`marker model_rate_limits` in `config_imports`), the
    /// stored config document never carries the section, and the config
    /// editor refuses it afterwards — author per-model ceilings on the
    /// Policies page. Runtime enforcement reads the policies, not this field.
    /// Config order, like the gateway's dicts.
    pub model_rate_limits: Vec<(String, ModelRateLimit)>,
    pub limit_policies: Vec<(String, LimitPolicy)>,
    pub limit_policy_names: Vec<String>,
    /// The active `budget` policies, by name: `governance.budget_policies` as
    /// the first-start seed carries them, then the database records folded in
    /// by [`crate::policy::overlay`] like `limit_policies`.
    pub budget_policies: Vec<(String, crate::policy::budget::BudgetBody)>,
    /// Every budget-policy name, active or not: the set `budget_policy`
    /// references are validated against.
    pub budget_policy_names: Vec<String>,
    /// The active `cache` policies, by name, and every cache-policy name.
    /// Runtime-injected by [`crate::policy::overlay`] from the database,
    /// never parsed from the document.
    pub cache_policies: Vec<(String, crate::policy::cache::CacheBody)>,
    pub cache_policy_names: Vec<String>,
    pub guardrail_policy_names: Vec<String>,
    pub guardrail_policies: Vec<(String, Vec<GuardrailStep>)>,
    pub default_guardrail_policy: Option<String>,
    pub default_limit_policies: DefaultLimitPolicies,
    /// The active `tool_access` policies, by name. Database records folded
    /// into the config by [`crate::policy::overlay`] before the snapshot is
    /// built — runtime-injected like `limit_policy_names`, never a config
    /// document field.
    pub tool_access_policies: Vec<(String, crate::policy::tool_access::ToolAccessBody)>,
    /// Every tool-access policy name, active or not: the set `tool_policy`
    /// references are validated against.
    pub tool_policy_names: Vec<String>,
    /// The `tool_access` scope default: the policy a caller without a key or
    /// user attachment inherits (`unlimited` opts out).
    pub default_tool_access_policy: Option<String>,
    pub model_rate_limit_names: Vec<String>,
    pub custom_roles: crate::rbac::CustomRoles,
    pub sso: Option<SsoConfig>,
    pub oauth: Option<OAuthConfig>,
    pub scim: Option<ScimConfig>,
    /// Local credentials in the admin UI: username + password and passkeys,
    /// and the invite links that set a password. Off = SSO-only for people.
    pub password_login: bool,
    pub master_key_login: bool,
    /// Show the served models (names and specifications, never prices,
    /// providers or upstream names) on the public login page. Off by default:
    /// anyone who can reach the admin URL sees it.
    pub login_model_catalog: bool,
    /// Also name the provider ids behind the catalog's models, for the login
    /// page's provider map. Its own opt-in, off by default: which vendors a
    /// deployment uses says more than its model names do. Inert unless
    /// `login_model_catalog` is on.
    pub login_show_providers: bool,
    /// Admin-UI pages hidden from everyone's navigation on this instance
    /// (`access.admin_ui.hidden_pages`), by [`ADMIN_PAGES`] id. Display only:
    /// a hidden page's API keeps its own permission check, and the
    /// [`LOCKED_ADMIN_PAGES`] can never be hidden. Empty = every page shows.
    pub admin_hidden_pages: Vec<String>,
    /// Addresses and networks the admin surface answers
    /// (`access.admin_allowed_ips`, [`crate::admin_access`]). Empty = every
    /// address.
    pub admin_allowed_ips: Vec<String>,
    /// Gateway-side response state for translated `/v1/responses` targets
    /// (`previous_response_id` + `store`). Off by default: content at rest is
    /// an explicit opt-in, encrypted under the master key and swept by TTL.
    pub responses_state_enabled: bool,
    pub responses_state_ttl_seconds: i64,
    pub webauthn_rp_id: Option<String>,
    pub webauthn_origin: Option<String>,
    pub max_key_lifetime_days: Option<i64>,
    /// Trusted issuers of workload tokens, accepted as the credential of a
    /// key bound to one of their subjects.
    pub workload_issuers: Vec<WorkloadIssuerConfig>,
    /// Stage B: the header that carries a human's token, and the issuers
    /// trusted for it.
    pub delegation_header: String,
    pub delegation_issuers: Vec<DelegationIssuerConfig>,
    /// Stage C: the header that carries a chain handle, the deepest chain,
    /// and the longest a chain node lives (`docs/agent-chains.md`).
    pub chain_header: String,
    pub chain_max_depth: i64,
    pub chain_max_lifetime_seconds: i64,
    pub currency: String,
    pub cache_ratio: f64,
    pub upstream_model_check: String,
}

const SETTINGS_FIELDS: &[&str] = &[
    "end_user_header",
    "agent_header",
    "session_header",
    "key_cache_ttl_seconds",
    "tenancy_cache_ttl_seconds",
    "admin_principal_cache_ttl_seconds",
    "mcp_tools_list_ttl_seconds",
    "a2a_card_ttl_seconds",
    "a2a_public_base_url",
    "first_byte_timeout_seconds",
    "upstream_max_connections",
    "upstream_max_keepalive_connections",
    "upstream_keepalive_expiry_seconds",
    "session_cookie_secure",
    "max_request_body_bytes",
    "retries_per_target",
    "retry_backoff_base_seconds",
    "request_deadline_seconds",
    "tpm_default_max_completion_tokens",
    "circuit_breaker_failures",
    "circuit_breaker_cooldown_seconds",
    "circuit_breaker_error_ratio",
    "circuit_breaker_window_seconds",
    "provider_cooldown_seconds",
    "provider_cooldown_sync_seconds",
    "health_check_interval_seconds",
    "rate_limit_redis_url",
    "rate_limit_redis_timeout_seconds",
    "budget_spend_cache_ttl_seconds",
    "budget_hold_seconds",
    "open_regions",
    "observability",
    "alerts",
    "audit",
    "smtp",
    "invite_ttl_hours",
    "invite_base_url",
    "model_rate_limits",
    "limit_policies",
    "budget_policies",
    "default_limit_policies",
    "guardrail_policies",
    "default_guardrail_policy",
    "currency",
    "cache_ratio",
    "upstream_model_check",
    "sso",
    "oauth",
    "scim",
    "api_key_login",
    "password_login",
    "master_key_login",
    "login_model_catalog",
    "login_show_providers",
    "admin_hidden_pages",
    "admin_allowed_ips",
    "responses_state_enabled",
    "responses_state_ttl_seconds",
    "webauthn_rp_id",
    "webauthn_origin",
    "max_key_lifetime_days",
    "workload_issuers",
    "delegation_header",
    "delegation_issuers",
    "chain_header",
    "chain_max_depth",
    "chain_max_lifetime_seconds",
    "custom_roles",
];

/// The admin UI's navigation pages, by id: the set `admin_hidden_pages`
/// is validated against. The SPA's navigation carries the same ids
/// (`frontend/src/lib/pages.ts`; its test reads this list).
pub const ADMIN_PAGES: &[&str] = &[
    "dashboard",
    "performance",
    "usage",
    "requests",
    "sessions",
    "models",
    "providers",
    "hardware",
    "mcp",
    "playground",
    "governance",
    "orgs",
    "users",
    "teams",
    "keys",
    "policies",
    "audit",
    "compliance",
    "setup",
    "skills",
    "settings",
    "config",
];

/// Pages that always show: the gateway's core (models, providers, keys) and
/// Settings, where the switch itself lives — hiding it would leave no way back.
pub const LOCKED_ADMIN_PAGES: &[&str] = &["models", "providers", "keys", "settings"];

pub const UNLIMITED_POLICY: &str = "unlimited";

pub fn validate_settings(input: &Value) -> Result<SettingsConfig, VErrs> {
    let mut errs = VErrs::new("SettingsConfig");
    let Some(entries) = as_dict(input) else {
        errs.push(model_type_err("SettingsConfig", input));
        return Err(errs);
    };
    let end_user_header = f_opt_str(&mut errs, entries, "end_user_header")
        .unwrap_or_else(|| "X-EinfachLLM-End-User".into());
    let agent_header = f_opt_str(&mut errs, entries, "agent_header")
        .unwrap_or_else(|| "X-EinfachLLM-Agent".into());
    let session_header = f_opt_str(&mut errs, entries, "session_header")
        .unwrap_or_else(|| "X-EinfachLLM-Session".into());
    let key_cache_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "key_cache_ttl_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let tenancy_cache_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "tenancy_cache_ttl_seconds",
        Bounds {
            ge: Some(1.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let admin_principal_cache_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "admin_principal_cache_ttl_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let mcp_tools_list_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "mcp_tools_list_ttl_seconds",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let a2a_card_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "a2a_card_ttl_seconds",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(300.0);
    let a2a_public_base_url = f_nullable_str_min(&mut errs, entries, "a2a_public_base_url", 1);
    let first_byte_timeout_seconds = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "first_byte_timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    );
    let upstream_max_connections = f_opt_i64_bound(
        &mut errs,
        entries,
        "upstream_max_connections",
        Some(1),
        None,
        None,
    )
    .unwrap_or(1000);
    let upstream_max_keepalive_connections = f_opt_i64_bound(
        &mut errs,
        entries,
        "upstream_max_keepalive_connections",
        Some(0),
        None,
        None,
    )
    .unwrap_or(100);
    let upstream_keepalive_expiry_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "upstream_keepalive_expiry_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let session_cookie_secure =
        f_opt_bool(&mut errs, entries, "session_cookie_secure").unwrap_or(true);
    let max_request_body_bytes = f_opt_i64_bound(
        &mut errs,
        entries,
        "max_request_body_bytes",
        Some(1),
        None,
        None,
    )
    .unwrap_or(10 * 1024 * 1024);
    let retries_per_target = f_opt_i64_bound(
        &mut errs,
        entries,
        "retries_per_target",
        Some(0),
        None,
        Some(U32_MAX),
    )
    .unwrap_or(0);
    let retry_backoff_base_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "retry_backoff_base_seconds",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(0.0);
    let request_deadline_seconds = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "request_deadline_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    );
    let tpm_default_max_completion_tokens = f_opt_i64_bound(
        &mut errs,
        entries,
        "tpm_default_max_completion_tokens",
        Some(0),
        None,
        None,
    )
    .unwrap_or(1024);
    let circuit_breaker_failures = f_opt_i64_bound(
        &mut errs,
        entries,
        "circuit_breaker_failures",
        Some(0),
        None,
        Some(U32_MAX),
    )
    .unwrap_or(5);
    let circuit_breaker_cooldown_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "circuit_breaker_cooldown_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(30.0);
    let circuit_breaker_error_ratio = f_opt_f64_bounded(
        &mut errs,
        entries,
        "circuit_breaker_error_ratio",
        Bounds {
            ge: Some(0.0),
            le: Some(1.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(0.0);
    let circuit_breaker_window_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "circuit_breaker_window_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(60.0);
    let provider_cooldown_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "provider_cooldown_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(60.0);
    let provider_cooldown_sync_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "provider_cooldown_sync_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(1.0);
    let health_check_interval_seconds = f_nullable_f64_bounded(
        &mut errs,
        entries,
        "health_check_interval_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    );
    let rate_limit_redis_url = match f_nullable_str(&mut errs, entries, "rate_limit_redis_url") {
        Some(url) => match url::Url::parse(&url) {
            Ok(parsed) if matches!(parsed.scheme(), "redis" | "rediss" | "valkey" | "valkeys") => {
                Some(url)
            }
            Ok(parsed) => {
                errs.push(
                    VErr::value_error(
                        format!(
                            "rate_limit_redis_url uses unsupported scheme {:?}: use redis://, \
                             rediss://, valkey:// or valkeys:// (unix sockets are not allowed)",
                            parsed.scheme()
                        ),
                        input.clone(),
                    )
                    .at(Seg::Field("rate_limit_redis_url".to_owned())),
                );
                None
            }
            Err(err) => {
                errs.push(
                    VErr::value_error(
                        format!("rate_limit_redis_url is not a valid URL: {err}"),
                        input.clone(),
                    )
                    .at(Seg::Field("rate_limit_redis_url".to_owned())),
                );
                None
            }
        },
        None => None,
    };
    let rate_limit_redis_timeout_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "rate_limit_redis_timeout_seconds",
        Bounds {
            gt: Some(0.0),
            le: Some(MAX_DURATION_SECONDS),
            ..Bounds::default()
        },
    )
    .unwrap_or(0.25);
    let budget_spend_cache_ttl_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "budget_spend_cache_ttl_seconds",
        Bounds {
            ge: Some(0.0),
            le: Some(31_536_000.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(5.0);
    let open_regions = match f_opt_str_list(&mut errs, entries, "open_regions") {
        Some(names) => {
            for (i, name) in names.iter().enumerate() {
                if !crate::region::OPENABLE.contains(&name.as_str()) {
                    errs.push(VErr {
                        loc: vec![Seg::Field("open_regions".to_string()), Seg::Index(i)],
                        msg: String::new(),
                        kind: Kind::Enum(
                            crate::region::OPENABLE
                                .iter()
                                .map(|s| s.to_string())
                                .collect(),
                        ),
                        input: Some(Value::Str(name.clone())),
                    });
                }
            }
            let mut names = names;
            names.dedup();
            names
        }
        None => crate::region::DEFAULT_OPEN
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    let budget_hold_seconds = f_opt_f64_bounded(
        &mut errs,
        entries,
        "budget_hold_seconds",
        Bounds {
            ge: Some(0.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(300.0);
    let observability = f_model(
        &mut errs,
        entries,
        "observability",
        "ObservabilityConfig",
        validate_observability,
    )
    .unwrap_or_default();
    let alerts = f_model(
        &mut errs,
        entries,
        "alerts",
        "AlertsConfig",
        validate_alerts,
    )
    .unwrap_or_default();
    let audit =
        f_model(&mut errs, entries, "audit", "AuditConfig", validate_audit).unwrap_or_default();
    let smtp = f_nullable_model(&mut errs, entries, "smtp", "SmtpConfig", validate_smtp);
    let invite_ttl_hours = f_opt_i64_bound(
        &mut errs,
        entries,
        "invite_ttl_hours",
        Some(1),
        None,
        Some(MAX_INVITE_TTL_HOURS),
    )
    .unwrap_or(24);
    let invite_base_url = f_nullable_str_min(&mut errs, entries, "invite_base_url", 1);
    let model_rate_limits_raw =
        f_opt_dict(&mut errs, entries, "model_rate_limits").unwrap_or_default();
    let mut model_rate_limit_names: Vec<String> = Vec::new();
    let mut model_rate_limits: Vec<(String, ModelRateLimit)> = Vec::new();
    for (name, value) in &model_rate_limits_raw {
        match validate_model_rate_limit(value) {
            Ok(limit) => {
                model_rate_limit_names.push(name.clone());
                model_rate_limits.push((name.clone(), limit));
            }
            Err(child) => relocate_dict(&mut errs, "model_rate_limits", name, child),
        }
    }
    let limit_policies_raw = f_opt_dict(&mut errs, entries, "limit_policies").unwrap_or_default();
    let mut limit_policy_names: Vec<String> = Vec::new();
    let mut limit_policies: Vec<(String, LimitPolicy)> = Vec::new();
    for (name, value) in &limit_policies_raw {
        match validate_limit_policy_value(value) {
            Ok(policy) => {
                limit_policy_names.push(name.clone());
                limit_policies.push((name.clone(), policy));
            }
            Err(child) => relocate_dict(&mut errs, "limit_policies", name, child),
        }
    }
    // `governance.budget_policies` is first-start seed input only, like
    // `limit_policies`: imported once into policy records, never carried by
    // the stored document.
    let budget_policies_raw = f_opt_dict(&mut errs, entries, "budget_policies").unwrap_or_default();
    let mut budget_policies: Vec<(String, crate::policy::budget::BudgetBody)> = Vec::new();
    for (name, value) in &budget_policies_raw {
        match serde_json::from_value::<crate::policy::budget::BudgetBody>(super::loader::to_json(
            value,
        )) {
            Ok(body) => match crate::policy::budget::validate_body(&body) {
                Ok(()) => budget_policies.push((name.clone(), body)),
                Err(message) => errs.push(VErr::value_error(
                    format!("budget_policies.{name}: {message}"),
                    Value::Str(name.to_string()),
                )),
            },
            Err(err) => errs.push(VErr::value_error(
                format!("budget_policies.{name}: {err}"),
                Value::Str(name.to_string()),
            )),
        }
    }
    let default_limit_policies = f_model(
        &mut errs,
        entries,
        "default_limit_policies",
        "DefaultLimitPolicies",
        validate_default_policies,
    )
    .unwrap_or_default();
    let guardrail_policies_raw =
        f_opt_dict(&mut errs, entries, "guardrail_policies").unwrap_or_default();
    let mut guardrail_policy_names: Vec<String> = Vec::new();
    let mut guardrail_policies: Vec<(String, Vec<GuardrailStep>)> = Vec::new();
    for (name, value) in &guardrail_policies_raw {
        match validate_guardrail_policy_value(value) {
            Ok(steps) => {
                guardrail_policy_names.push(name.clone());
                guardrail_policies.push((name.clone(), steps));
            }
            Err(child) => relocate_dict(&mut errs, "guardrail_policies", name, child),
        }
    }
    let default_guardrail_policy = f_nullable_str(&mut errs, entries, "default_guardrail_policy");
    let currency = f_opt_str_min(&mut errs, entries, "currency", 1).unwrap_or_else(|| "EUR".into());
    let cache_ratio = f_opt_f64_bounded(
        &mut errs,
        entries,
        "cache_ratio",
        Bounds {
            ge: Some(0.0),
            le: Some(1.0),
            ..Bounds::default()
        },
    )
    .unwrap_or(1.0);
    let upstream_check = f_opt_enum(&mut errs, entries, "upstream_model_check", &["warn", "off"])
        .unwrap_or_else(|| "warn".into());
    let sso = f_nullable_model(&mut errs, entries, "sso", "SsoConfig", validate_sso);
    let oauth = f_nullable_model(&mut errs, entries, "oauth", "OAuthConfig", validate_oauth);
    let scim = f_nullable_model(&mut errs, entries, "scim", "ScimConfig", validate_scim);
    // Retired: the admin UI no longer accepts API keys as a login. The key is
    // still parsed (a stored document or YAML of an older release may carry
    // it, and a wrong type stays an error) but has no effect.
    let _retired_api_key_login = f_opt_bool(&mut errs, entries, "api_key_login");
    let password_login = f_opt_bool(&mut errs, entries, "password_login").unwrap_or(true);
    let master_key_login = f_opt_bool(&mut errs, entries, "master_key_login").unwrap_or(true);
    let login_model_catalog =
        f_opt_bool(&mut errs, entries, "login_model_catalog").unwrap_or(false);
    let login_show_providers =
        f_opt_bool(&mut errs, entries, "login_show_providers").unwrap_or(false);
    let admin_hidden_pages = match f_opt_str_list(&mut errs, entries, "admin_hidden_pages") {
        Some(names) => {
            let hideable: Vec<String> = ADMIN_PAGES
                .iter()
                .filter(|page| !LOCKED_ADMIN_PAGES.contains(page))
                .map(|page| page.to_string())
                .collect();
            for (i, name) in names.iter().enumerate() {
                if !hideable.contains(name) {
                    errs.push(VErr {
                        loc: vec![Seg::Field("admin_hidden_pages".to_string()), Seg::Index(i)],
                        msg: String::new(),
                        kind: Kind::Enum(hideable.clone()),
                        input: Some(Value::Str(name.clone())),
                    });
                }
            }
            let mut names = names;
            names.sort();
            names.dedup();
            names
        }
        None => Vec::new(),
    };
    let admin_allowed_ips =
        f_opt_str_list(&mut errs, entries, "admin_allowed_ips").unwrap_or_default();
    for (i, entry) in admin_allowed_ips.iter().enumerate() {
        if crate::net::Cidr::parse_loose(entry).is_none() {
            let mut err = VErr::value_error(
                format!(
                    "{} is not an IP address or network (CIDR)",
                    crate::textfmt::quote(entry)
                ),
                Value::Str(entry.clone()),
            );
            err.loc = vec![Seg::Field("admin_allowed_ips".to_string()), Seg::Index(i)];
            errs.push(err);
        }
    }
    let responses_state_enabled =
        f_opt_bool(&mut errs, entries, "responses_state_enabled").unwrap_or(false);
    let responses_state_ttl_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "responses_state_ttl_seconds",
        Some(1),
        None,
        Some(2_592_000),
    )
    .unwrap_or(86_400);
    let webauthn_rp_id = f_nullable_str(&mut errs, entries, "webauthn_rp_id");
    let webauthn_origin = f_nullable_str(&mut errs, entries, "webauthn_origin");
    let max_key_lifetime_days = f_nullable_i64_bound(
        &mut errs,
        entries,
        "max_key_lifetime_days",
        Some(1),
        None,
        None,
    );
    let workload_issuers = f_opt_model_list(
        &mut errs,
        entries,
        "workload_issuers",
        validate_workload_issuer,
    )
    .unwrap_or_default();
    require_unique(
        &mut errs,
        input,
        workload_issuers.iter().map(|i| i.id.clone()).collect(),
        "workload issuer id",
    );
    require_unique(
        &mut errs,
        input,
        workload_issuers.iter().map(|i| i.issuer.clone()).collect(),
        "workload issuer",
    );
    let delegation_header = f_opt_str_min(&mut errs, entries, "delegation_header", 1)
        .unwrap_or_else(|| DEFAULT_DELEGATION_HEADER.to_owned());
    if axum::http::HeaderName::from_bytes(delegation_header.as_bytes()).is_err()
        || delegation_header.eq_ignore_ascii_case("authorization")
    {
        errs.push(VErr::value_error(
            format!(
                "delegation_header {} is not a usable header name",
                super::super::textfmt::quote(&delegation_header)
            ),
            input.clone(),
        ));
    }
    let delegation_issuers = f_opt_model_list(
        &mut errs,
        entries,
        "delegation_issuers",
        validate_delegation_issuer,
    )
    .unwrap_or_default();
    require_unique(
        &mut errs,
        input,
        delegation_issuers
            .iter()
            .map(|d| d.issuer.id.clone())
            .collect(),
        "delegation issuer id",
    );
    require_unique(
        &mut errs,
        input,
        delegation_issuers
            .iter()
            .map(|d| d.issuer.issuer.clone())
            .collect(),
        "delegation issuer",
    );
    let chain_header = f_opt_str_min(&mut errs, entries, "chain_header", 1)
        .unwrap_or_else(|| DEFAULT_CHAIN_HEADER.to_owned());
    if axum::http::HeaderName::from_bytes(chain_header.as_bytes()).is_err()
        || chain_header.eq_ignore_ascii_case("authorization")
        || chain_header.eq_ignore_ascii_case(&delegation_header)
    {
        errs.push(VErr::value_error(
            format!(
                "chain_header {} is not a usable header name (nor Authorization, nor the \
                 delegation header)",
                super::super::textfmt::quote(&chain_header)
            ),
            input.clone(),
        ));
    }
    let chain_max_depth = f_opt_i64_bound(
        &mut errs,
        entries,
        "chain_max_depth",
        Some(1),
        None,
        Some(16),
    )
    .unwrap_or(DEFAULT_CHAIN_MAX_DEPTH);
    let chain_max_lifetime_seconds = f_opt_i64_bound(
        &mut errs,
        entries,
        "chain_max_lifetime_seconds",
        Some(60),
        None,
        Some(86_400),
    )
    .unwrap_or(DEFAULT_CHAIN_MAX_LIFETIME_SECONDS);
    let custom_roles_raw = f_opt_dict(&mut errs, entries, "custom_roles").unwrap_or_default();
    // Config order: it decides which invalid entry the
    // role validator reports first.
    let mut custom_roles: crate::rbac::CustomRoles = Vec::new();
    for (name, value) in &custom_roles_raw {
        match value {
            Value::Dict(inner) => {
                let mut grants: Vec<(String, String)> = Vec::new();
                for (permission, scope) in inner {
                    match (permission.as_str(), coerce_str(scope)) {
                        (Some(permission), Ok(s)) => {
                            grants.push((permission.to_string(), s.to_string()));
                        }
                        (Some(permission), Err(res)) => errs.push(VErr {
                            loc: vec![
                                Seg::Field("custom_roles".to_string()),
                                Seg::Field(name.clone()),
                                Seg::Field(permission.to_string()),
                            ],
                            msg: String::new(),
                            kind: res,
                            input: Some(scope.clone()),
                        }),
                        (None, _) => errs.push(VErr {
                            loc: vec![
                                Seg::Field("custom_roles".to_string()),
                                Seg::Field(name.clone()),
                                Seg::Field(key_segment(permission)),
                                Seg::Field("[key]".to_string()),
                            ],
                            msg: String::new(),
                            kind: Kind::StringType,
                            input: Some(permission.clone()),
                        }),
                    }
                }
                custom_roles.push((name.clone(), grants));
            }
            other => errs.push(VErr {
                loc: vec![
                    Seg::Field("custom_roles".to_string()),
                    Seg::Field(name.clone()),
                ],
                msg: String::new(),
                kind: Kind::DictType,
                input: Some((*other).clone()),
            }),
        }
    }
    extras(&mut errs, entries, SETTINGS_FIELDS);
    if let Some(url) = invite_base_url.as_deref() {
        check_http_url(&mut errs, "invite_base_url", url, input);
        // The invite route is appended to it: behind a query or fragment it
        // would be query text, and the link would open the wrong page.
        if url::Url::parse(url).is_ok_and(|u| u.query().is_some() || u.fragment().is_some()) {
            errs.push(VErr::value_error(
                "invite_base_url must not carry a query or fragment",
                input.clone(),
            ));
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    // An alert email without its own (legacy inline) relay sends through
    // the shared one, which must then exist.
    let mut alerts = alerts;
    if let Some(email) = alerts.email.as_mut() {
        if email.smtp.is_none() {
            match &smtp {
                Some(shared) => email.smtp = Some(shared.clone()),
                None => {
                    errs.push(VErr::value_error(
                        "alerts.email has no SMTP relay: configure the shared smtp block \
                         (runtime.smtp in einfachllm.yaml)",
                        input.clone(),
                    ));
                    return Err(errs);
                }
            }
        }
    }
    // _limit_policy_names
    if limit_policy_names.iter().any(|n| n == UNLIMITED_POLICY) {
        errs.push(VErr::value_error(
            "limit_policies must not define 'unlimited': the name is reserved as the \
             explicit opt-out from default_limit_policies",
            input.clone(),
        ));
        return Err(errs);
    }
    if let Some(name) = &default_limit_policies.member {
        if !limit_policy_names.contains(name) {
            errs.push(VErr::value_error(
                format!(
                    "default_limit_policies.member references unknown limit_policy {}",
                    super::super::textfmt::quote(name)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
    }
    if let Some(name) = &default_limit_policies.member_budget {
        if !budget_policies.iter().any(|(policy, _)| policy == name) {
            errs.push(VErr::value_error(
                format!(
                    "default_limit_policies.member_budget references unknown budget policy {}",
                    super::super::textfmt::quote(name)
                ),
                input.clone(),
            ));
            return Err(errs);
        }
    }
    Ok(SettingsConfig {
        end_user_header,
        agent_header,
        session_header,
        key_cache_ttl_seconds,
        tenancy_cache_ttl_seconds,
        admin_principal_cache_ttl_seconds,
        budget_spend_cache_ttl_seconds,
        mcp_tools_list_ttl_seconds,
        a2a_card_ttl_seconds,
        a2a_public_base_url,
        first_byte_timeout_seconds,
        upstream_max_connections,
        upstream_max_keepalive_connections,
        upstream_keepalive_expiry_seconds,
        session_cookie_secure,
        max_request_body_bytes,
        retries_per_target,
        retry_backoff_base_seconds,
        request_deadline_seconds,
        tpm_default_max_completion_tokens,
        circuit_breaker_failures,
        circuit_breaker_cooldown_seconds,
        circuit_breaker_error_ratio,
        circuit_breaker_window_seconds,
        provider_cooldown_seconds,
        provider_cooldown_sync_seconds,
        health_check_interval_seconds,
        rate_limit_redis_url,
        rate_limit_redis_timeout_seconds,
        budget_hold_seconds,
        open_regions,
        observability,
        alerts,
        audit,
        smtp,
        invite_ttl_hours,
        invite_base_url,
        model_rate_limits,
        limit_policies,
        limit_policy_names,
        guardrail_policy_names,
        guardrail_policies,
        default_guardrail_policy,
        default_limit_policies,
        // Runtime-injected by the policy overlay, never parsed from the
        // document: empty until the database records are folded in.
        tool_access_policies: Vec::new(),
        tool_policy_names: Vec::new(),
        default_tool_access_policy: None,
        budget_policies,
        budget_policy_names: Vec::new(),
        cache_policies: Vec::new(),
        cache_policy_names: Vec::new(),
        model_rate_limit_names,
        custom_roles,
        sso,
        oauth,
        scim,
        password_login,
        master_key_login,
        login_model_catalog,
        login_show_providers,
        admin_hidden_pages,
        admin_allowed_ips,
        responses_state_enabled,
        responses_state_ttl_seconds,
        webauthn_rp_id,
        webauthn_origin,
        max_key_lifetime_days,
        workload_issuers,
        delegation_header,
        delegation_issuers,
        chain_header,
        chain_max_depth,
        chain_max_lifetime_seconds,
        currency,
        cache_ratio,
        upstream_model_check: upstream_check,
    })
}

// ---------------------------------------------------------------------------
// top-level config
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Config {
    pub providers: ProvidersConfig,
    pub models: ModelsConfig,
    pub tenancy: Option<TenancyConfig>,
    pub settings: SettingsConfig,
    pub mcp: McpConfig,
    pub a2a: A2aConfig,
}

pub const ROLE_VALUES: &[&str] = &["admin", "member", "finops", "team_admin", "auditor"];

/// The cross-section reference checks, over already-validated sections.
pub fn cross_file_refs(config: &Config, input: &Value) -> Result<(), VErrs> {
    let mut verrs = VErrs::new("Config");
    let providers_by_id: Vec<&Provider> = config.providers.providers.iter().collect();
    for mapping in &config.models.models {
        let Some(provider) = providers_by_id.iter().find(|p| p.id == mapping.provider) else {
            verrs.push(VErr::value_error(
                format!(
                    "model {} references unknown provider {}",
                    super::super::textfmt::quote(&mapping.name),
                    super::super::textfmt::quote(&mapping.provider)
                ),
                input.clone(),
            ));
            return Err(verrs);
        };
        // An EU-region Bedrock provider must stay in the EU: a cross-region
        // inference profile routes the prompt (and the answer) through
        // whatever region its prefix names, and `global` leaves the choice
        // to AWS. A bare foundation-model id has no prefix and no region, so
        // it is dispatched in the provider's own `aws_region` and stays.
        if is_bedrock_protocol(&provider.protocol) && provider.region == "eu" {
            // Case-insensitive: `US.` is the same profile as `us.`.
            let non_eu_profile = |id: &str| -> Option<String> {
                let raw = id.split('.').next().unwrap_or("");
                let prefix = raw.to_ascii_lowercase();
                ["global", "us", "apac", "us-gov", "au", "jp", "ca"]
                    .contains(&prefix.as_str())
                    .then(|| raw.to_owned())
            };
            if mapping.upstream_model.starts_with("arn:") {
                // An ARN names its own region, which wins over `aws_region`.
                // That region is only where the call is *sent*: an
                // `inference-profile/<id>` resource still routes as its id's
                // prefix says (`eu-central-1:…/global.…` goes worldwide), and
                // an `application-inference-profile` copies whatever system
                // profile it was made from, which cannot be read at load.
                let mut parts = mapping.upstream_model.splitn(6, ':');
                let region = parts.nth(3).unwrap_or("");
                let resource = parts.nth(1).unwrap_or("");
                if !region.starts_with("eu-") {
                    verrs.push(VErr::value_error(
                        format!(
                            "model {}: upstream_model {} is a non-EU ARN on EU-region provider {}",
                            super::super::textfmt::quote(&mapping.name),
                            super::super::textfmt::quote(&mapping.upstream_model),
                            super::super::textfmt::quote(&provider.id)
                        ),
                        input.clone(),
                    ));
                    return Err(verrs);
                }
                let routed_outside = resource
                    .strip_prefix("inference-profile/")
                    .and_then(non_eu_profile);
                if let Some(raw) = routed_outside {
                    verrs.push(VErr::value_error(
                        format!(
                            "model {}: upstream_model {} is a {} inference profile on EU-region \
                             provider {}",
                            super::super::textfmt::quote(&mapping.name),
                            super::super::textfmt::quote(&mapping.upstream_model),
                            super::super::textfmt::quote(&raw),
                            super::super::textfmt::quote(&provider.id)
                        ),
                        input.clone(),
                    ));
                    return Err(verrs);
                }
                if resource.starts_with("application-inference-profile/") {
                    verrs.push(VErr::value_error(
                        format!(
                            "model {}: upstream_model {} is an application inference profile, \
                             whose routing cannot be checked, on EU-region provider {}; use an \
                             `eu.` profile or a foundation-model id",
                            super::super::textfmt::quote(&mapping.name),
                            super::super::textfmt::quote(&mapping.upstream_model),
                            super::super::textfmt::quote(&provider.id)
                        ),
                        input.clone(),
                    ));
                    return Err(verrs);
                }
            } else if let Some(raw) = non_eu_profile(&mapping.upstream_model) {
                verrs.push(VErr::value_error(
                    format!(
                        "model {}: upstream_model {} is a {} inference profile on EU-region \
                         provider {}",
                        super::super::textfmt::quote(&mapping.name),
                        super::super::textfmt::quote(&mapping.upstream_model),
                        super::super::textfmt::quote(&raw),
                        super::super::textfmt::quote(&provider.id)
                    ),
                    input.clone(),
                ));
                return Err(verrs);
            }
        }
    }
    // The decision call is a plain JSON POST with a bearer key, so only an
    // `openai` provider can carry it.
    for alias in &config.models.aliases {
        let Some(decision) = &alias.decision else {
            continue;
        };
        let provider = config
            .models
            .models
            .iter()
            .find(|m| m.name == decision.model)
            .and_then(|m| providers_by_id.iter().find(|p| p.id == m.provider));
        if let Some(provider) = provider.filter(|p| p.protocol != "openai") {
            verrs.push(VErr::value_error(
                format!(
                    "alias {}: decision model {} is on provider {}, whose protocol is {} — \
                     it must be openai",
                    super::super::textfmt::quote(&alias.name),
                    super::super::textfmt::quote(&decision.model),
                    super::super::textfmt::quote(&provider.id),
                    super::super::textfmt::quote(&provider.protocol)
                ),
                input.clone(),
            ));
            return Err(verrs);
        }
    }
    // Limit-policy references are checked by `crate::policy::check_references`
    // once the database policies are folded in: the document carries none.
    if let Some(default_guardrail) = &config.settings.default_guardrail_policy {
        if !config
            .settings
            .guardrail_policy_names
            .contains(default_guardrail)
        {
            verrs.push(VErr::value_error(
                format!(
                    "settings references unknown default_guardrail_policy {}",
                    super::super::textfmt::quote(default_guardrail)
                ),
                input.clone(),
            ));
            return Err(verrs);
        }
    }
    if config.settings.scim.as_ref().is_some_and(|s| s.enabled) && config.settings.sso.is_none() {
        verrs.push(VErr::value_error(
            "scim.enabled requires a configured sso block",
            input.clone(),
        ));
        return Err(verrs);
    }
    if !config.settings.password_login && config.settings.sso.is_none() {
        verrs.push(VErr::value_error(
            "password_login: false requires a configured sso block — \
             people would otherwise have no login path",
            input.clone(),
        ));
        return Err(verrs);
    }
    for limited in &config.settings.model_rate_limit_names {
        let known = config.models.models.iter().any(|m| &m.name == limited)
            || config.models.aliases.iter().any(|a| &a.name == limited);
        if !known {
            verrs.push(VErr::value_error(
                format!(
                    "settings.model_rate_limits references unknown model or alias {}",
                    super::super::textfmt::quote(limited)
                ),
                input.clone(),
            ));
            return Err(verrs);
        }
    }
    if let Some(sso) = &config.settings.sso {
        let known_roles: Vec<&str> = ROLE_VALUES
            .iter()
            .copied()
            .chain(
                config
                    .settings
                    .custom_roles
                    .iter()
                    .map(|(name, _)| name.as_str()),
            )
            .collect();
        if !known_roles.contains(&sso.default_role.as_str()) {
            verrs.push(VErr::value_error(
                format!(
                    "sso default_role {} is not a known role",
                    super::super::textfmt::quote(&sso.default_role)
                ),
                input.clone(),
            ));
            return Err(verrs);
        }
        for mapping in &sso.group_mappings {
            if let Some(role) = &mapping.role {
                if !known_roles.contains(&role.as_str()) {
                    verrs.push(VErr::value_error(
                        format!(
                            "sso group mapping {} references unknown role {}",
                            super::super::textfmt::quote(&mapping.group),
                            super::super::textfmt::quote(role)
                        ),
                        input.clone(),
                    ));
                    return Err(verrs);
                }
            }
        }
    }
    Ok(())
}

/// Every config-declared (where, role) pair that attaches a role to a team.
pub fn team_role_assignments(config: &Config) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(sso) = &config.settings.sso {
        for mapping in &sso.group_mappings {
            if let Some(role) = &mapping.role {
                out.push((
                    format!(
                        "sso group mapping {}",
                        super::super::textfmt::quote(&mapping.group)
                    ),
                    role.clone(),
                ));
            }
        }
    }
    out
}

/// Cloud models with no price on either side, sorted — the loader warns.
pub fn unpriced_cloud_models(config: &Config) -> Vec<String> {
    let cloud: Vec<&str> = config
        .providers
        .providers
        .iter()
        .filter(|p| p.type_ == "cloud")
        .map(|p| p.id.as_str())
        .collect();
    let mut names: Vec<String> = config
        .models
        .models
        .iter()
        .filter(|m| {
            cloud.contains(&m.provider.as_str())
                && m.input_price.is_none()
                && m.output_price.is_none()
        })
        .map(|m| m.name.clone())
        .collect();
    names.sort();
    names
}

#[cfg(test)]
mod bounds {
    use super::*;
    use crate::config::yaml::parse;

    fn models_error(aliases_yaml: &str) -> String {
        let input = parse(&format!(
            "models:\n  - name: m\n    provider: p\n    upstream_model: u\n  - name: n\n    provider: p\n    upstream_model: u\n{aliases_yaml}"
        ))
        .expect("yaml");
        validate_models(&input).expect_err("rejected").render()
    }

    fn full_models_error(yaml: &str) -> String {
        validate_models(&parse(yaml).expect("yaml"))
            .expect_err("rejected")
            .render()
    }

    /// `Duration::from_secs_f64` panics on an absurd value, on the alert
    /// worker or the sweeper — the ceilings keep such a value out of the
    /// config instead.
    #[test]
    fn alert_timers_are_capped() {
        let ok = validate_alerts(
            &parse("thresholds: [0.8]\nwebhook: {url: http://h, timeout_seconds: 30}\n")
                .expect("yaml"),
        );
        assert!(ok.is_ok());
        for yaml in [
            "thresholds: [0.8]\nwebhook: {url: http://h, timeout_seconds: 1e30}\n",
            "thresholds: [0.8]\nsweep_interval_seconds: 1e30\n",
        ] {
            let err = validate_alerts(&parse(yaml).expect("yaml"))
                .expect_err("rejected")
                .render();
            assert!(err.contains("must be at most"), "{yaml}: {err}");
        }
    }

    /// Delivered lowest first whatever the YAML order, so a spend that jumps
    /// past several thresholds at once reports 80 % before 100 %.
    #[test]
    fn alert_thresholds_are_sorted_ascending() {
        let cfg =
            validate_alerts(&parse("thresholds: [1.0, 0.8, 0.9]\n").expect("yaml")).expect("valid");
        assert_eq!(cfg.thresholds, [0.8, 0.9, 1.0]);
    }

    /// Asking for admin events nobody would receive is a mistake, and so is a
    /// kind that does not exist.
    #[test]
    fn admin_events_are_known_kinds_with_a_channel() {
        let check =
            |yaml: &str| validate_alerts(&parse(yaml).expect("yaml")).map_err(|errs| errs.render());
        let ok = check(
            "webhook: {url: http://h}\nadmin_events: [key_created, address_changed, key_created]\n",
        );
        assert_eq!(
            ok.expect("valid").admin_events,
            ["address_changed", "key_created"]
        );
        assert!(check("admin_events: []\n").is_ok());
        let err = check("admin_events: [key_created]\n").expect_err("no channel");
        assert!(err.contains("alerts.webhook or alerts.email"), "{err}");
        let err = check("webhook: {url: http://h}\nadmin_events: [logins]\n").expect_err("kind");
        assert!(err.contains("key_created"), "{err}");
    }

    #[test]
    fn admin_addresses_are_addresses_or_networks() {
        let check = |yaml: &str| {
            validate_settings(&parse(yaml).expect("yaml")).map_err(|errs| errs.render())
        };
        let ok = check("admin_allowed_ips: [192.0.2.7, 10.0.0.0/8, 'fd00::/8']\n");
        assert_eq!(ok.expect("valid").admin_allowed_ips.len(), 3);
        assert!(check("{}").expect("valid").admin_allowed_ips.is_empty());
        for bad in ["office", "10.0.0.0/33", "''"] {
            let err = check(&format!("admin_allowed_ips: [{bad}]\n")).expect_err("rejected");
            assert!(err.contains("admin_allowed_ips"), "{err}");
        }
    }

    /// The namespace separator is `__`, so a server id with an underscore
    /// could not be split back out of a tool name.
    #[test]
    fn mcp_server_ids_are_lowercase_kebab() {
        for ok in ["fs", "web-search", "a1"] {
            assert!(mcp_id_ok(ok), "{ok}");
        }
        for bad in ["", "web_search", "Web", "-x", "a.b", "a__b"] {
            assert!(!mcp_id_ok(bad), "{bad}");
        }
    }

    /// Upstream and IdP URLs are absolute http(s) URLs, so a client secret
    /// is never posted to a typo and the authorize redirect always builds.
    #[test]
    fn mcp_urls_must_be_absolute_http() {
        let server = |base: &str| {
            validate_mcp_server(
                &parse(&format!("id: s\nregion: eu\nbase_url: {base}\n")).expect("yaml"),
            )
        };
        assert!(server("http://mcp:9000/mcp").is_ok());
        assert!(server("https://mcp.example.com/mcp").is_ok());
        for bad in ["mcp:9000/mcp", "ftp://mcp/mcp", "/mcp", "https://"] {
            let err = server(bad).expect_err("rejected").render();
            assert!(err.contains("absolute http(s) URL"), "{bad}: {err}");
        }
        let oauth = |token: &str| {
            validate_mcp_oauth(
                &parse(&format!(
                    "token_url: {token}\nclient_id: c\nclient_secret: s\n"
                ))
                .expect("yaml"),
            )
        };
        assert!(oauth("https://idp/token").is_ok());
        assert!(oauth("idp/token").is_err());
    }

    /// A provider base_url without a scheme reaches no upstream on any
    /// protocol, and on `bedrock` the signer parses it for the host it
    /// signs — so it is refused at load, where the operator reads it.
    #[test]
    fn provider_base_urls_must_be_absolute_http() {
        let provider = |base: &str| {
            validate_provider(
                &parse(&format!(
                    "id: p\ntype: cloud\nregion: eu\nbase_url: {base}\n"
                ))
                .expect("yaml"),
            )
        };
        assert!(provider("http://ollama:11434/v1").is_ok());
        assert!(provider("https://api.example.com/v1").is_ok());
        for bad in ["api.example.com/v1", "ftp://api/v1", "/v1", "https://"] {
            let err = provider(bad).expect_err("rejected").render();
            assert!(err.contains("absolute http(s) URL"), "{bad}: {err}");
        }
    }

    /// An empty `aws_*` field signs a credential scope with no region, or
    /// with no key: AWS answers 403 and names none of this.
    #[test]
    fn empty_aws_credentials_count_as_missing() {
        let provider = |region: &str| {
            validate_provider(
                &parse(&format!(
                    "id: p\ntype: cloud\nregion: other\nbase_url: https://b/\n\
                     protocol: bedrock\naws_region: {region}\naws_access_key_id: A\n\
                     aws_secret_access_key: s\n"
                ))
                .expect("yaml"),
            )
        };
        assert!(provider("eu-central-1").is_ok());
        let err = provider("''").expect_err("rejected").render();
        assert!(
            err.contains("protocol 'bedrock' requires aws_region"),
            "{err}"
        );
    }

    /// `bedrock_converse` signs with the same static credentials as
    /// `bedrock`: it needs all three, takes no `api_key`, an EU provider's
    /// `aws_region` must be in the EU, and `aws_*` fields belong to the two
    /// Bedrock protocols alone.
    #[test]
    fn bedrock_converse_carries_the_bedrock_credential_rules() {
        let provider = |region: &str, extra: &str| {
            validate_provider(
                &parse(&format!(
                    "id: p\ntype: cloud\nregion: {region}\nbase_url: https://b/\n{extra}"
                ))
                .expect("yaml"),
            )
        };
        let creds = "aws_region: eu-central-1\naws_access_key_id: A\naws_secret_access_key: s\n";
        assert!(provider("eu", &format!("protocol: bedrock_converse\n{creds}")).is_ok());
        let err = provider(
            "eu",
            "protocol: bedrock_converse\naws_region: eu-central-1\n",
        )
        .expect_err("rejected")
        .render();
        assert!(
            err.contains(
                "protocol 'bedrock_converse' requires aws_access_key_id, aws_secret_access_key"
            ),
            "{err}"
        );
        let err = provider(
            "eu",
            &format!("protocol: bedrock_converse\napi_key: k\n{creds}"),
        )
        .expect_err("rejected")
        .render();
        assert!(
            err.contains("'api_key' is not used on protocol 'bedrock_converse'"),
            "{err}"
        );
        let err = provider(
            "eu",
            "protocol: bedrock_converse\naws_region: us-east-1\n\
             aws_access_key_id: A\naws_secret_access_key: s\n",
        )
        .expect_err("rejected")
        .render();
        assert!(err.contains("outside the EU"), "{err}");
        let err = provider("eu", &format!("protocol: openai\n{creds}"))
            .expect_err("rejected")
            .render();
        assert!(
            err.contains("apply only to protocols 'bedrock' and 'bedrock_converse'"),
            "{err}"
        );
    }

    /// An `azure` provider authenticates with exactly one of the resource
    /// key or a complete Entra ID principal; `azure_*` fields belong to
    /// `azure` alone, and the tenant cannot smuggle a path into the token
    /// endpoint.
    #[test]
    fn azure_credentials_are_one_of_key_or_principal() {
        let provider = |extra: &str| {
            validate_provider(
                &parse(&format!(
                    "id: p\ntype: cloud\nregion: eu\n\
                     base_url: https://r.openai.azure.com/openai/v1\n{extra}"
                ))
                .expect("yaml"),
            )
        };
        let principal = "azure_tenant_id: 11111111-2222-3333-4444-555555555555\n\
                         azure_client_id: c\nazure_client_secret: s\n";
        assert!(provider("protocol: azure\napi_key: k\n").is_ok());
        assert!(provider(&format!("protocol: azure\n{principal}")).is_ok());
        assert!(provider(&format!(
            "protocol: azure\n{principal}azure_authority_host: https://login.microsoftonline.us\n"
        ))
        .is_ok());
        for (extra, needle) in [
            ("protocol: azure\n", "requires api_key, or azure_tenant_id"),
            (
                "protocol: azure\napi_key: ''\n",
                "requires api_key, or azure_tenant_id",
            ),
            (
                "protocol: azure\nazure_tenant_id: t\nazure_client_id: c\n",
                "also require azure_client_secret",
            ),
            (
                "protocol: azure\napi_key: k\nazure_tenant_id: t\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "not both",
            ),
            (
                "protocol: azure\napi_key: k\nazure_authority_host: https://l\n",
                "applies only to Entra ID",
            ),
            (
                "protocol: azure\nazure_tenant_id: t/../x\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "tenant GUID or domain",
            ),
            // `..` is a path segment of its own, not a tenant name.
            (
                "protocol: azure\nazure_tenant_id: ..\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "tenant GUID or domain",
            ),
            // So is a lone `.`; a leading or trailing dot names no domain.
            (
                "protocol: azure\nazure_tenant_id: '.'\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "tenant GUID or domain",
            ),
            (
                "protocol: azure\nazure_tenant_id: .contoso.com\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "tenant GUID or domain",
            ),
            (
                "protocol: azure\nazure_tenant_id: contoso.com.\nazure_client_id: c\n\
                 azure_client_secret: s\n",
                "tenant GUID or domain",
            ),
            (
                "protocol: azure\nazure_tenant_id: t\nazure_client_id: c\n\
                 azure_client_secret: s\nazure_authority_host: login\n",
                "azure_authority_host must be an absolute http(s) URL",
            ),
            (
                "api_key: k\nazure_client_id: c\n",
                "apply only to protocol 'azure'",
            ),
        ] {
            let err = provider(extra).expect_err(extra).render();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    /// A `vertex` provider authenticates with its Google service-account key
    /// and nothing else: `api_key` is refused, `google_service_account_json`
    /// belongs to `vertex` alone, and a key that is not a usable
    /// service-account JSON object is refused before it is ever stored.
    #[test]
    fn google_credentials_require_a_service_account_key() {
        let provider = |extra: &str| {
            validate_provider(
                &parse(&format!(
                    "id: p\ntype: cloud\nregion: eu\n\
                     base_url: https://europe-west4-aiplatform.googleapis.com/v1/projects/p/locations/europe-west4\n{extra}"
                ))
                .expect("yaml"),
            )
        };
        let key = r#"google_service_account_json: '{"type":"service_account","client_email":"sa@p.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}'"#;
        assert!(provider(&format!("protocol: vertex\n{key}\n")).is_ok());
        // Vertex serves the compat surface only under a project/location
        // root: a bare regional host would 404 on every request.
        let bare = validate_provider(
            &parse(&format!(
                "id: p\ntype: cloud\nregion: eu\nprotocol: vertex\n\
                 base_url: https://europe-west4-aiplatform.googleapis.com\n{key}\n"
            ))
            .expect("yaml"),
        )
        .expect_err("bare host")
        .render();
        assert!(
            bare.contains("must end in /projects/<project>/locations/<location>"),
            "{bare}"
        );
        for (extra, needle) in [
            // A vertex provider with neither credential is refused.
            ("protocol: vertex\n", "requires google_service_account_json"),
            (
                "protocol: vertex\ngoogle_service_account_json: ''\n",
                "requires google_service_account_json",
            ),
            // api_key is not the vertex credential.
            (
                "protocol: vertex\napi_key: k\n",
                "'api_key' is not used on protocol 'vertex'",
            ),
            // The key must parse as JSON and carry the mint's fields.
            (
                "protocol: vertex\ngoogle_service_account_json: 'not json'\n",
                "is not a JSON object",
            ),
            (
                "protocol: vertex\ngoogle_service_account_json: '{\"type\":\"service_account\",\"private_key\":\"k\"}'\n",
                "missing a non-empty 'client_email'",
            ),
            (
                "protocol: vertex\ngoogle_service_account_json: '{\"client_email\":\"e\"}'\n",
                "missing a non-empty 'private_key'",
            ),
            (
                "protocol: vertex\ngoogle_service_account_json: '[]'\n",
                "is not a JSON object",
            ),
            // Only a service-account key can be minted with.
            (
                "protocol: vertex\ngoogle_service_account_json: '{\"type\":\"authorized_user\",\"client_email\":\"e\",\"private_key\":\"k\"}'\n",
                "is not a service-account key",
            ),
            // The key belongs to `vertex` alone.
            (
                "api_key: k\ngoogle_service_account_json: '{}'\n",
                "applies only to protocol 'vertex'",
            ),
        ] {
            let err = provider(extra).expect_err(extra).render();
            assert!(err.contains(needle), "{extra}: {err}");
        }
    }

    /// An EU-region Bedrock provider must not cross the border: a
    /// cross-region inference profile (`us.`, `apac.`, `global.`, …) or an ARN
    /// naming a non-EU region would route the prompt outside the EU whatever
    /// `region: eu` says. Prefix matching is case-insensitive — `US.` is the
    /// same profile — and a bare foundation-model id stays in `aws_region`.
    #[test]
    fn eu_bedrock_models_must_stay_in_the_eu() {
        let err_of = |provider: &str, upstream: &str| {
            let providers = parse(&format!(
                "providers:\n  - id: b\n    type: cloud\n    base_url: https://b/\n{provider}"
            ))
            .expect("yaml");
            let models = parse(&format!(
                "models:\n  - name: m\n    provider: b\n    upstream_model: {}\n",
                serde_json::Value::String(upstream.to_string())
            ))
            .expect("yaml");
            let providers = validate_providers(&providers).expect("providers");
            let models = validate_models(&models).expect("models");
            let config = Config {
                providers,
                models,
                tenancy: None,
                settings: validate_settings(&parse("{}").expect("yaml")).expect("settings"),
                mcp: validate_mcp(&parse("{}").expect("yaml")).expect("mcp"),
                a2a: validate_a2a(&parse("{}").expect("yaml")).expect("a2a"),
            };
            cross_file_refs(&config, &Value::Dict(Vec::new()))
                .map(|_| String::new())
                .unwrap_or_else(|errs| errs.render())
        };
        let eu_bedrock =
            "    region: eu\n    protocol: bedrock\n    aws_region: eu-central-1\n    \
                          aws_access_key_id: A\n    aws_secret_access_key: s\n";
        // In-region ids pass: the bare model dispatched in `aws_region`, and
        // the EU cross-region profile.
        for ok in [
            "anthropic.claude-3-5-sonnet",
            "eu.anthropic.claude-3-5-sonnet",
            "arn:aws:bedrock:eu-central-1:111122223333:inference-profile/eu.anthropic.claude",
        ] {
            assert_eq!(err_of(eu_bedrock, ok), "", "{ok} must load");
        }
        for (bad, prefix) in [
            ("global.anthropic.claude-3-5-sonnet", "global"),
            ("us.anthropic.claude-3-5-sonnet", "us"),
            ("US.anthropic.claude-3-5-sonnet", "US"),
            ("apac.anthropic.claude-3-5-sonnet", "apac"),
            ("APAC.anthropic.claude-3-5-sonnet", "APAC"),
            ("us-gov.anthropic.claude-3-5-sonnet", "us-gov"),
            ("au.anthropic.claude-3-5-sonnet", "au"),
            ("AU.anthropic.claude-3-5-sonnet", "AU"),
            ("jp.anthropic.claude-3-5-sonnet", "jp"),
            ("JP.anthropic.claude-3-5-sonnet", "JP"),
            ("ca.anthropic.claude-3-5-sonnet", "ca"),
            ("CA.anthropic.claude-3-5-sonnet", "CA"),
        ] {
            let err = err_of(eu_bedrock, bad);
            assert!(
                err.contains("inference profile on EU-region provider"),
                "{bad}: {err}"
            );
            assert!(err.contains(&format!("is a '{prefix}'")), "{bad}: {err}");
        }
        // The Converse protocol crosses the same border the same way.
        let eu_converse = eu_bedrock.replace("protocol: bedrock", "protocol: bedrock_converse");
        assert_eq!(
            err_of(&eu_converse, "eu.mistral.mistral-large-2407-v1:0"),
            ""
        );
        assert!(err_of(&eu_converse, "us.meta.llama3-3-70b-instruct-v1:0")
            .contains("inference profile on EU-region provider"));
        // An ARN carries its own region, which wins over `aws_region`.
        for bad in [
            "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.anthropic.claude",
            "arn:aws:bedrock:ap-southeast-1:111122223333:foundation-model/anthropic.claude",
            "arn:aws:bedrock::111122223333:inference-profile/global.anthropic.claude",
        ] {
            let err = err_of(eu_bedrock, bad);
            assert!(err.contains("non-EU ARN"), "{bad}: {err}");
        }
        // An EU ARN is only where the call is sent: a system profile id in
        // it still routes as its prefix says, and an application profile's
        // routing cannot be read at load.
        for (bad, prefix) in [
            (
                "arn:aws:bedrock:eu-central-1:111122223333:inference-profile/global.anthropic.claude",
                "global",
            ),
            (
                "arn:aws:bedrock:eu-west-1:111122223333:inference-profile/US.anthropic.claude",
                "US",
            ),
        ] {
            let err = err_of(eu_bedrock, bad);
            assert!(
                err.contains(&format!("is a '{prefix}' inference profile")),
                "{bad}: {err}"
            );
        }
        let err = err_of(
            eu_bedrock,
            "arn:aws:bedrock:eu-central-1:111122223333:application-inference-profile/abc123",
        );
        assert!(err.contains("application inference profile"), "{err}");
        assert_eq!(
            err_of(
                eu_bedrock,
                "arn:aws:bedrock:eu-central-1:111122223333:foundation-model/anthropic.claude"
            ),
            "",
            "an EU foundation-model ARN must load"
        );
        // The check is scoped to Bedrock on `region: eu` only: the same id on
        // another protocol, or in another region, is the operator's business.
        let other_bedrock =
            "    region: other\n    protocol: bedrock\n    aws_region: us-east-1\n    \
                             aws_access_key_id: A\n    aws_secret_access_key: s\n";
        for (provider, upstream) in [
            (
                "    region: eu\n    protocol: openai\n",
                "us.anthropic.claude",
            ),
            (other_bedrock, "us.anthropic.claude"),
            (other_bedrock, "arn:aws:bedrock:us-east-1:1:i"),
        ] {
            assert_eq!(err_of(provider, upstream), "", "{provider} {upstream}");
        }
    }

    /// `app_name` becomes the RFC 5424 APP-NAME header field of every
    /// forwarded audit event: a space would end the field and a CR/LF the
    /// frame, so both are refused at load.
    #[test]
    fn syslog_app_name_is_one_header_field() {
        let syslog = |app: &str| {
            validate_audit(
                &parse(&format!(
                    "syslog: {{host: collector.example, app_name: {app:?}}}\n"
                ))
                .expect("yaml"),
            )
            .map(|cfg| cfg.syslog.expect("syslog").app_name)
        };
        assert_eq!(syslog("einfachllm").expect("valid"), "einfachllm");
        assert_eq!(
            syslog("einfachllm-gateway").expect("valid"),
            "einfachllm-gateway"
        );
        for bad in ["app name", "app\r\n<110>1 forged", "app\nname", "app\rname"] {
            let err = syslog(bad).expect_err(bad).render();
            assert!(err.contains("app_name"), "{bad}: {err}");
            assert!(
                err.contains("must not contain spaces, CR or LF"),
                "{bad}: {err}"
            );
        }
    }

    /// A pattern the inference audit cannot compile would be skipped at
    /// boot, retaining what the operator asked to redact.
    #[test]
    fn redact_patterns_must_compile() {
        let err = validate_audit(&parse("redact_patterns: ['(']\n").expect("yaml"))
            .expect_err("rejected")
            .render();
        assert!(err.contains("does not compile"), "{err}");
        assert!(validate_audit(&parse("redact_patterns: ['\\d{4}']\n").expect("yaml")).is_ok());
    }

    #[test]
    fn alias_targets_must_be_models_and_names_must_be_grantable() {
        let err = models_error(
            "aliases:\n  - name: a\n    targets: [m]\n  - name: b\n    targets: [a]\n",
        );
        assert!(err.contains("alias 'b' targets alias 'a'"), "{err}");
        let err = full_models_error(concat!(
            "models:\n  - name: m\n    provider: p\n    upstream_model: u\n",
            "    access_groups: [shared]\n",
            "aliases:\n  - name: shared\n    targets: [m]\n",
        ));
        assert!(
            err.contains("alias 'shared' collides with an access group name"),
            "{err}"
        );
        for yaml in [
            "models:\n  - name: ''\n    provider: p\n    upstream_model: u\n",
            "models:\n  - name: m\n    provider: ''\n    upstream_model: u\n",
            "models:\n  - name: m\n    provider: p\n    upstream_model: ''\n",
            concat!(
                "models:\n  - name: m\n    provider: p\n    upstream_model: u\n",
                "aliases:\n  - name: ''\n    targets: [m]\n",
            ),
            concat!(
                "models:\n  - name: m\n    provider: p\n    upstream_model: u\n",
                "aliases:\n  - name: a\n    targets: ['']\n",
            ),
        ] {
            let err = full_models_error(yaml);
            assert!(err.contains("must not be empty"), "{yaml}: {err}");
        }
    }

    #[test]
    fn decision_routing_needs_a_model_and_a_described_choice() {
        let alias = |rest: &str| format!("aliases:\n  - name: a\n{rest}");
        let targets = "    targets: [{model: m, when: easy}, {model: n, when: hard}]\n";
        let decision = "    routing: decision\n    decision: {model: d}\n";
        for (yaml, want) in [
            (
                format!("    routing: decision\n{targets}"),
                "no `decision.model`",
            ),
            (
                format!("{decision}    targets: [{{model: m, when: easy}}]\n"),
                "fewer than two targets",
            ),
            (
                format!("{decision}    targets: [{{model: m, when: easy}}, n]\n"),
                "target 'n' has no `when`",
            ),
            (
                format!(
                    "{decision}    targets: [{{model: m, when: easy}}, {{model: n, when: ' '}}]\n"
                ),
                "target 'n' has no `when`",
            ),
            (
                format!("    routing: decision\n    decision: {{model: m}}\n{targets}"),
                "lists its decision model 'm' as a target",
            ),
            (
                format!("{decision}{targets}    policy: {{local_first: true}}\n"),
                "cannot be combined",
            ),
            (
                "    decision: {model: d}\n    targets: [m, n]\n".to_string(),
                "requires `routing: decision`",
            ),
            (targets.to_string(), "requires `routing: decision`"),
            (
                format!("{decision}{targets}"),
                "alias 'a' names unknown decision model 'd'",
            ),
        ] {
            let err = models_error(&alias(&yaml));
            assert!(err.contains(want), "{yaml}: {err}");
        }
        let input = parse(&format!(
            "models:\n  - name: m\n    provider: p\n    upstream_model: u\n  - name: n\n    provider: p\n    upstream_model: u\n  - name: d\n    provider: p\n    upstream_model: u\n{}",
            alias(&format!("{decision}{targets}"))
        ))
        .expect("yaml");
        let config = validate_models(&input)
            .map_err(|e| e.render())
            .expect("valid");
        let decision = config.aliases[0].decision.as_ref().expect("decision");
        assert_eq!(decision.timeout_seconds, 1.0);
        assert_eq!(decision.min_confidence, None);
    }

    #[test]
    fn a_removed_routing_strategy_names_its_replacement() {
        for (old, want) in [
            ("round_robin", "use `balanced`"),
            ("least_busy", "use `balanced`"),
            ("latency", "use `balanced`"),
            ("cost", "use `priority` and list the cheapest"),
        ] {
            let err = models_error(&format!(
                "aliases:\n  - name: a\n    routing: {old}\n    targets: [m]\n"
            ));
            assert!(err.contains(want), "{old}: {err}");
        }
        let err = models_error("aliases:\n  - name: a\n    routing: random\n    targets: [m]\n");
        assert!(err.contains("balanced"), "{err}");
    }

    #[test]
    fn alias_accepts_a_budget_policy() {
        let input = parse("models:\n  - name: m\n    provider: p\n    upstream_model: u\naliases:\n  - name: a\n    targets: [m]\n    budget_policy: monthly\n").expect("yaml");
        let config = validate_models(&input)
            .map_err(|e| e.render())
            .expect("valid");
        assert_eq!(config.aliases[0].budget_policy.as_deref(), Some("monthly"));
    }

    #[test]
    fn alias_rejects_duplicate_targets() {
        let err = models_error("aliases:\n  - name: a\n    targets: [m, n, m]\n");
        assert!(
            err.contains("alias 'a' lists target 'm' more than once"),
            "{err}"
        );
        let input = parse("models:\n  - name: m\n    provider: p\n    upstream_model: u\naliases:\n  - name: a\n    targets: [m]\n").expect("yaml");
        assert!(validate_models(&input).is_ok());
    }

    /// The flat-rate marker is informational: absent means false, an
    /// explicit true/false round-trips, and a non-bool is refused.
    #[test]
    fn model_subscription_defaults_false_and_round_trips() {
        let base = "models:\n  - name: m\n    provider: p\n    upstream_model: u\n";
        let cfg = validate_models(&parse(base).expect("yaml")).expect("valid");
        assert!(!cfg.models[0].subscription);
        for (yaml, want) in [
            ("    subscription: true\n", true),
            ("    subscription: false\n", false),
        ] {
            let cfg =
                validate_models(&parse(&format!("{base}{yaml}")).expect("yaml")).expect("valid");
            assert_eq!(cfg.models[0].subscription, want, "{yaml}");
        }
        let err = full_models_error(&format!("{base}    subscription: maybe\n"));
        assert!(err.contains("subscription"), "{err}");
    }

    /// Alert emails send through the shared relay unless the block still
    /// spells its own inline (the format before `smtp` existed).
    #[test]
    fn alert_email_resolves_its_relay() {
        let shared = "smtp: {host: shared.example, from_addr: gw@example.com}\n";
        let cfg = validate_settings(
            &parse(&format!(
                "{shared}alerts: {{email: {{to: [ops@example.com]}}}}\n"
            ))
            .expect("yaml"),
        )
        .expect("valid");
        let email = cfg.alerts.email.expect("email");
        assert_eq!(email.to, ["ops@example.com"]);
        let relay = email.smtp.expect("resolved");
        assert_eq!(relay, cfg.smtp.expect("shared"));
        assert_eq!((relay.port, relay.starttls), (587, true));

        let legacy = validate_settings(
            &parse(&format!(
                "{shared}alerts: {{email: {{host: own.example, port: 25, \
                 from_addr: alerts@example.com, to: [ops@example.com]}}}}\n"
            ))
            .expect("yaml"),
        )
        .expect("valid");
        let relay = legacy.alerts.email.and_then(|e| e.smtp).expect("inline");
        assert_eq!(
            (relay.host.as_str(), relay.port, relay.from_addr.as_str()),
            ("own.example", 25, "alerts@example.com")
        );

        let err =
            validate_settings(&parse("alerts: {email: {to: [ops@example.com]}}\n").expect("yaml"))
                .expect_err("no relay")
                .render();
        assert!(err.contains("alerts.email has no SMTP relay"), "{err}");
        // An inline relay is whole or refused: a port alone names no host.
        let err = validate_settings(
            &parse(&format!(
                "{shared}alerts: {{email: {{port: 25, to: [ops@example.com]}}}}\n"
            ))
            .expect("yaml"),
        )
        .expect_err("partial inline relay")
        .render();
        assert!(err.contains("host"), "{err}");
    }

    /// Every float setting that becomes a `Duration` is capped at
    /// `MAX_DURATION_SECONDS`: `from_secs_f64` panics on `inf` and on finite
    /// values past ~1.8e19 s, and these are read on the request path, at
    /// boot or under a lock. The ceiling itself is accepted, and a value
    /// under the lower bound is still refused (the field is really read).
    #[test]
    fn duration_settings_are_capped_below_what_a_duration_can_hold() {
        let errors = |validate: &dyn Fn(&Value) -> Result<(), String>, field: &str, value: &str| {
            let doc = parse(&format!("{field}: {value}\n")).expect("yaml");
            validate(&doc).err().unwrap_or_default()
        };
        let settings = |doc: &Value| validate_settings(doc).map(drop).map_err(|e| e.render());
        let provider = |doc: &Value| validate_provider(doc).map(drop).map_err(|e| e.render());
        let rollup = |doc: &Value| validate_rollup(doc).map(drop).map_err(|e| e.render());
        let s3 = |doc: &Value| {
            validate_s3_export("S3ExportConfig", doc)
                .map(drop)
                .map_err(|e| e.render())
        };
        type Validator<'a> = &'a dyn Fn(&Value) -> Result<(), String>;
        let cases: [(Validator<'_>, &str); 17] = [
            (&settings, "key_cache_ttl_seconds"),
            (&settings, "admin_principal_cache_ttl_seconds"),
            (&settings, "first_byte_timeout_seconds"),
            (&settings, "upstream_keepalive_expiry_seconds"),
            (&settings, "request_deadline_seconds"),
            (&settings, "circuit_breaker_cooldown_seconds"),
            (&settings, "circuit_breaker_window_seconds"),
            (&settings, "provider_cooldown_seconds"),
            (&settings, "provider_cooldown_sync_seconds"),
            (&settings, "health_check_interval_seconds"),
            (&settings, "rate_limit_redis_timeout_seconds"),
            (&provider, "first_byte_timeout_seconds"),
            (&provider, "read_timeout_seconds"),
            (&rollup, "interval_seconds"),
            (&rollup, "lag_seconds"),
            (&s3, "interval_seconds"),
            (&s3, "lag_seconds"),
        ];
        for (validate, field) in cases {
            for absurd in ["1e300", "\"inf\"", "31536001"] {
                let err = errors(validate, field, absurd);
                assert!(
                    err.contains(field) && err.contains("31536000"),
                    "{field}: {absurd} must be refused, got {err:?}"
                );
            }
            let err = errors(validate, field, "31536000");
            assert!(
                !err.contains(field),
                "{field}: the ceiling is allowed, got {err}"
            );
            let err = errors(validate, field, "-1");
            assert!(
                err.contains(field),
                "{field}: -1 must be refused, got {err:?}"
            );
        }
    }

    #[test]
    fn workload_issuers_take_one_key_source_and_asymmetric_algorithms() {
        let defaults = validate_settings(&parse("{}").expect("yaml")).expect("valid");
        assert!(defaults.workload_issuers.is_empty());
        let set = validate_settings(
            &parse(
                "workload_issuers:\n\
                 - {id: prod, issuer: https://oidc.prod.example, audience: einfachllm, discovery: true}\n\
                 - {id: lab, issuer: lab, audience: gw, jwks: {keys: [{kty: EC, kid: k1}]}}\n",
            )
            .expect("yaml"),
        )
        .expect("valid");
        assert_eq!(set.workload_issuers.len(), 2);
        assert_eq!(set.workload_issuers[0].algorithms, ["RS256", "ES256"]);
        assert_eq!(set.workload_issuers[0].max_token_lifetime_seconds, 86_400);
        assert_eq!(
            set.workload_issuers[1].jwks.as_ref().unwrap()["keys"][0]["kid"],
            "k1"
        );
        for (yaml, needle) in [
            // No key source, and two of them.
            ("[{id: a, issuer: https://i, audience: x}]", "exactly one"),
            (
                "[{id: a, issuer: https://i, audience: x, discovery: true, jwks_uri: https://i/k}]",
                "exactly one",
            ),
            (
                "[{id: a, issuer: i, audience: x, discovery: true}]",
                "http(s) issuer",
            ),
            ("[{id: a, issuer: i, audience: x, jwks_uri: k}]", "jwks_uri"),
            (
                "[{id: a, issuer: i, audience: x, jwks: {keys: []}}]",
                "non-empty",
            ),
            (
                "[{id: a, issuer: https://i, audience: x, discovery: true, algorithms: [HS256]}]",
                "not allowed",
            ),
            (
                "[{id: a, issuer: https://i, audience: x, discovery: true, \
                 max_token_lifetime_seconds: 999999999}]",
                "max_token_lifetime_seconds",
            ),
            (
                "[{id: a, issuer: https://i, audience: x, discovery: true}, \
                 {id: a, issuer: https://j, audience: x, discovery: true}]",
                "duplicate workload issuer id",
            ),
            (
                "[{id: a, issuer: https://i, audience: x, discovery: true}, \
                 {id: b, issuer: https://i, audience: x, discovery: true}]",
                "duplicate workload issuer",
            ),
        ] {
            let err =
                validate_settings(&parse(&format!("workload_issuers: {yaml}\n")).expect("yaml"))
                    .expect_err(yaml)
                    .render();
            assert!(err.contains(needle), "{yaml}: {err}");
        }
    }

    #[test]
    fn invite_settings_are_bounded() {
        let defaults = validate_settings(&parse("{}").expect("yaml")).expect("valid");
        assert_eq!(defaults.invite_ttl_hours, 24);
        assert!(defaults.invite_base_url.is_none() && defaults.smtp.is_none());
        let set = validate_settings(
            &parse("invite_ttl_hours: 72\ninvite_base_url: https://llm.example\n").expect("yaml"),
        )
        .expect("valid");
        assert_eq!(set.invite_ttl_hours, 72);
        assert_eq!(set.invite_base_url.as_deref(), Some("https://llm.example"));
        for yaml in [
            "invite_ttl_hours: 0\n",
            "invite_ttl_hours: 721\n",
            "invite_base_url: llm.example\n",
            "invite_base_url: ftp://llm.example\n",
            "invite_base_url: https://llm.example/gw?x=1\n",
            "invite_base_url: \"https://llm.example/#top\"\n",
            "smtp: {host: h}\n",
            "smtp: {host: h, from_addr: gw@example.com, username: u}\n",
            "smtp: {host: h, from_addr: gw@example.com, password: p}\n",
        ] {
            assert!(
                validate_settings(&parse(yaml).expect("yaml")).is_err(),
                "{yaml}"
            );
        }
    }

    /// `responses` is a wire choice, not a chat feature: it has to be a
    /// declarable value, and declaring it must not disturb the other
    /// capabilities the entry carries (the chat demotion reads those).
    #[test]
    fn responses_is_a_declarable_capability() {
        assert!(CAPABILITIES.contains(&"responses"));
        let cfg = validate_models(
            &parse(
                "models:\n  - name: m\n    provider: p\n    upstream_model: u\n    \
                 capabilities: [tools, responses]\n",
            )
            .expect("yaml"),
        )
        .expect("valid");
        assert_eq!(cfg.models[0].capabilities, ["tools", "responses"]);
        // A value outside the enum is still refused.
        let err = validate_models(
            &parse(
                "models:\n  - name: m\n    provider: p\n    upstream_model: u\n    \
                 capabilities: [nonsense]\n",
            )
            .expect("yaml"),
        )
        .expect_err("unknown capability")
        .render();
        assert!(err.contains("must be one of"), "{err}");
    }

    #[test]
    fn schema_bounds_are_snapshot_bounds() {
        // The snapshot keeps these as `u32` and refuses a body cap of 0.
        let too_big = u32::MAX as i64 + 1;
        for (field, value) in [
            ("max_request_body_bytes", 0),
            ("retries_per_target", too_big),
            ("circuit_breaker_failures", too_big),
        ] {
            let input = parse(&format!("{field}: {value}")).expect("yaml");
            let err = validate_settings(&input).expect_err(field).render();
            assert!(err.contains(field), "{err}");
        }
        let ok = parse(&format!(
            "retries_per_target: {}\ncircuit_breaker_failures: {}\nmax_request_body_bytes: 1",
            u32::MAX,
            u32::MAX
        ))
        .expect("yaml");
        assert!(validate_settings(&ok).is_ok());
        let weight = parse(&format!("model: m\nweight: {too_big}")).expect("yaml");
        assert!(validate_alias_target(&weight).is_err());
        let conc = parse(&format!(
            "id: p\ntype: local\nregion: local\nbase_url: http://x\nmax_concurrency: {too_big}"
        ))
        .expect("yaml");
        assert!(validate_provider(&conc).is_err());
    }

    #[test]
    fn admin_hidden_pages_default_empty_and_refuse_locked_or_unknown() {
        let defaults = validate_settings(&parse("{}").expect("yaml")).expect("valid");
        assert!(defaults.admin_hidden_pages.is_empty());
        // Sorted and deduplicated, so the session and the editor read one order.
        let set = validate_settings(
            &parse("admin_hidden_pages: [orgs, mcp, orgs, compliance]").expect("yaml"),
        )
        .expect("valid");
        assert_eq!(set.admin_hidden_pages, ["compliance", "mcp", "orgs"]);
        // Every unlocked page can be hidden at once.
        let all: Vec<&str> = ADMIN_PAGES
            .iter()
            .copied()
            .filter(|p| !LOCKED_ADMIN_PAGES.contains(p))
            .collect();
        let every = parse(&format!("admin_hidden_pages: [{}]", all.join(", "))).expect("yaml");
        assert_eq!(
            validate_settings(&every)
                .expect("valid")
                .admin_hidden_pages
                .len(),
            all.len()
        );
        for page in LOCKED_ADMIN_PAGES.iter().chain(&["nope"]) {
            let input = parse(&format!("admin_hidden_pages: [usage, {page}]")).expect("yaml");
            let err = validate_settings(&input).expect_err(page).render();
            assert!(err.contains("admin_hidden_pages[1]"), "{err}");
        }
        assert!(LOCKED_ADMIN_PAGES.iter().all(|p| ADMIN_PAGES.contains(p)));
    }
}

#[cfg(test)]
mod team_refs {
    // A user's `teams` entries are team ids or `{id, role}` objects.
    use super::*;
    use crate::config::yaml::parse;

    /// A tenancy file with one agent `bot` owned by `owner`; `extra` is
    /// appended to the agent block, `owner_entry` replaces the owner user.
    fn agent_tenancy(extra: &str, owner_entry: &str) -> Result<TenancyConfig, String> {
        let text = format!(
            "organizations:\n  - {{id: acme, name: A}}\n  - {{id: other, name: O}}\n\
             teams:\n  - {{id: t, org: acme, name: T}}\n  - {{id: far, org: other, name: F}}\n\
             users:\n  - id: bot\n    org: acme\n    type: service\n    agent:\n      \
             owner: owner\n{extra}{owner_entry}"
        );
        validate_tenancy(&parse(&text).expect("yaml")).map_err(|errs| errs.render())
    }

    const OWNER: &str = "  - {id: owner, org: acme, type: human, email: o@example.com}\n";

    /// An org's region list: absent or `null` follows the deployment default,
    /// a list is its own, the legacy `allow_non_eu: true` opens every
    /// continent, and `unassigned` (or no region at all) is refused.
    #[test]
    fn an_org_names_its_regions_or_follows_the_default() {
        let org = |body: &str| {
            validate_tenancy(
                &parse(&format!("organizations:\n  - {{id: a, name: A{body}}}\n")).unwrap(),
            )
            .map(|t| t.organizations[0].allowed_regions.clone())
            .map_err(|errs| errs.render())
        };
        assert_eq!(org("").unwrap(), None);
        assert_eq!(org(", allowed_regions: null").unwrap(), None);
        assert_eq!(
            org(", allowed_regions: [asia, eu]").unwrap(),
            Some(vec!["asia".to_owned(), "eu".to_owned()])
        );
        assert_eq!(
            org(", allow_non_eu: true").unwrap().map(|r| r.len()),
            Some(crate::region::OPENABLE.len())
        );
        assert_eq!(org(", allow_non_eu: false").unwrap(), None);
        assert!(org(", allowed_regions: [unassigned]").is_err());
        assert!(org(", allowed_regions: [mars]").is_err());
    }

    #[test]
    fn an_agent_block_is_parsed_and_checked_against_the_file() {
        let tenancy = agent_tenancy(
            "      a2a_agent: support\n      description: Bot\n      delegation_teams: [t]\n",
            OWNER,
        )
        .expect("valid");
        assert_eq!(
            tenancy.users[0].agent,
            Some(UserAgent {
                owner: "owner".into(),
                a2a_agent: Some("support".into()),
                description: Some("Bot".into()),
                delegation_teams: vec!["t".into()],
                chain_only: false,
            })
        );
        assert_eq!(tenancy.users[1].agent, None);

        let refused = |extra: &str, owner: &str| agent_tenancy(extra, owner).expect_err("refused");
        assert!(refused("", "").contains("names owner 'owner', which is not a user of this file"));
        assert!(refused(
            "",
            "  - {id: owner, org: other, type: human, email: o@example.com}\n"
        )
        .contains("cannot be owned by 'owner' of org 'other'"));
        assert!(refused("", "  - {id: owner, org: acme, type: service}\n")
            .contains("owner 'owner' is not a human user"));
        assert!(refused("      delegation_teams: [nope]\n", OWNER)
            .contains("unknown delegation team 'nope'"));
        assert!(refused("      delegation_teams: [far]\n", OWNER)
            .contains("cannot take delegations from team 'far'"));
        assert!(refused("      delegation_teams: [t, t]\n", OWNER)
            .contains("duplicate delegation team: 't'"));
        assert!(refused("      colour: red\n", OWNER).contains("is not a known field"));
        let two_links = OWNER.to_owned()
            + "  - {id: bot2, org: acme, type: service, agent: {owner: owner, a2a_agent: s}}\n";
        assert!(refused("      a2a_agent: s\n", &two_links)
            .contains("A2A agent 's' is linked to two agents"));
    }

    #[test]
    fn only_a_service_user_is_an_agent() {
        let input = parse("{id: h, org: o, type: human, email: h@example.com, agent: {owner: x}}")
            .expect("object");
        let rendered = validate_user(&input).expect_err("human agent").render();
        assert!(
            rendered.contains("an agent is a service user"),
            "{rendered}"
        );
        let input = parse("{id: s, org: o, type: service, agent: {}}").expect("object");
        let rendered = validate_user(&input).expect_err("no owner").render();
        assert!(rendered.contains("agent.owner: is required"), "{rendered}");
    }

    fn teams_error(teams_json: &str) -> String {
        let input = parse(&format!(
            "{{\"id\": \"u\", \"org\": \"o\", \"type\": \"human\", \"email\": \"a@b.c\", \"teams\": {teams_json}}}"
        ))
        .expect("object");
        validate_user(&input)
            .expect_err("teams entry fails")
            .render()
    }

    #[test]
    fn a_team_naming_a_removed_ceiling_is_told_where_it_went() {
        for field in REMOVED_TEAM_LIMITS {
            let input = parse(&format!(
                "{{\"id\": \"t\", \"org\": \"o\", \"name\": \"T\", \"{field}\": 5}}"
            ))
            .expect("object");
            let rendered = validate_team(&input).expect_err("removed").render();
            assert!(
                rendered.contains(&format!("team field {field} was removed")),
                "{rendered}"
            );
            assert!(rendered.contains("limit_policy"), "{rendered}");
            // One message, not a second "extra field" one on top.
            assert!(!rendered.contains("is not a known field"), "{rendered}");
        }
        let fine =
            parse("{\"id\": \"t\", \"org\": \"o\", \"name\": \"T\", \"limit_policy\": \"p\"}")
                .expect("object");
        assert!(validate_team(&fine).is_ok());
    }

    #[test]
    fn team_entries_report_at_their_own_paths() {
        assert_eq!(
            teams_error(r#"[{"org": "x"}]"#),
            "2 problems:\n\
             teams[0].id: is required\n\
             teams[0].org: is not a known field"
        );
        assert_eq!(
            teams_error("[5]"),
            "teams[0]: must be a team id or an {id, role} object"
        );
        assert_eq!(
            teams_error(r#"[{"id": 3}]"#),
            "teams[0].id: must be a string (got 3)"
        );
    }

    #[test]
    fn team_refs_and_model_rules() {
        // A dict that validates as TeamMembership: no error, member kept.
        let input = parse(
            "{\"id\": \"u\", \"org\": \"o\", \"type\": \"human\", \"email\": \"a@b.c\", \
             \"teams\": [\"plain\", {\"id\": \"t\", \"role\": \"x\"}]}",
        )
        .expect("object");
        let user = validate_user(&input).expect("valid");
        assert_eq!(user.team_ids(), vec!["plain".to_owned(), "t".to_owned()]);

        // A negative tool price fails the server's own rule, reported for the
        // whole server.
        let input = parse(
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"tool_prices\": {\"t\": -1.0}}",
        )
        .expect("object");
        let err = validate_mcp_server(&input).expect_err("negative price");
        assert!(err
            .render()
            .contains("mcp server 'srv': tool_prices['t'] must be >= 0"));
        // An infinite price passes the numeric bound and would poison the
        // budget holds; the model validator refuses it.
        for yaml in [
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"tool_prices\": {\"t\": .inf}}",
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"tool_call_price\": .inf}",
        ] {
            let input = parse(yaml).expect("object");
            let err = validate_mcp_server(&input).expect_err("infinite price");
            assert!(err.render().contains("must be finite"), "{}", err.render());
        }
        let input = parse(
            "{\"id\": \"agent\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"message_price\": .inf}",
        )
        .expect("object");
        let err = validate_a2a_agent(&input).expect_err("infinite price");
        assert!(err.render().contains("message_price must be finite"));
    }

    #[test]
    fn arg_rules_validate_their_parts() {
        // A valid rule parses; `action` defaults to `block`.
        let input = parse(
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"run_*\", \"argument\": \"command\", \
             \"pattern\": \"rm\\\\s+-rf\"}]}",
        )
        .expect("object");
        let server = validate_mcp_server(&input).expect("valid");
        assert_eq!(server.arg_rules.len(), 1);
        assert_eq!(server.arg_rules[0].action, "block");
        assert_eq!(server.arg_rules[0].tool, "run_*");

        // An explicit action is kept.
        let input = parse(
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"t\", \"argument\": \"a\", \
             \"pattern\": \".\", \"action\": \"log\"}]}",
        )
        .expect("object");
        let server = validate_mcp_server(&input).expect("valid");
        assert_eq!(server.arg_rules[0].action, "log");

        // A pattern that does not compile fails the load.
        let input = parse(
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"t\", \"argument\": \"a\", \"pattern\": \"(\"}]}",
        )
        .expect("object");
        let err = validate_mcp_server(&input).expect_err("bad regex");
        assert!(
            err.render().contains("pattern does not compile"),
            "{}",
            err.render()
        );

        // A bad dotted path is refused.
        for path in ["", "a..b", ".a", "a.", "a b", "list.0"] {
            let input = parse(
                &format!(
                    "{{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
                     \"arg_rules\": [{{\"tool\": \"t\", \"argument\": \"{path}\", \"pattern\": \".\"}}]}}"
                ),
            )
            .expect("object");
            let err = validate_mcp_server(&input).expect_err("bad path");
            assert!(
                err.render().contains("argument must be a dotted path"),
                "{path}: {}",
                err.render()
            );
        }

        // An unknown action, an unknown field, and a missing required field
        // are the usual 422s.
        for yaml in [
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"t\", \"argument\": \"a\", \"pattern\": \".\", \
             \"action\": \"deny\"}]}",
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"t\", \"argument\": \"a\", \"pattern\": \".\", \
             \"mode\": \"block\"}]}",
            "{\"id\": \"srv\", \"region\": \"eu\", \"base_url\": \"http://x\", \
             \"arg_rules\": [{\"tool\": \"t\", \"pattern\": \".\"}]}",
        ] {
            let input = parse(yaml).expect("object");
            assert!(validate_mcp_server(&input).is_err(), "{yaml}");
        }
    }

    #[test]
    fn stdio_servers_validate_their_parts() {
        // A valid stdio server: command required, no bearer, region local.
        let input = parse(
            "{\"id\": \"fs\", \"region\": \"local\", \"transport\": \"stdio\", \
             \"command\": \"/usr/local/bin/mcp-fs\", \"args\": [\"--ro\"], \
             \"env\": {\"FS_ROOT\": \"/data\"}}",
        )
        .expect("object");
        let server = validate_mcp_server(&input).expect("valid");
        assert_eq!(server.transport, "stdio");
        assert_eq!(server.command.as_deref(), Some("/usr/local/bin/mcp-fs"));
        assert_eq!(server.args, vec!["--ro".to_owned()]);
        assert_eq!(server.env.len(), 1);

        // An env value that is not a string is a type error.
        let input = parse(
            "{\"id\": \"fs\", \"region\": \"local\", \"transport\": \"stdio\", \
             \"command\": \"x\", \"env\": {\"N\": 1}}",
        )
        .expect("object");
        assert!(validate_mcp_server(&input).is_err());

        // The HTTP-transport rules apply in reverse.
        for yaml in [
            // base_url does not apply to stdio.
            "{\"id\": \"fs\", \"region\": \"local\", \"transport\": \"stdio\", \
             \"command\": \"x\", \"base_url\": \"http://x/mcp\"}",
            // A stdio transport takes no bearer.
            "{\"id\": \"fs\", \"region\": \"local\", \"transport\": \"stdio\", \
             \"command\": \"x\", \"api_key\": \"${T}\"}",
            // A child process runs on this host: the region is 'local'.
            "{\"id\": \"fs\", \"region\": \"eu\", \"transport\": \"stdio\", \
             \"command\": \"x\"}",
            // And there is no command without one.
            "{\"id\": \"fs\", \"region\": \"local\", \"transport\": \"stdio\"}",
            // HTTP-transport fields on the wrong transport.
            "{\"id\": \"fs\", \"region\": \"eu\", \"base_url\": \"http://x/mcp\", \
             \"command\": \"x\"}",
            "{\"id\": \"fs\", \"region\": \"eu\", \"base_url\": \"http://x/mcp\", \
             \"args\": [\"a\"]}",
            "{\"id\": \"fs\", \"region\": \"eu\", \"base_url\": \"http://x/mcp\", \
             \"env\": {\"A\": \"b\"}}",
        ] {
            let input = parse(yaml).expect("object");
            let err = validate_mcp_server(&input).expect_err(yaml);
            let rendered = err.render();
            assert!(
                rendered.contains("applies to transport 'stdio'")
                    || rendered.contains("region is 'local'")
                    || rendered.contains("requires command")
                    || rendered.contains("takes no bearer")
                    || rendered.contains("does not apply"),
                "{yaml}: {rendered}"
            );
        }
    }

    #[test]
    fn the_stdio_gate_refuses_a_stdio_server_until_consented() {
        let yaml = "{\"servers\": [{\"id\": \"fs\", \"region\": \"local\", \
                    \"transport\": \"stdio\", \"command\": \"x\"}]}";
        let input = parse(yaml).expect("object");
        // Without the deployment owner's consent: a config error naming the
        // flag — at load, in a draft, and at boot alike.
        let err = validate_mcp_with_stdio(&input, false).expect_err("gate closed");
        assert!(
            err.render().contains("EINFACHLLM_ENABLE_MCP_STDIO=1"),
            "{}",
            err.render()
        );
        // With it: valid.
        validate_mcp_with_stdio(&input, true).expect("gate open");
        // An HTTP server never needs the gate.
        let http = parse(
            "{\"servers\": [{\"id\": \"h\", \"region\": \"eu\", \
             \"base_url\": \"http://x/mcp\"}]}",
        )
        .expect("object");
        validate_mcp_with_stdio(&http, false).expect("http needs no gate");
    }
}
