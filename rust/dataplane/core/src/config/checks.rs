//! Config validation: the error model, its rendering, and the coercions the
//! loader applies to YAML / JSON values.
//!
//! A failed validation renders one line per problem, `path: message`, plus
//! the offending value as JSON where it helps:
//!
//! ```text
//! providers[1].region: must be one of "local", "eu" or "other" (got "invalid")
//! ```
//!
//! Several problems are prefixed with their count. The coercions are lenient
//! on purpose: a `${VAR}` reference resolves to a string, so numeric and
//! boolean fields accept their string spellings (`"8"`, `"true"`, `"yes"`),
//! integral floats count as integers, and `0`/`1` as booleans. Stored
//! metadata is validated on every start, so narrowing what is accepted would
//! stop an upgraded install from booting; widening is the safe direction.

use super::yaml::Value;

/// One path segment: a field name or a list index.
#[derive(Clone, Debug)]
pub enum Seg {
    Field(String),
    Index(usize),
}

impl Seg {
    pub fn render(&self) -> String {
        match self {
            Seg::Field(f) => f.clone(),
            Seg::Index(i) => i.to_string(),
        }
    }
}

/// What went wrong with one value.
#[derive(Clone, Debug)]
pub enum Kind {
    Missing,
    ExtraForbidden,
    /// One of a fixed set of values: expected values, in declaration order.
    Enum(Vec<String>),
    /// One of a fixed set of literal values.
    Literal(Vec<String>),
    StringType,
    IntType,
    IntParsing,
    IntFromFloat,
    FloatType,
    FloatParsing,
    BoolType,
    BoolParsing,
    GreaterEqual(f64),
    GreaterThan(f64),
    LessEqual(f64),
    LessThan(f64),
    TooShort {
        min: usize,
        actual: usize,
    },
    StringTooShort(usize),
    ModelType(&'static str),
    DictType,
    ListType,
    /// A rule of the schema's own; the message is the error's `msg`.
    ValueError,
    /// An email address that fails the syntax check, with the reason.
    Email(String),
}

impl Kind {
    /// The message, without the path and the offending value.
    fn message(&self) -> String {
        match self {
            Kind::Missing => "is required".to_string(),
            Kind::ExtraForbidden => "is not a known field".to_string(),
            Kind::Enum(values) | Kind::Literal(values) => {
                format!("must be {}", expected_list(values))
            }
            Kind::StringType => "must be a string".to_string(),
            Kind::IntType | Kind::IntParsing => "must be an integer".to_string(),
            Kind::IntFromFloat => "must be a whole number".to_string(),
            Kind::FloatType | Kind::FloatParsing => "must be a number".to_string(),
            Kind::BoolType | Kind::BoolParsing => "must be true or false".to_string(),
            Kind::GreaterEqual(n) => format!("must be at least {}", bound_text(*n)),
            Kind::GreaterThan(n) => format!("must be greater than {}", bound_text(*n)),
            Kind::LessEqual(n) => format!("must be at most {}", bound_text(*n)),
            Kind::LessThan(n) => format!("must be less than {}", bound_text(*n)),
            Kind::TooShort { min, actual } => {
                let plural = if *min == 1 { "item" } else { "items" };
                format!("must have at least {min} {plural}, has {actual}")
            }
            Kind::StringTooShort(1) => "must not be empty".to_string(),
            Kind::StringTooShort(min) => format!("must have at least {min} characters"),
            Kind::ModelType(_) | Kind::DictType => "must be an object".to_string(),
            Kind::ListType => "must be a list".to_string(),
            Kind::ValueError => String::new(), // the error's own msg
            Kind::Email(reason) => format!("is not a valid email address: {reason}"),
        }
    }

    /// Whether the offending value adds anything to the message: it does for
    /// a wrong type or an out-of-range value, not for a missing or unknown
    /// field, nor for a rule whose message already names what is wrong.
    fn shows_value(&self) -> bool {
        !matches!(
            self,
            Kind::Missing | Kind::ExtraForbidden | Kind::ValueError | Kind::Email(_)
        )
    }
}

/// `"a"`, `one of "a" or "b"`, `one of "a", "b" or "c"`.
fn expected_list(values: &[String]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| quote(v)).collect();
    match quoted.len() {
        0 => "empty".to_string(),
        1 => quoted[0].clone(),
        _ => format!(
            "one of {} or {}",
            quoted[..quoted.len() - 1].join(", "),
            quoted[quoted.len() - 1]
        ),
    }
}

/// A string as a JSON string literal.
fn quote(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

/// One validation error.
#[derive(Clone, Debug)]
pub struct VErr {
    pub loc: Vec<Seg>,
    pub msg: String,
    pub kind: Kind,
    pub input: Option<Value>,
}

impl VErr {
    pub fn value_error(msg: impl Into<String>, input: Value) -> Self {
        VErr {
            loc: Vec::new(),
            msg: msg.into(),
            kind: Kind::ValueError,
            input: Some(input),
        }
    }

    pub fn at(mut self, seg: Seg) -> Self {
        self.loc.insert(0, seg);
        self
    }
}

/// A model's collected errors.
#[derive(Clone, Debug, Default)]
pub struct VErrs {
    pub model: String,
    pub errors: Vec<VErr>,
}

impl VErrs {
    pub fn new(model: &str) -> Self {
        VErrs {
            model: model.to_string(),
            errors: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn push(&mut self, err: VErr) {
        self.errors.push(err);
    }

    pub fn extend(&mut self, errs: VErrs) {
        self.errors.extend(errs.errors);
    }

    /// `providers[1].region: must be … (got "x")`; the path is omitted for a
    /// rule over the whole section.
    fn render_err(err: &VErr) -> String {
        let mut path = String::new();
        for seg in &err.loc {
            match seg {
                Seg::Index(i) => path.push_str(&format!("[{i}]")),
                Seg::Field(f) if path.is_empty() => path.push_str(f),
                Seg::Field(f) => {
                    path.push('.');
                    path.push_str(f);
                }
            }
        }
        let msg = match &err.kind {
            Kind::ValueError => err.msg.clone(),
            k => k.message(),
        };
        let mut out = if path.is_empty() {
            msg
        } else {
            format!("{path}: {msg}")
        };
        if err.kind.shows_value() {
            if let Some(input) = &err.input {
                out.push_str(&format!(" (got {})", value_text(input)));
            }
        }
        out
    }

    /// One line per error; several are prefixed with their count.
    pub fn render(&self) -> String {
        let lines: Vec<String> = self.errors.iter().map(Self::render_err).collect();
        match lines.len() {
            1 => lines[0].clone(),
            n => format!("{n} problems:\n{}", lines.join("\n")),
        }
    }
}

/// A bound as written: integral values without a fraction (`0`, not `0.0`).
fn bound_text(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e16 {
        format!("{}", f as i64)
    } else {
        format!("{f}")
    }
}

/// A mapping key as a name: a string as itself, anything else as its JSON
/// text (`1`, `true`).
pub fn key_text(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => value_json(other).to_string(),
    }
}

/// A YAML value as JSON text, middle-truncated past 50 characters.
pub fn value_text(v: &Value) -> String {
    let full = value_json(v).to_string();
    if full.chars().count() > 50 {
        let chars: Vec<char> = full.chars().collect();
        let front: String = chars[..25].iter().collect();
        let back: String = chars[chars.len() - 24..].iter().collect();
        format!("{front}…{back}")
    } else {
        full
    }
}

fn value_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(i) => J::from(*i),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(J::Number)
            .unwrap_or_else(|| J::String(f.to_string())),
        Value::Date(text) | Value::DateTime { text, .. } => J::String(text.clone()),
        Value::Str(s) => J::String(s.clone()),
        Value::Bytes(bytes) => J::String(format!("<{} bytes>", bytes.len())),
        Value::List(items) => J::Array(items.iter().map(value_json).collect()),
        Value::Dict(entries) => J::Object(
            entries
                .iter()
                .map(|(k, val)| {
                    let key = match value_json(k) {
                        J::String(s) => s,
                        other => other.to_string(),
                    };
                    (key, value_json(val))
                })
                .collect(),
        ),
    }
}

// ---------------------------------------------------------------------------
// lax coercions
// ---------------------------------------------------------------------------

pub type Coerced<T> = Result<T, Kind>;

pub fn coerce_str(v: &Value) -> Coerced<&str> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(Kind::StringType),
    }
}

pub fn coerce_bool(v: &Value) -> Coerced<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Int(1) => Ok(true),
        Value::Int(0) => Ok(false),
        Value::Float(f) if *f == 1.0 => Ok(true),
        Value::Float(f) if *f == 0.0 => Ok(false),
        Value::Str(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "t" | "y" | "yes" | "on" | "1" => Ok(true),
            "false" | "f" | "n" | "no" | "off" | "0" => Ok(false),
            _ => Err(Kind::BoolParsing),
        },
        _ => Err(Kind::BoolType),
    }
}

pub fn coerce_int(v: &Value) -> Coerced<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Bool(b) => Ok(if *b { 1 } else { 0 }),
        Value::Float(f) if f.fract() == 0.0 && f.is_finite() => Ok(*f as i64),
        Value::Float(_) => Err(Kind::IntFromFloat),
        Value::Str(s) => parse_int(s).ok_or(Kind::IntParsing),
        _ => Err(Kind::IntType),
    }
}

/// An integer spelled as a string: surrounding whitespace trimmed, `_` digit
/// separators allowed (`1_000`).
fn parse_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let (sign, digits) = match t.strip_prefix('+') {
        Some(rest) => (1i64, rest),
        None => match t.strip_prefix('-') {
            Some(rest) => (-1i64, rest),
            None => (1i64, t),
        },
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return None;
    }
    let cleaned: String = digits.replace('_', "");
    cleaned.parse::<i64>().ok().map(|m| sign * m)
}

pub fn coerce_float(v: &Value) -> Coerced<f64> {
    match v {
        Value::Float(f) => Ok(*f),
        Value::Int(i) => Ok(*i as f64),
        Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        Value::Str(s) => parse_float(s).ok_or(Kind::FloatParsing),
        _ => Err(Kind::FloatType),
    }
}

/// A number spelled as a string: trimmed, `_` digit separators allowed, and
/// the words `inf` / `nan` (which the finite-value checks then refuse).
fn parse_float(s: &str) -> Option<f64> {
    let t = s.trim();
    let cleaned = if t.contains('_') {
        if t.starts_with('_')
            || t.ends_with('_')
            || t.contains("__")
            || t.starts_with("._")
            || t.contains("._")
            || t.contains("_.")
        {
            return None;
        }
        t.replace('_', "")
    } else {
        t.to_string()
    };
    match cleaned.to_ascii_lowercase().as_str() {
        "inf" | "+inf" | "infinity" | "+infinity" => return Some(f64::INFINITY),
        "-inf" | "-infinity" => return Some(f64::NEG_INFINITY),
        "nan" | "+nan" | "-nan" => return Some(f64::NAN),
        _ => {}
    }
    // The words are handled above; anything else must parse as a plain number.
    if cleaned.is_empty() {
        return None;
    }
    cleaned
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite() || cleaned.contains("inf"))
}

/// The email syntax failures an operator can type, each with its reason. A
/// `Name <addr>` display part is stripped first. Non-ASCII local and domain
/// characters pass through (internationalized addresses), except whitespace
/// and controls, which fail as unsafe.
pub fn check_email(s: &str) -> Result<(), Kind> {
    if s.chars().count() > 2048 {
        return Err(Kind::Email(
            "Length must not exceed 2048 characters".to_string(),
        ));
    }
    let (local, domain) = split_email(s)?;
    if local.is_empty() {
        return Err(Kind::Email(
            "There must be something before the @-sign.".to_string(),
        ));
    }
    if domain.is_empty() {
        return Err(Kind::Email(
            "There must be something after the @-sign.".to_string(),
        ));
    }
    if domain.starts_with('[') && domain.ends_with(']') {
        return Err(Kind::Email(
            "A bracketed IP address after the @-sign is not allowed here.".to_string(),
        ));
    }
    check_local_part(&local)?;
    check_domain_part(&domain)?;
    let address = format!("{local}@{domain}");
    if address.len() > 254 {
        let diff = address.len() - 254;
        let plural = if diff > 1 { "s" } else { "" };
        return Err(Kind::Email(format!(
            "The email address is too long ({diff} character{plural} too many)."
        )));
    }
    Ok(())
}

/// The `Name <addr>` strip plus the address split: quote
/// aware, so a quoted `@` never splits and a quoted local part is rejected.
fn split_email(s: &str) -> Result<(String, String), Kind> {
    let text = s.trim();
    // `Name <addr>` is stripped (Unicode names allowed); anything with
    // brackets that is not `Name <addr>` goes to the address checks whole.
    if let Some(inner) = pretty_inner(text) {
        return split_address(inner.trim());
    }
    split_address(text)
}

/// One split of an address: either `local@domain`, or a display name whose
/// bracketed address is split recursively.
fn split_address(s: &str) -> Result<(String, String), Kind> {
    let err = |reason: &str| Kind::Email(reason.to_string());
    match split_at_first_special(s)? {
        Split::At(local, domain) => {
            let (local, quoted) = unquote(&local)?;
            if quoted {
                return Err(err(
                    "Quoting the part before the @-sign is not allowed here.",
                ));
            }
            Ok((local, domain))
        }
        Split::Bracket(display, rest) => {
            let (display, quoted) = unquote(display.trim_end())?;
            if !quoted {
                let mut bad: Vec<String> = display
                    .chars()
                    .filter(|&c| (!is_atext(c) && c != ' ') || c == '.')
                    .map(safe_display)
                    .collect();
                bad.sort();
                bad.dedup();
                if !bad.is_empty() {
                    return Err(err(&format!(
                        "The display name contains invalid characters when not quoted: {}.",
                        bad.join(", ")
                    )));
                }
            }
            if !rest.contains('>') {
                return Err(err(
                    "An open angle bracket at the start of the email address has to be \
                     followed by a close angle bracket at the end.",
                ));
            }
            let rest = rest.trim_end_matches(' ');
            if !rest.ends_with('>') {
                return Err(err("There can't be anything after the email address."));
            }
            let addr = rest[1..rest.len() - 1].trim_end_matches('>');
            split_at_unquoted_at(addr)
        }
    }
}

/// The `Name <addr>` strip: `None` when the value is not
/// `name <inner>`, so the validator sees the whole string.
fn pretty_inner(text: &str) -> Option<&str> {
    if !text.ends_with('>') {
        return None;
    }
    let open = text.find('<')?;
    let name = text[..open].trim_end();
    if name.is_empty() {
        return Some(text[open + 1..text.len() - 1].trim());
    }
    if name.starts_with('"') && name.ends_with('"') && name.len() >= 2 {
        return Some(text[open + 1..text.len() - 1].trim());
    }
    name.split_whitespace().next()?;
    // Unquoted names are words of name characters; anything else (dots,
    // commas, parens) is not `Name <addr>` and falls through to the
    // validator's own display-name errors.
    if name.chars().all(|c| is_name_char(c) || c.is_whitespace()) {
        return Some(text[open + 1..text.len() - 1].trim());
    }
    None
}

/// Unquoted display-name characters: Unicode word characters plus
/// the ASCII specials (no dot, no spaces here — those separate words).
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c)
}

enum Split {
    At(String, String),
    Bracket(String, String),
}

/// The first unquoted `@` or `<`, tracking quoted sections and backslash
/// escapes like the validator's splitter.
fn split_at_first_special(s: &str) -> Result<Split, Kind> {
    let err = |reason: &str| Kind::Email(reason.to_string());
    let bytes = s.as_bytes();
    let mut inside_quote = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if inside_quote {
            if c == '\\' && !escaped {
                escaped = true;
            } else if c == '"' && !escaped {
                inside_quote = false;
                escaped = false;
            } else {
                escaped = false;
            }
        } else if c == '"' {
            inside_quote = true;
        } else if c == '@' || c == '<' {
            let (left, right) = (s[..i].to_string(), s[i..].to_string());
            if c == '@' {
                return Ok(Split::At(left, right[1..].to_string()));
            }
            return Ok(Split::Bracket(left, right));
        }
        // Non-ASCII bytes never equal the ASCII specials above; the scan is
        // byte based but only splits on ASCII `@`/`<`/`"`, like the original.
        i += 1;
    }
    if s.contains('＠') {
        return Err(err(
            "The email address has the \"full-width\" at-sign (@) character instead of a regular at-sign.",
        ));
    }
    if s.contains('﹫') {
        return Err(err(
            "The email address has the \"small commercial at\" character instead of a regular at-sign.",
        ));
    }
    Err(err("An email address must have an @-sign."))
}

/// The first unquoted `@` inside an already-bracketed address.
fn split_at_unquoted_at(s: &str) -> Result<(String, String), Kind> {
    match split_at_first_special(s)? {
        Split::At(local, domain) => Ok((local, domain)),
        Split::Bracket(_, _) => split_at_unquoted_at_fallback(s),
    }
}

/// A `<` inside brackets is not a display name — re-split on `@` only. This
/// only fires for inputs both sides reject; the message follows the `@`
/// path.
fn split_at_unquoted_at_fallback(s: &str) -> Result<(String, String), Kind> {
    let err = |reason: &str| Kind::Email(reason.to_string());
    let bytes = s.as_bytes();
    let mut inside_quote = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if inside_quote {
            if c == '\\' && !escaped {
                escaped = true;
            } else if c == '"' && !escaped {
                inside_quote = false;
                escaped = false;
            } else {
                escaped = false;
            }
        } else if c == '"' {
            inside_quote = true;
        } else if c == '@' {
            return Ok((s[..i].to_string(), s[i + 1..].to_string()));
        }
        i += 1;
    }
    if s.contains('＠') {
        return Err(err(
            "The email address has the \"full-width\" at-sign (@) character instead of a regular at-sign.",
        ));
    }
    if s.contains('﹫') {
        return Err(err(
            "The email address has the \"small commercial at\" character instead of a regular at-sign.",
        ));
    }
    Err(err("An email address must have an @-sign."))
}

/// Remove surrounding quotes, unescaping backslash escapes; trailing text
/// after the close quote is the validator's error.
fn unquote(text: &str) -> Result<(String, bool), Kind> {
    if !text.starts_with('"') {
        return Ok((text.to_string(), false));
    }
    let mut value = String::new();
    let mut escaped = false;
    let chars: Vec<char> = text.chars().collect();
    // Index 0 is the opening quote.
    let mut i = 1;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            value.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            if i != chars.len() - 1 {
                let rest: Vec<String> = chars[i + 1..].iter().map(|c| safe_display(*c)).collect();
                return Err(Kind::Email(format!(
                    "Extra character(s) found after close quote: {}",
                    rest.join(", ")
                )));
            }
            return Ok((value, true));
        } else {
            value.push(c);
        }
        i += 1;
    }
    Ok((value, true))
}

/// RFC 5322 atext (ASCII): what an unquoted local part may contain besides
/// dots. Non-ASCII passes here (SMTPUTF8) and is screened for unsafe
/// characters afterwards, like the validator.
fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_!#$%&'*+-/=?^`{|}~".contains(c)
}

fn check_local_part(local: &str) -> Result<(), Kind> {
    let err = |reason: String| Kind::Email(reason);
    let mut bad: Vec<String> = local
        .chars()
        .filter(|c| c.is_ascii() && !is_atext(*c) && *c != '.')
        .map(safe_display)
        .collect();
    bad.sort();
    bad.dedup();
    if !bad.is_empty() {
        return Err(err(format!(
            "The email address contains invalid characters before the @-sign: {}.",
            bad.join(", ")
        )));
    }
    let mut unsafe_chars: Vec<String> = local
        .chars()
        .filter(|c| !c.is_ascii() && (c.is_whitespace() || c.is_control()))
        .map(unsafe_display)
        .collect();
    unsafe_chars.sort();
    unsafe_chars.dedup();
    if !unsafe_chars.is_empty() {
        return Err(err(format!(
            "The email address contains unsafe characters: {}.",
            unsafe_chars.join(", ")
        )));
    }
    if local.starts_with('.') {
        return Err(err(
            "An email address cannot start with a period.".to_string()
        ));
    }
    if local.ends_with('.') {
        return Err(err(
            "An email address cannot have a period immediately before the @-sign.".to_string(),
        ));
    }
    if local.contains("..") {
        return Err(err(
            "An email address cannot have two periods in a row.".to_string()
        ));
    }
    Ok(())
}

const SPECIAL_USE_DOMAINS: &[&str] = &["arpa", "invalid", "local", "localhost", "onion", "test"];

fn check_domain_part(domain: &str) -> Result<(), Kind> {
    let err = |reason: String| Kind::Email(reason);
    let mut bad: Vec<String> = domain
        .chars()
        .filter(|&c| c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        .map(safe_display)
        .collect();
    bad.sort();
    bad.dedup();
    if !bad.is_empty() {
        return Err(err(format!(
            "The part after the @-sign contains invalid characters: {}.",
            bad.join(", ")
        )));
    }
    let mut unsafe_chars: Vec<String> = domain
        .chars()
        .filter(|c| !c.is_ascii() && (c.is_whitespace() || c.is_control()))
        .map(unsafe_display)
        .collect();
    unsafe_chars.sort();
    unsafe_chars.dedup();
    if !unsafe_chars.is_empty() {
        return Err(err(format!(
            "The email address contains unsafe characters: {}.",
            unsafe_chars.join(", ")
        )));
    }
    if domain.ends_with('.') {
        return Err(err("An email address cannot end with a period.".to_string()));
    }
    if domain.starts_with('.') {
        return Err(err(
            "An email address cannot have a period immediately after the @-sign.".to_string(),
        ));
    }
    if domain.contains("..") {
        return Err(err(
            "An email address cannot have two periods in a row.".to_string()
        ));
    }
    if domain.ends_with('-') {
        return Err(err("An email address cannot end with a hyphen.".to_string()));
    }
    if domain.starts_with('-') {
        return Err(err(
            "An email address cannot have a hyphen immediately after the @-sign.".to_string(),
        ));
    }
    if domain.contains(".-") || domain.contains("-.") {
        return Err(err(
            "An email address cannot have a period and a hyphen next to each other.".to_string(),
        ));
    }
    for label in domain.split('.') {
        // RFC 5890 invalid R-LDH labels, except Punycode (`xn--`).
        if label.len() >= 4
            && label.as_bytes()[2] == b'-'
            && label.as_bytes()[3] == b'-'
            && !label.to_ascii_lowercase().starts_with("xn")
        {
            return Err(err(
                "An email address cannot have two letters followed by two dashes \
                 immediately after the @-sign or after a period, except Punycode."
                    .to_string(),
            ));
        }
    }
    for label in domain.split('.') {
        if label.len() > 63 {
            let diff = label.len() - 63;
            let plural = if diff > 1 { "s" } else { "" };
            return Err(err(format!(
                "After the @-sign, periods cannot be separated by so many characters \
                 ({diff} character{plural} too many)."
            )));
        }
    }
    if domain.len() > 253 {
        let diff = domain.len() - 253;
        let plural = if diff > 1 { "s" } else { "" };
        return Err(err(format!(
            "The email address is too long after the @-sign ({diff} character{plural} too many)."
        )));
    }
    if !domain.contains('.') {
        return Err(err(
            "The part after the @-sign is not valid. It should have a period.".to_string(),
        ));
    }
    if !domain.ends_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(err(
            "The part after the @-sign is not valid. It is not within a valid top-level domain."
                .to_string(),
        ));
    }
    let lower = domain.to_ascii_lowercase();
    if SPECIAL_USE_DOMAINS
        .iter()
        .any(|d| lower == **d || lower.ends_with(&format!(".{d}")))
    {
        return Err(err(
            "The part after the @-sign is a special-use or reserved name that cannot be used with email."
                .to_string(),
        ));
    }
    Ok(())
}

/// The validator's character display: printable ASCII quoted, space and
/// controls as-is or hex.
fn safe_display(c: char) -> String {
    if c == '\\' {
        return "\"\\\"".to_string();
    }
    if c == ' ' {
        return "SPACE".to_string();
    }
    if c.is_ascii_graphic() {
        return format!("'{c}'");
    }
    if c.is_alphanumeric() {
        return format!("'{c}'");
    }
    format!("U+{:04X}", c as u32)
}

/// The validator's unsafe-character display: the Unicode name, or hex.
fn unsafe_display(c: char) -> String {
    if c == '\u{a0}' {
        return "NO-BREAK SPACE".to_string();
    }
    format!("U+{:04X}", c as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(kind: Kind, loc: &[&str], input: Value) -> VErr {
        VErr {
            loc: loc.iter().map(|f| Seg::Field(f.to_string())).collect(),
            msg: String::new(),
            kind,
            input: Some(input),
        }
    }

    #[test]
    fn renders_single_error() {
        let mut errs = VErrs::new("Provider");
        errs.push(err(
            Kind::Enum(vec!["local".into(), "cloud".into()]),
            &["type"],
            Value::Str("clod".into()),
        ));
        assert_eq!(
            errs.render(),
            r#"type: must be one of "local" or "cloud" (got "clod")"#
        );
    }

    #[test]
    fn renders_paths_with_indexes_and_counts_several() {
        let mut errs = VErrs::new("ProvidersConfig");
        errs.push(VErr {
            loc: vec![
                Seg::Field("providers".into()),
                Seg::Index(1),
                Seg::Field("region".into()),
            ],
            msg: String::new(),
            kind: Kind::Missing,
            input: None,
        });
        errs.push(err(Kind::GreaterEqual(1.0), &["max"], Value::Int(0)));
        errs.push(err(Kind::BoolParsing, &["on"], Value::Str("maybe".into())));
        assert_eq!(
            errs.render(),
            "3 problems:\n\
             providers[1].region: is required\n\
             max: must be at least 1 (got 0)\n\
             on: must be true or false (got \"maybe\")"
        );
    }

    #[test]
    fn renders_model_level_rule_without_its_input() {
        let mut errs = VErrs::new("User");
        errs.push(VErr::value_error(
            "human user \"u\" must have an email",
            Value::Dict(vec![(Value::Str("id".into()), Value::Str("u".into()))]),
        ));
        assert_eq!(errs.render(), "human user \"u\" must have an email");
    }

    #[test]
    fn truncates_long_values_at_50() {
        let long = Value::Str("a".repeat(49));
        assert_eq!(
            value_text(&long),
            format!("\"{}…{}\"", "a".repeat(24), "a".repeat(23))
        );
        let ok = Value::Str("a".repeat(48));
        assert_eq!(value_text(&ok), format!("\"{}\"", "a".repeat(48)));
        assert_eq!(key_text(&Value::Int(1)), "1");
        assert_eq!(key_text(&Value::Bool(true)), "true");
    }

    #[test]
    fn lenient_coercions() {
        assert_eq!(coerce_int(&Value::Str(" 2 ".into())).unwrap(), 2);
        assert_eq!(coerce_int(&Value::Str("1_0".into())).unwrap(), 10);
        assert_eq!(coerce_int(&Value::Float(1.0)).unwrap(), 1);
        assert!(coerce_int(&Value::Float(1.5)).is_err());
        assert!(coerce_bool(&Value::Str("yes".into())).unwrap());
        assert!(coerce_bool(&Value::Int(2)).is_err());
        assert_eq!(coerce_float(&Value::Str("1e2".into())).unwrap(), 100.0);
        assert!(coerce_str(&Value::Int(5)).is_err());
    }

    #[test]
    fn email_syntax_battery() {
        let ok = [
            "a@b.c",
            "user+tag@example.com",
            "UPPER@EXAMPLE.COM",
            "Rick <a@example.com>",
            "<a@example.com>",
            "\"q\" <a@example.com>",
            "a@b-c.com",
            "a@ex-ample.com",
            "user%tag@example.com",
            "a_b@c.com",
            "a@example.com",
            "a@sub.invalid.com",
            "user@localhost.localdomain",
            "a@b.co",
            "a@b.1a",
            "a@t.e",
            "ab--cd@example.com",
            "R\u{00fc}ck <a@example.com>",
            "\u{00fc}@example.com",
            "a@\u{00fc}\u{00f1}\u{00ee}.com",
            "-a@example.com",
            "a-@example.com",
        ];
        for s in ok {
            assert!(check_email(s).is_ok(), "accept: {s}");
        }
        let err: &[(&str, &str)] = &[
            ("nope", "An email address must have an @-sign."),
            ("@b.com", "There must be something before the @-sign."),
            ("a@", "There must be something after the @-sign."),
            ("a@b", "The part after the @-sign is not valid. It should have a period."),
            ("a@b@c", "The part after the @-sign contains invalid characters: '@'."),
            ("a@example_.com", "The part after the @-sign contains invalid characters: '_'."),
            ("test@exam_ple.com", "The part after the @-sign contains invalid characters: '_'."),
            ("a@b%c.com", "The part after the @-sign contains invalid characters: '%'."),
            ("a@b..com", "An email address cannot have two periods in a row."),
            ("a@-b.com", "An email address cannot have a hyphen immediately after the @-sign."),
            ("a@b-.com", "An email address cannot have a period and a hyphen next to each other."),
            ("a@b.-c.com", "An email address cannot have a period and a hyphen next to each other."),
            ("a@b-.c.com", "An email address cannot have a period and a hyphen next to each other."),
            ("a@b.", "An email address cannot end with a period."),
            ("a b@c.com", "The email address contains invalid characters before the @-sign: SPACE."),
            ("a(b)@example.com", "The email address contains invalid characters before the @-sign: '(', ')'."),
            ("a..b@c.com", "An email address cannot have two periods in a row."),
            (".a@c.com", "An email address cannot start with a period."),
            ("a.@c.com", "An email address cannot have a period immediately before the @-sign."),
            ("a@[127.0.0.1]", "A bracketed IP address after the @-sign is not allowed here."),
            ("a@[1.2.3.4", "The part after the @-sign contains invalid characters: '['."),
            ("a@localhost", "The part after the @-sign is not valid. It should have a period."),
            ("a@test", "The part after the @-sign is not valid. It should have a period."),
            ("a@foo.invalid", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("A@FOO.LOCAL", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("a@10.0.0.1", "The part after the @-sign is not valid. It is not within a valid top-level domain."),
            ("a@b.a1", "The part after the @-sign is not valid. It is not within a valid top-level domain."),
            ("a@b.1", "The part after the @-sign is not valid. It is not within a valid top-level domain."),
            ("a@foo.local", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("a@foo.onion", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("a@foo.arpa", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("a@foo.test", "The part after the @-sign is a special-use or reserved name that cannot be used with email."),
            ("\"ab\"@example.com", "Quoting the part before the @-sign is not allowed here."),
            ("\"a@b\"@example.com", "Quoting the part before the @-sign is not allowed here."),
            ("\"a\"b\"@example.com", "An email address must have an @-sign."),
            ("Dr. X <a@example.com>", "The display name contains invalid characters when not quoted: '.'."),
            ("a,b <c@example.com>", "The display name contains invalid characters when not quoted: ','."),
            ("a\u{00a0}@example.com", "The email address contains unsafe characters: NO-BREAK SPACE."),
            ("\"ab\"cd@x.com", "Extra character(s) found after close quote: 'c', 'd'"),
            ("<a@example.com> trailing", "There can't be anything after the email address."),
            ("a <b@c.com> d <e@f.com>", "The part after the @-sign contains invalid characters: '<', '>', '@', SPACE."),
            ("<>", "An email address must have an @-sign."),
            ("<a@b>", "The part after the @-sign is not valid. It should have a period."),
            ("Tom <a@b@c.com>", "The part after the @-sign contains invalid characters: '@'."),
            ("a<b@c.com", "An open angle bracket at the start of the email address has to be followed by a close angle bracket at the end."),
            ("a>b@c.com", "The email address contains invalid characters before the @-sign: '>'."),
            ("test\u{ff20}example.com", "The email address has the \"full-width\" at-sign (@) character instead of a regular at-sign."),
            ("a@@b.com", "The part after the @-sign contains invalid characters: '@'."),
            ("a@b@", "The part after the @-sign contains invalid characters: '@'."),
            ("@", "There must be something before the @-sign."),
            ("a@.b.com", "An email address cannot have a period immediately after the @-sign."),
            ("a@b.com.", "An email address cannot end with a period."),
        ];
        for (s, want) in err {
            match check_email(s) {
                Err(Kind::Email(got)) => assert_eq!(&got, want, "reject: {s}"),
                other => panic!("{s} should reject, got {other:?}"),
            }
        }
    }

    #[test]
    fn email_reasons() {
        assert!(check_email("a@b.c").is_ok());
        assert!(check_email("user+tag@example.com").is_ok());
        assert!(check_email("Rick <a@example.com>").is_ok());
        assert_eq!(
            check_email("nope").unwrap_err().message(),
            "is not a valid email address: An email address must have an @-sign."
        );
        assert!(matches!(
            check_email("a@b@c"),
            Err(Kind::Email(msg)) if msg.ends_with("invalid characters: '@'.")
        ));
        // Underscores and percent signs are not hostname characters.
        assert!(matches!(
            check_email("a@example_.com"),
            Err(Kind::Email(msg)) if msg.ends_with("invalid characters: '_'.")
        ));
        assert!(matches!(
            check_email("a@b%c.com"),
            Err(Kind::Email(msg)) if msg.ends_with("invalid characters: '%'.")
        ));
        assert_eq!(
            check_email("a@[127.0.0.1]").unwrap_err().message(),
            "is not a valid email address: A bracketed IP address after the \
             @-sign is not allowed here."
        );
        assert_eq!(
            check_email("a@b..com").unwrap_err().message(),
            "is not a valid email address: An email address cannot have two periods in a row."
        );
        assert_eq!(
            check_email("a@-b.com").unwrap_err().message(),
            "is not a valid email address: An email address cannot have a hyphen \
             immediately after the @-sign."
        );
        assert_eq!(
            check_email("a@foo.invalid").unwrap_err().message(),
            "is not a valid email address: The part after the @-sign is a special-use \
             or reserved name that cannot be used with email."
        );
        assert_eq!(
            check_email("\"ab\"@example.com").unwrap_err().message(),
            "is not a valid email address: Quoting the part before the @-sign is not \
             allowed here."
        );
    }
}
