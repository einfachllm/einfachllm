//! The shared export serialization.
//!
//! An export is an archive: an operator verifies one with
//! `head -n -1 file | sha256sum`, and the trailer's digest covers every
//! preceding byte and not itself. That makes the *serialization* a wire
//! format rather than an implementation detail — two implementations that
//! agree on the rows but disagree on a separator produce archives that no
//! longer verify, with nothing failing at the time.
//!
//! Two settings differ from `serde_json`'s defaults and apply *separately
//! within one file*: the rows keep UTF-8 ([`json_spaced_utf8`]) while the
//! trailer escapes non-ASCII as `\uXXXX` ([`json_spaced`]); both use `", "`
//! / `": "` separators. The tests below pin the bytes.
//!
//! [`json_spaced_utf8`]: crate::textfmt::json_spaced_utf8
//! [`json_spaced`]: crate::textfmt::json_spaced

use sha2::{Digest, Sha256};

/// Accumulates the JSONL body and its digest as rows stream out.
pub struct JsonlExport {
    digest: Sha256,
    count: u64,
}

impl Default for JsonlExport {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonlExport {
    pub fn new() -> Self {
        Self {
            digest: Sha256::new(),
            count: 0,
        }
    }

    /// One batch of rows as bytes, folded into the digest on the way out.
    pub fn rows(&mut self, rows: &[serde_json::Value]) -> Vec<u8> {
        let mut chunk = String::new();
        for row in rows {
            // `ensure_ascii=False`: the row writer keeps UTF-8.
            chunk.push_str(&crate::textfmt::json_spaced_utf8(row));
            chunk.push('\n');
        }
        let bytes = chunk.into_bytes();
        self.digest.update(&bytes);
        self.count += rows.len() as u64;
        bytes
    }

    /// The trailer, which is *not* part of its own digest and — unlike the
    /// rows — is written with `json.dumps`' ASCII-escaping default.
    pub fn trailer(self) -> Vec<u8> {
        let trailer = serde_json::json!({
            "export": {"count": self.count, "sha256": hex::encode(self.digest.finalize())}
        });
        let mut line = crate::textfmt::json_spaced(&trailer);
        line.push('\n');
        line.into_bytes()
    }
}

/// One CSV row, RFC 4180 style: minimal quoting, `"` doubled, CRLF line
/// endings.
pub fn csv_row(values: &[String]) -> String {
    let mut out = String::new();
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if value.contains([',', '"', '\r', '\n']) {
            out.push('"');
            out.push_str(&value.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(value);
        }
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two pinned rows: a separator or escaping change fails here first.
    fn sample() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({
                "id": 1, "actor": "admin", "action": "key.create",
                "target": "kèy-1", "team_id": null
            }),
            serde_json::json!({
                "id": 2, "actor": "ops", "action": "config.reload",
                "target": "says \"hi\"", "team_id": "t"
            }),
        ]
    }

    #[test]
    fn rows_match_the_gateways_bytes() {
        let mut export = JsonlExport::new();
        let body = export.rows(&sample());
        assert_eq!(
            body,
            b"{\"id\": 1, \"actor\": \"admin\", \"action\": \"key.create\", \"target\": \"k\xc3\xa8y-1\", \"team_id\": null}\n\
              {\"id\": 2, \"actor\": \"ops\", \"action\": \"config.reload\", \"target\": \"says \\\"hi\\\"\", \"team_id\": \"t\"}\n"
        );
    }

    #[test]
    fn the_digest_is_the_pinned_one() {
        let mut export = JsonlExport::new();
        let _ = export.rows(&sample());
        let trailer = String::from_utf8(export.trailer()).expect("utf8");
        assert!(
            trailer.contains("fff6cff2cdde14addd90a085787b946cf3fbd6994e7998d9c17d2e4707dec9be")
        );
        // The trailer uses the spaced separators too.
        assert!(trailer.starts_with("{\"export\": {\"count\": 2, \"sha256\": \""));
        assert!(trailer.ends_with("\"}}\n"));
    }

    #[test]
    fn csv_quotes_minimally() {
        assert_eq!(csv_row(&["a".into(), "b".into()]), "a,b\r\n");
        assert_eq!(csv_row(&["a,b".into()]), "\"a,b\"\r\n");
        assert_eq!(csv_row(&["say \"hi\"".into()]), "\"say \"\"hi\"\"\"\r\n");
        assert_eq!(csv_row(&["kèy".into()]), "kèy\r\n");
    }
}
