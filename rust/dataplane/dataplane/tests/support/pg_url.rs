//! `POSTGRES_URL` pointed at another database on the same server, keeping
//! every other connection setting (`sslmode`, `user`, …). The database is
//! the URL path, or the `dbname` query parameter when the URL uses that form.

pub fn with_database(url: &str, database: &str) -> String {
    let mut parsed = url::Url::parse(url).expect("POSTGRES_URL is a URL");
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.iter().any(|(k, _)| k == "dbname") {
        parsed
            .query_pairs_mut()
            .clear()
            .extend_pairs(pairs.iter().map(|(k, v)| {
                (
                    k.as_str(),
                    if k == "dbname" { database } else { v.as_str() },
                )
            }));
    } else {
        parsed.set_path(&format!("/{database}"));
    }
    parsed.to_string()
}

#[test]
fn keeps_the_other_connection_settings() {
    assert_eq!(
        with_database("postgres://u:p@db:5432/postgres?sslmode=require", "x"),
        "postgres://u:p@db:5432/x?sslmode=require"
    );
    assert_eq!(
        with_database("postgresql://localhost?dbname=postgres&user=u", "x"),
        "postgresql://localhost?dbname=x&user=u"
    );
    assert_eq!(with_database("postgres://db", "x"), "postgres://db/x");
}
