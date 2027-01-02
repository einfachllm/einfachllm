//! Boot the real binary for an integration test: a fresh SQLite file, a
//! config written into a work directory of its own, `einfachllm migrate`,
//! then the bare form on a free port. Shared by the tests that probe the
//! served surface as a whole (`route_access.rs`, `tenant_scope.rs`).

#![allow(dead_code)] // each test uses its own subset

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

pub fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_einfachllm")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// A running gateway; killed and its work directory removed on drop.
pub struct Gateway {
    child: Child,
    pub base: String,
    vars: Vec<(String, String)>,
    work: PathBuf,
}

impl Gateway {
    /// Stop the binary and start it again on the same database.
    pub fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        (self.child, self.base) = spawn(&self.vars);
    }

    /// Wait for the binary to end by itself.
    pub fn wait_exit(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status;
            }
            assert!(Instant::now() < deadline, "still running");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Gateway {
    /// Change the environment of the next [`Gateway::restart`] or
    /// [`Gateway::command`]; an empty value reads as unset.
    pub fn set_env(&mut self, name: &str, value: &str) {
        self.vars.retain(|(known, _)| known != name);
        self.vars.push((name.to_owned(), value.to_owned()));
    }

    /// Run one command of the binary in this gateway's environment.
    pub fn command(&self, args: &[&str]) -> std::process::Output {
        Command::new(binary())
            .args(args)
            .envs(self.vars.iter().cloned())
            .output()
            .expect("run the binary")
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

#[cfg(unix)]
impl Gateway {
    /// Stop it the way Kubernetes does, and wait for the process to end.
    pub fn terminate(&mut self) -> Duration {
        let started = Instant::now();
        // SAFETY: plain kill(2) on the child this struct still owns.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        while self.child.try_wait().expect("wait").is_none() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "still running 30s after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        started.elapsed()
    }

    /// The gateway's SQLite database, for reading what it left behind.
    pub async fn database(&self) -> sqlx::SqlitePool {
        let path = self.work.join("gateway.db");
        sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .expect("open the database")
    }
}

/// Migrate a fresh database and start the binary against `config` (the
/// single-file `einfachllm.yaml`), with `env` on top of the database URL,
/// the config directory and `master_key`. `name` keeps concurrent tests'
/// work directories apart.
pub fn boot(name: &str, config: &str, master_key: &str, env: &[(&str, String)]) -> Gateway {
    let work = std::env::temp_dir().join(format!("einfachllm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("config")).expect("work dir");
    std::fs::write(work.join("config/einfachllm.yaml"), config).expect("config");
    let mut vars: Vec<(String, String)> = vec![
        (
            "EINFACHLLM_CONFIG_DIR".into(),
            work.join("config").to_string_lossy().into_owned(),
        ),
        (
            "DATABASE_URL".into(),
            format!("sqlite://{}", work.join("gateway.db").display()),
        ),
        ("EINFACHLLM_MASTER_KEY".into(), master_key.to_owned()),
    ];
    // Later entries win, so `env` may name another database.
    vars.extend(env.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
    let migrate = Command::new(binary())
        .arg("migrate")
        .envs(vars.iter().cloned())
        .output()
        .expect("run migrate");
    assert!(
        migrate.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrate.stderr)
    );
    let (child, base) = spawn(&vars);
    Gateway {
        child,
        base,
        vars,
        work,
    }
}

fn spawn(vars: &[(String, String)]) -> (Child, String) {
    let port = free_port();
    // The bare form takes the trusted proxies as an argument.
    let proxies = vars
        .iter()
        .rfind(|(name, _)| name == "FORWARDED_ALLOW_IPS")
        .map(|(_, value)| ["--trusted-proxies", value.as_str()]);
    let child = Command::new(binary())
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .args(proxies.into_iter().flatten())
        .envs(vars.iter().cloned())
        .env_remove("EINFACHLLM_GATEWAY_URL")
        .stdout(Stdio::null())
        .spawn()
        .expect("start the binary");
    (child, format!("http://127.0.0.1:{port}"))
}

/// A client for probing: no proxy, no redirect following (a redirect is an
/// answer of its own here).
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

pub async fn wait_health(client: &reqwest::Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the binary did not become healthy"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Give a seeded local user a password (as the master key) and sign them
/// in; the `einfachllm_admin=…` cookie pair.
pub async fn sign_in(
    client: &reqwest::Client,
    base: &str,
    master_key: &str,
    user: &str,
    password: &str,
) -> String {
    let set = client
        .post(format!("{base}/admin/users/{user}/password"))
        .bearer_auth(master_key)
        .json(&json!({"new_password": password}))
        .send()
        .await
        .expect("set password");
    assert!(
        set.status().is_success(),
        "set password for {user}: {}",
        set.status()
    );
    let login = client
        .post(format!("{base}/admin/login"))
        .json(&json!({"username": user, "password": password}))
        .send()
        .await
        .expect("login");
    assert!(
        login.status().is_success(),
        "login {user}: {}",
        login.status()
    );
    login
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("einfachllm_admin="))
        .and_then(|v| v.split(';').next())
        .expect("session cookie")
        .to_owned()
}

/// The route table as the binary reports it (`einfachllm routes`).
pub fn inventory() -> Vec<serde_json::Value> {
    let out = Command::new(binary())
        .arg("routes")
        .output()
        .expect("run routes");
    assert!(out.status.success(), "einfachllm routes failed");
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .expect("routes JSON")
        .as_array()
        .expect("an array")
        .clone()
}
