//! `einfachllm init` without a terminal: the seed it writes is the one the
//! gateway starts from, and it never touches an existing setup.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use axum::{routing::get, Json, Router};
use serde_json::json;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("einfachllm-init-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn binary(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_einfachllm"));
    command.args(args).arg("--data-dir").arg(dir);
    for name in [
        "DATABASE_URL",
        "EINFACHLLM_CONFIG_DIR",
        "EINFACHLLM_SECRET_DIR",
        "EINFACHLLM_MASTER_KEY",
    ] {
        command.env_remove(name);
    }
    command.stdin(std::process::Stdio::null());
    command
}

async fn run(dir: &Path, args: &[&str]) -> Output {
    let mut command = binary(dir, args);
    tokio::task::spawn_blocking(move || command.output().expect("run"))
        .await
        .expect("join")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A local OpenAI-compatible server listing two models.
async fn lmstudio() -> String {
    let app = Router::new().route(
        "/v1/models",
        get(|| async { Json(json!({"data": [{"id": "b: odd"}, {"id": "a"}]})) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn the_seed_starts_the_gateway_and_a_second_run_is_refused() {
    let dir = scratch("serve");
    let url = lmstudio().await;
    let args = [
        "init",
        "--pages",
        "personal",
        "--provider",
        "lmstudio",
        "--provider-url",
        &url,
    ];
    let first = run(&dir, &args).await;
    assert!(first.status.success(), "{}", stderr(&first));
    let config = dir.join("config/einfachllm.yaml");
    let written = std::fs::read_to_string(&config).expect("config");

    let second = run(&dir, &args).await;
    assert!(!second.status.success());
    assert!(
        stderr(&second).contains("already set up"),
        "{}",
        stderr(&second)
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), written);

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let out = std::fs::File::create(dir.join("serve.log")).unwrap();
    let mut serve = binary(
        &dir,
        &["serve", "--no-browser", "--port", &port.to_string()],
    )
    .stdout(out)
    .spawn()
    .expect("serve");
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    let mut up = false;
    for _ in 0..100 {
        if client.get(format!("{base}/health")).send().await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let banner = std::fs::read_to_string(dir.join("serve.log")).unwrap();
    let key = banner
        .split_whitespace()
        .find(|word| word.starts_with("ein_"))
        .unwrap_or_default()
        .to_owned();
    let models = client
        .get(format!("{base}/v1/models"))
        .bearer_auth(&key)
        .send()
        .await;
    let body = match models {
        Ok(response) => response.text().await.unwrap_or_default(),
        Err(err) => err.to_string(),
    };
    let _ = serve.kill();
    let _ = serve.wait();
    assert!(up, "the gateway did not start: {banner}");
    assert!(
        body.contains("\"b: odd\"") && body.contains("\"a\""),
        "{body}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_terminal_a_missing_answer_names_its_flag_and_writes_nothing() {
    let dir = scratch("flags");
    for (args, needle) in [
        (vec!["init"], "--provider"),
        (vec!["init", "--provider", "nope"], "unknown provider"),
        (
            vec!["init", "--provider", "openrouter"],
            "--provider-key-env",
        ),
        (
            vec![
                "init",
                "--provider",
                "openrouter",
                "--provider-key-env",
                "EINFACHLLM_TEST_UNSET",
            ],
            "is not set",
        ),
        (
            vec!["init", "--pages", "nope", "--provider", "ollama"],
            "unknown page",
        ),
    ] {
        let output = run(&dir, &args).await;
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr(&output).contains(needle),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    assert!(!dir.exists(), "a refused run left files behind");
}
