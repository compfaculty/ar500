//! Integration test: real HTTP server + `run_load_test` (GET + body drain).
//! Complexity: O(1) server + bounded client workers; runs in CI on Linux only.

use axum::{routing::get, Router};
use mhdos_rs::stats::FloodStats;
use mhdos_rs::{run_load_test, L7Config, L7Method, LoadTestConfig};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use url::Url;

#[tokio::test]
async fn l7_get_load_drains_body_against_local_axum() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let hits_srv = hits.clone();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(move || {
                let h = hits_srv.clone();
                async move {
                    h.fetch_add(1, Ordering::Relaxed);
                    "ok"
                }
            }),
        );
        axum::serve(listener, app).await.expect("serve");
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    let url = Url::parse(&format!("http://{addr}/")).expect("url");
    let ua = include_str!("../assets/useragents.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .map(String::from)
        .collect::<Vec<_>>();
    let referers = include_str!("../assets/referers.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .map(String::from)
        .collect::<Vec<_>>();

    let cfg = LoadTestConfig {
        l7: L7Config {
            targets: vec![url],
            method: L7Method::Get,
            workers: 4,
            duration: Duration::from_millis(600),
            rpc: 2,
            rps_cap: None,
            insecure_tls: false,
            allow_slow_https: false,
            mtls_cert_pem: None,
            mtls_key_pem: None,
            upload_body: None,
            useragents: ua,
            referers,
            proxies: None,
            killer_fanout: 8,
            bombardier_path: std::path::PathBuf::from("bombardier"),
            cfb_helper_path: None,
        },
    };

    let stats = Arc::new(FloodStats::default());
    let running = Arc::new(AtomicBool::new(true));
    run_load_test(cfg, stats.clone(), running.clone())
        .await
        .expect("load test");

    let n = hits.load(Ordering::Relaxed);
    assert!(n >= 1, "expected at least one server hit, got {n}");
    assert!(
        stats.total_requests() >= 1,
        "expected client request accounting"
    );
}
