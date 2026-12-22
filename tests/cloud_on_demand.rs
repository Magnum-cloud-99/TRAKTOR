//! On-demand cloud deploy: private-token gate + /prewarm handshake.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use rustxng::aggregator::Searcher;
use rustxng::settings::{EngineConfig, Settings};
use rustxng::web::{AppState, router};

const TOKEN: &str = "test-token-yang-cukup-panjang-0123456789";

fn app_with_token() -> Router {
    let mut settings = Settings::defaults();
    settings.search.wikipedia_index_path = String::new();
    settings.search.local_index_path = String::new();
    let mut engine = EngineConfig::new("mwmbl", "mwmbl", "mwm", &["general"]);
    engine.base_url = Some("http://127.0.0.1:1".to_string());
    settings.engines = vec![engine];
    settings.server.secret_key = "test".to_string();
    settings.server.auth_token = TOKEN.to_string();
    settings.server.require_auth = true;
    router(AppState::new(Searcher::new(settings).expect("searcher")))
}

async fn send(app: &Router, uri: &str, auth: Option<&str>) -> (StatusCode, String) {
    let mut builder = Request::builder().uri(uri);
    if let Some(value) = auth {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[tokio::test]
async fn healthz_is_open_but_everything_else_needs_the_token() {
    let app = app_with_token();
    // Platform probes carry no token; /healthz reveals only liveness.
    let (status, body) = send(&app, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "OK");

    for uri in [
        "/",
        "/search?q=rust&format=json",
        "/readyz",
        "/prewarm",
        "/config",
        "/metrics",
    ] {
        let (status, body) = send(&app, uri, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} without token");
        assert!(!body.contains(TOKEN), "{uri} must not echo the token");
        let (status, _) = send(
            &app,
            uri,
            Some("Bearer token-salah-yang-panjang-0123456789"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} with wrong token");
    }
}

#[tokio::test]
async fn prewarm_answers_warm_with_the_token_and_no_provider_call() {
    let app = app_with_token();
    let (status, body) = send(&app, "/prewarm", Some(&format!("Bearer {TOKEN}"))).await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["status"], "warm");
    assert_eq!(json["ready"], true);
    assert_eq!(json["engines"], 1);
    assert_eq!(json["auth"], "token");
    assert!(json["cache"]["entries"].is_number());

    // X-Traktor-Token works for simple clients too.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .header("x-traktor-token", TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn require_auth_refuses_a_missing_or_short_token() {
    let mut settings = Settings::defaults();
    settings.server.require_auth = true;
    let error = settings.validate().unwrap_err().to_string();
    assert!(error.contains("TRAKTOR_TOKEN"), "{error}");
    settings.server.auth_token = "pendek".to_string();
    assert!(settings.validate().is_err());
    settings.server.auth_token = TOKEN.to_string();
    settings.validate().expect("strong token validates");
}
