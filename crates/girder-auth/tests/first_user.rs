//! The first account of an instance becomes its admin. Runs against
//! `TEST_DATABASE_URL` (skipped when unset), in a schema of its own so the
//! instance starts empty.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use girder_auth::{AccessPolicy, AuthSettings, AuthState, LoginEmail};
use http_body_util::BodyExt;
use sea_orm::{ConnectOptions, ConnectionTrait, Database};
use sea_orm_migration::{MigrationTrait, MigratorTrait};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Migrator;

impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        girder_auth::migrations()
    }
}

async fn empty_instance() -> Option<Router> {
    let url = std::env::var("TEST_DATABASE_URL").ok()?;
    let schema = format!("girder_test_{}", uuid::Uuid::now_v7().simple());
    Database::connect(&url)
        .await
        .unwrap()
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options.set_schema_search_path(schema);
    let db = Database::connect(options).await.unwrap();
    Migrator::up(&db, None).await.unwrap();

    let settings = Arc::new(AuthSettings {
        public_url: "http://localhost".into(),
        policy: AccessPolicy::allowlist(["friend@example.com"], Vec::<String>::new()),
        mailer: None,
        google: None,
        passwords: true,
        login_email: LoginEmail::default(),
    });
    let state = AuthState::new(db, false, settings);
    Some(
        Router::new()
            .nest("/api/auth", girder_auth::router())
            .with_state(state),
    )
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-forwarded-for", "10.0.0.1");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = match body {
        Some(body) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value, cookie)
}

async fn register(app: &Router, email: &str) -> (StatusCode, Option<String>) {
    let body = json!({ "email": email, "password": "correct horse battery" });
    let (status, _, cookie) = call(app, Method::POST, "/api/auth/register", None, Some(body)).await;
    (status, cookie)
}

#[tokio::test]
async fn first_account_is_admin_and_needs_no_allowlist_entry() {
    let Some(app) = empty_instance().await else {
        return;
    };

    // Not on the allowlist, but the instance is empty: becomes the admin.
    let (status, owner) = register(&app, "Owner@Example.com").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let owner = owner.unwrap();
    let (_, me, _) = call(&app, Method::GET, "/api/auth/me", Some(&owner), None).await;
    assert_eq!(
        me,
        json!({ "email": "owner@example.com", "is_admin": true })
    );

    // Everyone after that goes through the allowlist and is not admin.
    let (status, _) = register(&app, "stranger@example.com").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, friend) = register(&app, "friend@example.com").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let friend = friend.unwrap();
    let (_, me, _) = call(&app, Method::GET, "/api/auth/me", Some(&friend), None).await;
    assert_eq!(me["is_admin"], false);
    let (status, _, _) = call(&app, Method::GET, "/api/auth/access", Some(&friend), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The admin manages access, is listed as admin and can sign in again.
    let (status, access, _) = call(&app, Method::GET, "/api/auth/access", Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(access["admins"], json!(["owner@example.com"]));
    let body = json!({ "email": "stranger@example.com" });
    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/auth/access",
        Some(&owner),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = register(&app, "stranger@example.com").await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let body = json!({ "email": "owner@example.com", "password": "correct horse battery" });
    let (status, _, _) = call(&app, Method::POST, "/api/auth/login", None, Some(body)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn concurrent_first_sign_ups_make_a_single_admin() {
    let Some(app) = empty_instance().await else {
        return;
    };
    let emails: Vec<String> = (0..5).map(|i| format!("racer{i}@example.com")).collect();
    let results = futures_join(&app, &emails).await;
    let created: Vec<_> = results
        .iter()
        .filter(|s| **s == StatusCode::NO_CONTENT)
        .collect();
    // Only one is first; the rest are not on the allowlist.
    assert_eq!(created.len(), 1, "{results:?}");
}

async fn futures_join(app: &Router, emails: &[String]) -> Vec<StatusCode> {
    let tasks: Vec<_> = emails
        .iter()
        .map(|email| {
            let app = app.clone();
            let email = email.clone();
            tokio::spawn(async move { register(&app, &email).await.0 })
        })
        .collect();
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}
