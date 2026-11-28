# girder

Reusable building blocks for Rust web APIs built on [axum](https://github.com/tokio-rs/axum)
and [sea-orm](https://www.sea-ql.org/SeaORM/) with Postgres.

| Crate | What it does |
|---|---|
| [`girder-auth`](crates/girder-auth) | Sign-in: passwords (Argon2), one-time email codes and links, Google OIDC, an allowlist with admins, and cookie sessions |

## Using a crate

Depend on it from crates.io:

```toml
[dependencies]
auth = { package = "girder-auth", version = "0.2" }
```

To work on girder and an app at the same time, override it with a local checkout
in the app's `Cargo.toml`:

```toml
[patch."https://github.com/yagohdezg/girder"]
girder-auth = { path = "../girder/crates/girder-auth" }
```

## girder-auth

```rust
use std::sync::Arc;
use auth::{AccessPolicy, AuthSettings, AuthState, AuthUser, LoginEmail};

// 1. Run its migrations before your own (your tables may reference `users`).
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        let mut all = auth::migrations();
        all.extend(my_migrations());
        all
    }
}

// 2. Configure it and put an `AuthState` in your app state (via `FromRef`).
let settings = Arc::new(AuthSettings {
    public_url: "https://app.example.com".into(),
    policy: AccessPolicy::allowlist(["ana@example.com"], ["example.org"])
        .with_admins(["admin@example.com"]),
    mailer: None,          // Some(Arc::new(SmtpMailer::new(url, from)?)) enables email codes
    google: None,          // Some(Arc::new(GoogleProvider::new(id, secret)?)) enables Google
    passwords: false,
    login_email: LoginEmail::default(),
});
let auth_state = AuthState::new(db.clone(), /* cookie_secure */ true, settings);

// 3. Mount the routes and protect your handlers with the `AuthUser` extractor.
let app = Router::new().nest("/api/auth", auth::router());
async fn handler(user: AuthUser) { /* user.user_id */ }
```

Current conventions (to be made configurable):

- the routes are expected under `/api/auth`, and the UI's sign-in page at `/login`
  (email links and Google errors point there);
- it owns the tables `users`, `sessions`, `login_codes` and `allowed_emails`;
- the first account created on an empty instance becomes its admin, whatever
  the allowlist says (stored as `users.is_admin`; on upgrade, the oldest account
  is made admin). Set an instance up before exposing it;
- the auth routes are rate limited per client IP, read from `X-Forwarded-For` /
  `X-Real-IP` first. Behind a proxy, it must overwrite those headers.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
