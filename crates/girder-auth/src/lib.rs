mod domain;
mod google;
mod http;
mod mail;
mod migration;
mod policy;
mod repo;
mod security;
mod service;

use std::sync::Arc;

use sea_orm::DatabaseConnection;

pub use domain::AuthError;
pub use google::{GoogleProvider, Identity, OidcProvider};
pub use http::{AuthUser, router};
pub use mail::{LogMailer, LoginEmail, Mailer, OutgoingMail, SmtpMailer};
pub use migration::migrations;
pub use policy::AccessPolicy;

/// Sign-in configuration shared by every request.
#[derive(Clone)]
pub struct AuthSettings {
    /// External base URL, for OAuth redirects and links in emails.
    pub public_url: String,
    pub policy: AccessPolicy,
    /// `None` disables email-code sign-in.
    pub mailer: Option<Arc<dyn Mailer>>,
    /// `None` disables Google sign-in.
    pub google: Option<Arc<dyn OidcProvider>>,
    /// Whether the password endpoints are enabled.
    pub passwords: bool,
    /// Text of the sign-in code email (English by default).
    pub login_email: LoginEmail,
}

impl AuthSettings {
    pub(crate) fn base_url(&self) -> &str {
        self.public_url.trim_end_matches('/')
    }
}

/// The state the auth endpoints need at request time.
///
/// The fields stay crate-private: `app` builds this through [`AuthState::new`],
/// and handlers only see the dependency slice they need.
#[derive(Clone)]
pub struct AuthState {
    pub(crate) db: DatabaseConnection,
    pub(crate) cookie_secure: bool,
    pub(crate) settings: Arc<AuthSettings>,
}

impl AuthState {
    pub fn new(db: DatabaseConnection, cookie_secure: bool, settings: Arc<AuthSettings>) -> Self {
        Self {
            db,
            cookie_secure,
            settings,
        }
    }
}
