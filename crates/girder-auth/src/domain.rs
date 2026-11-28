use std::fmt;

use chrono::{DateTime, Utc};
use uuid::Uuid;

/// A normalized, validated email address.
///
/// The whole address is lowercased. Email local parts are technically
/// case-sensitive, but treating them case-insensitively is the right behavior
/// for a login identifier: it prevents `Alice@…` and `alice@…` from becoming
/// two accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email(String);

impl Email {
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        let normalized = raw.trim().to_ascii_lowercase();
        let (local, domain) = normalized.split_once('@').ok_or(AuthError::InvalidEmail)?;

        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || normalized.chars().any(char::is_whitespace)
            || normalized.len() > 254
        {
            return Err(AuthError::InvalidEmail);
        }

        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub email: Email,
    pub password_hash: String,
    /// Stored admin flag: set on the very first account of an instance.
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Session {
    /// A session is usable only while it is neither revoked nor expired.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

pub struct PasswordPolicy;

impl PasswordPolicy {
    pub const MIN_LENGTH: usize = 8;
    pub const MAX_LENGTH: usize = 128;

    pub fn validate(password: &str) -> Result<(), AuthError> {
        let length = password.chars().count();
        if !(Self::MIN_LENGTH..=Self::MAX_LENGTH).contains(&length) {
            return Err(AuthError::WeakPassword);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum AuthError {
    InvalidEmail,
    WeakPassword,
    EmailTaken,
    InvalidCredentials,
    Unauthorized,
    /// The address is not on the allowlist.
    NotAllowed,
    /// Only admins may do this.
    AdminOnly,
    NotFound,
    /// A sign-in code or link that is wrong, expired, used, or tried too often.
    InvalidCode,
    /// A sign-in method that is not configured on this server.
    NotConfigured(&'static str),
    Internal(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail => f.write_str("invalid email"),
            Self::WeakPassword => f.write_str("weak password"),
            Self::EmailTaken => f.write_str("email already registered"),
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::Unauthorized => f.write_str("not authenticated"),
            Self::AdminOnly => f.write_str("admins only"),
            Self::NotFound => f.write_str("not found"),
            Self::NotAllowed => f.write_str("not allowed to sign in"),
            Self::InvalidCode => f.write_str("invalid or expired code"),
            Self::NotConfigured(what) => write!(f, "{what} sign-in is not configured"),
            Self::Internal(message) => write!(f, "internal auth error: {message}"),
        }
    }
}

impl std::error::Error for AuthError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_is_normalized() {
        let email = Email::parse("  Alice@Example.COM ").unwrap();
        assert_eq!(email.as_str(), "alice@example.com");
    }

    #[test]
    fn email_rejects_malformed_values() {
        for value in [
            "",
            "alice",
            "alice@",
            "@example.com",
            "a@b@c",
            "a b@example.com",
        ] {
            assert!(Email::parse(value).is_err(), "{value:?} should be rejected");
        }
    }

    #[test]
    fn session_expires_and_revokes() {
        let now = Utc::now();
        let mut session = Session {
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            expires_at: now + chrono::Duration::hours(1),
            revoked_at: None,
        };

        assert!(session.is_active(now));
        session.revoked_at = Some(now);
        assert!(!session.is_active(now));
    }

    #[test]
    fn password_policy_enforces_bounds() {
        assert!(PasswordPolicy::validate("12345678").is_ok());
        assert!(PasswordPolicy::validate("1234567").is_err());
        assert!(PasswordPolicy::validate(&"x".repeat(PasswordPolicy::MAX_LENGTH + 1)).is_err());
    }
}

/// An address an admin allowed to sign in from the UI.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GrantedEmail {
    pub email: String,
    pub added_by: String,
    pub created_at: DateTime<Utc>,
}

/// Everyone who may sign in, for the admin screen.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AccessList {
    /// From the server configuration; cannot be changed in the UI.
    pub admins: Vec<String>,
    pub configured_emails: Vec<String>,
    pub configured_domains: Vec<String>,
    /// Added in the UI.
    pub granted: Vec<GrantedEmail>,
}
