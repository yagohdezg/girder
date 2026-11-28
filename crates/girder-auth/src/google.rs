//! Google sign-in (OpenID Connect, authorization code flow with PKCE).

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::domain::AuthError;

const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// The verified facts we take from an ID token.
#[derive(Debug, Clone)]
pub struct Identity {
    pub email: String,
    pub email_verified: bool,
    pub nonce: Option<String>,
}

#[async_trait]
pub trait OidcProvider: Send + Sync {
    fn authorize_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> String;

    /// Exchanges an authorization code for the user's identity.
    async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<Identity, AuthError>;
}

pub struct GoogleProvider {
    client_id: String,
    client_secret: String,
    http: reqwest::Client,
}

impl GoogleProvider {
    pub fn new(client_id: String, client_secret: String) -> Result<Self, AuthError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|error| AuthError::Internal(error.to_string()))?;
        Ok(Self {
            client_id,
            client_secret,
            http,
        })
    }
}

#[async_trait]
impl OidcProvider for GoogleProvider {
    fn authorize_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> String {
        let query = [
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("scope", "openid email"),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ]
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencode(value)))
        .collect::<Vec<_>>()
        .join("&");
        format!("{AUTHORIZE_URL}?{query}")
    }

    async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<Identity, AuthError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }

        let response = self
            .http
            .post(TOKEN_URL)
            .form(&[
                ("code", code),
                ("client_id", &self.client_id),
                ("client_secret", &self.client_secret),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .map_err(|error| AuthError::Internal(format!("Google token request: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AuthError::Internal(format!(
                "Google token exchange failed ({status}): {body}"
            )));
        }
        let tokens: TokenResponse = response
            .json()
            .await
            .map_err(|error| AuthError::Internal(format!("Google token response: {error}")))?;

        identity_from_id_token(
            &tokens.id_token,
            &self.client_id,
            chrono::Utc::now().timestamp(),
        )
    }
}

/// Reads the claims of an ID token received straight from Google's token
/// endpoint over TLS. OIDC Core §3.1.3.7 allows TLS server validation in place
/// of checking the signature in that case; issuer, audience and expiry are
/// still checked.
pub fn identity_from_id_token(
    id_token: &str,
    client_id: &str,
    now: i64,
) -> Result<Identity, AuthError> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        aud: String,
        exp: i64,
        email: Option<String>,
        #[serde(default)]
        email_verified: bool,
        nonce: Option<String>,
    }

    let invalid = |why: &str| AuthError::Internal(format!("invalid Google ID token: {why}"));
    let payload = id_token
        .split('.')
        .nth(1)
        .ok_or_else(|| invalid("not a JWT"))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid("payload is not base64url"))?;
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| invalid("bad claims"))?;

    if !ISSUERS.contains(&claims.iss.as_str()) {
        return Err(invalid("wrong issuer"));
    }
    if claims.aud != client_id {
        return Err(invalid("wrong audience"));
    }
    if claims.exp <= now {
        return Err(invalid("expired"));
    }
    Ok(Identity {
        email: claims.email.ok_or_else(|| invalid("no email"))?,
        email_verified: claims.email_verified,
        nonce: claims.nonce,
    })
}

/// PKCE S256 challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: serde_json::Value) -> String {
        format!(
            "e30.{}.sig",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        )
    }

    #[test]
    fn accepts_a_valid_token() {
        let identity = identity_from_id_token(
            &token(serde_json::json!({
                "iss": "https://accounts.google.com", "aud": "client", "exp": 200,
                "email": "a@b.es", "email_verified": true, "nonce": "n"
            })),
            "client",
            100,
        )
        .unwrap();
        assert_eq!(identity.email, "a@b.es");
        assert!(identity.email_verified);
        assert_eq!(identity.nonce.as_deref(), Some("n"));
    }

    #[test]
    fn rejects_wrong_audience_issuer_or_expiry() {
        let base = serde_json::json!({
            "iss": "https://accounts.google.com", "aud": "client", "exp": 200, "email": "a@b.es"
        });
        for (field, value, now) in [
            ("aud", serde_json::json!("other"), 100),
            ("iss", serde_json::json!("https://evil.example"), 100),
            ("exp", serde_json::json!(50), 100),
        ] {
            let mut claims = base.clone();
            claims[field] = value;
            assert!(
                identity_from_id_token(&token(claims), "client", now).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn pkce_challenge_is_unpadded_base64url_sha256() {
        // SHA-256("abc") = ba7816bf…f20015ad (FIPS 180-2 test vector).
        assert_eq!(
            pkce_challenge("abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }
}
