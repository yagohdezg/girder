use chrono::{Duration, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use uuid::Uuid;

use crate::{
    AuthState,
    domain::{AccessList, AuthError, Email, PasswordPolicy, Session, User},
    google, repo, security,
};

const SESSION_EXPIRY_DAYS: i64 = 7;
const LOGIN_CODE_TTL_MINUTES: i64 = 15;
const LOGIN_CODE_MAX_ATTEMPTS: i32 = 5;
/// Codes an address may request per window, against mail bombing.
const LOGIN_CODES_PER_WINDOW: u64 = 3;
/// Accounts created by email code or Google have no password. This is not a
/// valid PHC string, so password login always fails for them.
const NO_PASSWORD: &str = "!";

pub async fn register(state: &AuthState, email: &str, password: &str) -> Result<String, AuthError> {
    passwords_enabled(state)?;
    let email = Email::parse(email)?;
    PasswordPolicy::validate(password)?;
    if !may_sign_in(state, &state.db, &email).await? {
        return Err(AuthError::NotAllowed);
    }

    if repo::find_user_by_email(&state.db, &email).await?.is_some() {
        return Err(AuthError::EmailTaken);
    }

    // Argon2 is intentionally CPU-heavy; keep it off the async worker.
    let password = password.to_owned();
    let password_hash = tokio::task::spawn_blocking(move || security::hash_password(&password))
        .await
        .map_err(|error| AuthError::Internal(error.to_string()))??;

    // The user and the first session are one unit of work. If the session
    // insert fails, the user insert rolls back too.
    let transaction = state.db.begin().await?;

    // The unique index is the real guard against concurrent registrations:
    // `insert_user` reports a violation as `EmailTaken`.
    let user = create_user(state, &transaction, &email, &password_hash).await?;

    let token = create_session(&transaction, user.id).await?;
    transaction.commit().await?;

    Ok(token)
}

pub async fn login(state: &AuthState, email: &str, password: &str) -> Result<String, AuthError> {
    passwords_enabled(state)?;
    // Do not reveal whether the address is malformed or simply unknown.
    let email = Email::parse(email).map_err(|_| AuthError::InvalidCredentials)?;
    let user = repo::find_user_by_email(&state.db, &email).await?;

    let stored_hash = user.as_ref().map(|user| user.password_hash.clone());
    let password = password.to_owned();

    let password_ok = tokio::task::spawn_blocking(move || match stored_hash {
        Some(stored_hash) => security::verify_password(&password, &stored_hash),
        None => {
            // Spend the same work as a real verification, then fail.
            let _ = security::verify_password(&password, security::DUMMY_HASH.as_str());
            false
        }
    })
    .await
    .map_err(|error| AuthError::Internal(error.to_string()))?;

    let user = match (user, password_ok) {
        (Some(user), true) => user,
        _ => return Err(AuthError::InvalidCredentials),
    };
    if !is_user_allowed(state, &user).await? {
        return Err(AuthError::NotAllowed);
    }

    create_session(&state.db, user.id).await
}

/// Emails a one-time code and sign-in link. Answers the same whether or not
/// the address is allowed, so the allowlist cannot be probed.
pub async fn start_email_login(state: &AuthState, email: &str) -> Result<(), AuthError> {
    let mailer = state
        .settings
        .mailer
        .as_ref()
        .ok_or(AuthError::NotConfigured("email"))?;
    let email = Email::parse(email)?;
    if !may_sign_in(state, &state.db, &email).await? {
        // The response stays the same (no probing), but the log says why.
        eprintln!(
            "sign-in code not sent to {}: not on the allowlist",
            email.as_str()
        );
        return Ok(());
    }

    let window_start = Utc::now() - Duration::minutes(LOGIN_CODE_TTL_MINUTES);
    if repo::count_login_codes_since(&state.db, &email, window_start).await?
        >= LOGIN_CODES_PER_WINDOW
    {
        eprintln!(
            "sign-in code not sent to {}: {LOGIN_CODES_PER_WINDOW} codes in the last {LOGIN_CODE_TTL_MINUTES} minutes",
            email.as_str()
        );
        return Ok(());
    }

    let code = format!("{:06}", rand::random_range(0..1_000_000u32));
    let link_token = security::generate_token();
    let code_id = repo::insert_login_code(
        &state.db,
        &email,
        &code_hash(&email, &code),
        &security::hash_token(&link_token),
        Utc::now() + Duration::minutes(LOGIN_CODE_TTL_MINUTES),
    )
    .await?;

    // The link opens the UI, which confirms with a POST. Mail scanners that
    // prefetch links therefore cannot burn the token.
    let link = format!("{}/login?token={link_token}", state.settings.base_url());
    let sent = mailer
        .send(state.settings.login_email.render(
            email.as_str(),
            &code,
            &link,
            LOGIN_CODE_TTL_MINUTES,
        ))
        .await;
    if sent.is_ok() {
        eprintln!("sign-in code sent to {}", email.as_str());
    } else {
        // Undelivered: drop it so failures do not use up the address's limit.
        repo::delete_login_code(&state.db, code_id).await?;
    }
    sent
}

pub async fn verify_email_code(
    state: &AuthState,
    email: &str,
    code: &str,
) -> Result<String, AuthError> {
    let email = Email::parse(email).map_err(|_| AuthError::InvalidCode)?;
    let stored = repo::find_active_code_by_email(&state.db, &email, Utc::now())
        .await?
        .ok_or(AuthError::InvalidCode)?;
    if stored.attempts >= LOGIN_CODE_MAX_ATTEMPTS {
        return Err(AuthError::InvalidCode);
    }
    if !constant_time_eq(&stored.code_hash, &code_hash(&email, code.trim())) {
        repo::record_failed_attempt(&state.db, stored.id).await?;
        return Err(AuthError::InvalidCode);
    }
    finish_code_login(state, stored.id, &email).await
}

pub async fn verify_email_link(state: &AuthState, token: &str) -> Result<String, AuthError> {
    let stored =
        repo::find_active_code_by_link(&state.db, &security::hash_token(token), Utc::now())
            .await?
            .ok_or(AuthError::InvalidCode)?;
    let email = Email::parse(&stored.email).map_err(|_| AuthError::InvalidCode)?;
    finish_code_login(state, stored.id, &email).await
}

async fn finish_code_login(
    state: &AuthState,
    code_id: Uuid,
    email: &Email,
) -> Result<String, AuthError> {
    if !repo::consume_login_code(&state.db, code_id).await? {
        return Err(AuthError::InvalidCode);
    }
    sign_in_verified(state, email).await
}

/// Everything Google sign-in needs to remember between redirect and callback.
pub struct GoogleStart {
    pub url: String,
    /// Kept in a short-lived cookie: `state.verifier.nonce`.
    pub cookie_value: String,
}

pub fn start_google_login(state: &AuthState) -> Result<GoogleStart, AuthError> {
    let provider = state
        .settings
        .google
        .as_ref()
        .ok_or(AuthError::NotConfigured("Google"))?;
    let oauth_state = security::generate_token();
    let verifier = security::generate_token();
    let nonce = security::generate_token();
    let url = provider.authorize_url(
        &google_redirect_uri(state),
        &oauth_state,
        &nonce,
        &google::pkce_challenge(&verifier),
    );
    Ok(GoogleStart {
        url,
        cookie_value: format!("{oauth_state}.{verifier}.{nonce}"),
    })
}

pub async fn finish_google_login(
    state: &AuthState,
    code: &str,
    returned_state: &str,
    cookie_value: &str,
) -> Result<String, AuthError> {
    let provider = state
        .settings
        .google
        .as_ref()
        .ok_or(AuthError::NotConfigured("Google"))?;
    let mut parts = cookie_value.split('.');
    let (Some(expected_state), Some(verifier), Some(nonce), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::InvalidCode);
    };
    if !constant_time_eq(expected_state, returned_state) {
        return Err(AuthError::InvalidCode);
    }

    let identity = provider
        .exchange(code, verifier, &google_redirect_uri(state))
        .await?;
    if identity.nonce.as_deref() != Some(nonce) {
        return Err(AuthError::InvalidCode);
    }
    if !identity.email_verified {
        return Err(AuthError::NotAllowed);
    }
    let email = Email::parse(&identity.email)?;
    sign_in_verified(state, &email).await
}

/// Signs in an address whose ownership was just proven, creating the account
/// on first use.
async fn sign_in_verified(state: &AuthState, email: &Email) -> Result<String, AuthError> {
    if !may_sign_in(state, &state.db, email).await? {
        return Err(AuthError::NotAllowed);
    }
    let user = match repo::find_user_by_email(&state.db, email).await? {
        Some(user) => user,
        None => {
            let transaction = state.db.begin().await?;
            match create_user(state, &transaction, email, NO_PASSWORD).await {
                Ok(user) => {
                    transaction.commit().await?;
                    user
                }
                // Created concurrently by another sign-in: use that one.
                Err(AuthError::EmailTaken) => {
                    drop(transaction);
                    repo::find_user_by_email(&state.db, email)
                        .await?
                        .ok_or_else(|| AuthError::Internal("user vanished".into()))?
                }
                Err(error) => return Err(error),
            }
        }
    };
    create_session(&state.db, user.id).await
}

/// Creates an account inside `transaction`. The very first account of the
/// instance becomes its admin and needs no allowlist entry; account creation
/// is serialised so only one sign-up can be first, and the others are checked
/// against the allowlist again once the first exists.
async fn create_user<C>(
    state: &AuthState,
    transaction: &C,
    email: &Email,
    password_hash: &str,
) -> Result<User, AuthError>
where
    C: ConnectionTrait,
{
    repo::lock_user_creation(transaction).await?;
    let first = !repo::any_user(transaction).await?;
    if !first && !may_sign_in(state, transaction, email).await? {
        return Err(AuthError::NotAllowed);
    }
    repo::insert_user(transaction, email, password_hash, first).await
}

pub async fn logout(db: &DatabaseConnection, session_id: Uuid) -> Result<(), AuthError> {
    repo::revoke_session(db, session_id).await
}

/// Resolves a session cookie. The allowlist is checked on every request, so
/// removing someone from it locks them out without waiting for expiry.
pub async fn authenticate(state: &AuthState, presented_token: &str) -> Result<Session, AuthError> {
    let token_hash = security::hash_token(presented_token);
    let session = repo::find_session_by_token_hash(&state.db, &token_hash)
        .await?
        .ok_or(AuthError::Unauthorized)?;

    if !session.is_active(Utc::now()) {
        return Err(AuthError::Unauthorized);
    }
    let user = repo::find_user_by_id(&state.db, session.user_id)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if !is_user_allowed(state, &user).await? {
        return Err(AuthError::Unauthorized);
    }

    Ok(session)
}

/// An existing account may sign in when it is a stored admin, allowed by the
/// server configuration, or granted by an admin in the UI.
async fn is_user_allowed(state: &AuthState, user: &User) -> Result<bool, AuthError> {
    Ok(user.is_admin
        || state.settings.policy.allows(&user.email)
        || repo::is_email_granted(&state.db, &user.email).await?)
}

/// Whether `email` may sign in, with or without an account yet. On an empty
/// instance anyone may: the first account becomes the admin.
async fn may_sign_in<C>(state: &AuthState, db: &C, email: &Email) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    if state.settings.policy.allows(email) || repo::is_email_granted(db, email).await? {
        return Ok(true);
    }
    if let Some(user) = repo::find_user_by_email(db, email).await? {
        return Ok(user.is_admin);
    }
    Ok(!repo::any_user(db).await?)
}

fn user_is_admin(state: &AuthState, user: &User) -> bool {
    user.is_admin || state.settings.policy.is_admin(&user.email)
}

pub async fn is_admin(state: &AuthState, user_id: Uuid) -> Result<bool, AuthError> {
    let user = repo::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    Ok(user_is_admin(state, &user))
}

async fn require_admin(state: &AuthState, user_id: Uuid) -> Result<Email, AuthError> {
    let user = repo::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if user_is_admin(state, &user) {
        Ok(user.email)
    } else {
        Err(AuthError::AdminOnly)
    }
}

pub async fn access_list(state: &AuthState, user_id: Uuid) -> Result<AccessList, AuthError> {
    require_admin(state, user_id).await?;
    let policy = &state.settings.policy;
    let mut admins = policy.admins();
    admins.extend(repo::list_admin_emails(&state.db).await?);
    admins.sort();
    admins.dedup();
    Ok(AccessList {
        admins,
        configured_emails: policy.emails(),
        configured_domains: policy.domains(),
        granted: repo::list_granted(&state.db).await?,
    })
}

/// Lets `email` sign in. Returns `false` if it already could.
pub async fn grant_access(
    state: &AuthState,
    user_id: Uuid,
    email: &str,
) -> Result<bool, AuthError> {
    let admin = require_admin(state, user_id).await?;
    let email = Email::parse(email)?;
    if state.settings.policy.allows(&email) {
        return Ok(false);
    }
    repo::grant_email(&state.db, &email, &admin).await
}

/// Takes access away at once: sessions are checked against the list on every
/// request. Addresses from the server configuration cannot be removed here.
pub async fn revoke_access(state: &AuthState, user_id: Uuid, email: &str) -> Result<(), AuthError> {
    require_admin(state, user_id).await?;
    let email = Email::parse(email)?;
    if repo::revoke_email(&state.db, &email).await? {
        Ok(())
    } else {
        Err(AuthError::NotFound)
    }
}

pub async fn email_for(db: &DatabaseConnection, user_id: Uuid) -> Result<String, AuthError> {
    repo::find_user_by_id(db, user_id)
        .await?
        .map(|user| user.email.as_str().to_owned())
        .ok_or(AuthError::Unauthorized)
}

fn passwords_enabled(state: &AuthState) -> Result<(), AuthError> {
    if state.settings.passwords {
        Ok(())
    } else {
        Err(AuthError::NotConfigured("password"))
    }
}

fn google_redirect_uri(state: &AuthState) -> String {
    format!("{}/api/auth/google/callback", state.settings.base_url())
}

/// Binds the code to the address, so a code is useless for another account.
fn code_hash(email: &Email, code: &str) -> String {
    security::hash_token(&format!("{}:{code}", email.as_str()))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

async fn create_session<C>(db: &C, user_id: Uuid) -> Result<String, AuthError>
where
    C: ConnectionTrait,
{
    let token = security::generate_token();
    let expires_at = Utc::now() + Duration::days(SESSION_EXPIRY_DAYS);
    repo::insert_session(db, &security::hash_token(&token), user_id, expires_at).await?;
    Ok(token)
}
