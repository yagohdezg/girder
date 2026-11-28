use axum::{
    Json, Router,
    extract::{FromRef, FromRequestParts, Path, Query, State},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use tower_governor::{
    GovernorLayer, governor::GovernorConfigBuilder, key_extractor::SmartIpKeyExtractor,
};
use uuid::Uuid;

use crate::{
    AuthState,
    domain::{AccessList, AuthError},
    service,
};

const AUTH_RATE_PER_SECOND: u64 = 1;
const AUTH_RATE_BURST: u32 = 10;

const SESSION_COOKIE: &str = "session";
const SESSION_COOKIE_PATH: &str = "/";
const SESSION_MAX_AGE_DAYS: i64 = 7;

const GOOGLE_COOKIE: &str = "oauth_google";
const GOOGLE_COOKIE_PATH: &str = "/api/auth/google";
const GOOGLE_COOKIE_MAX_AGE_MINUTES: i64 = 10;

#[derive(Deserialize)]
pub struct CredentialsRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
struct MeResponse {
    email: String,
    is_admin: bool,
}

#[derive(Deserialize)]
struct GrantRequest {
    email: String,
}

#[derive(Deserialize)]
struct EmailStartRequest {
    email: String,
}

/// Either the typed code (with its address) or the token from the link.
#[derive(Deserialize)]
#[serde(untagged)]
enum EmailVerifyRequest {
    Code { email: String, code: String },
    Link { token: String },
}

#[derive(Deserialize)]
struct GoogleCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Which sign-in methods the UI should offer.
#[derive(Serialize)]
struct MethodsResponse {
    google: bool,
    email: bool,
    password: bool,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

/// The authenticated caller, produced by the extractor below.
pub struct AuthUser {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

impl<S> FromRequestParts<S> for AuthUser
where
    AuthState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, AuthError> {
        let state = AuthState::from_ref(state);
        let jar = CookieJar::from_headers(&parts.headers);
        let presented = jar
            .get(SESSION_COOKIE)
            .map(|cookie| cookie.value().to_owned())
            .ok_or(AuthError::Unauthorized)?;

        let session = service::authenticate(&state, &presented).await?;
        Ok(Self {
            user_id: session.user_id,
            session_id: session.id,
        })
    }
}

pub fn router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    // Behind nginx every request comes from 127.0.0.1, so key on the client
    // address nginx forwards (it overwrites X-Forwarded-For / X-Real-IP).
    let mut builder = GovernorConfigBuilder::default().key_extractor(SmartIpKeyExtractor);
    builder
        .per_second(AUTH_RATE_PER_SECOND)
        .burst_size(AUTH_RATE_BURST);
    let limiter = GovernorLayer::new(builder.finish().expect("rate limit config is valid"));

    // Rate limited: these cost an Argon2 hash, send mail, or allow guessing.
    let limited: Router<S> = Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/email/start", post(email_start))
        .route("/email/verify", post(email_verify))
        .route("/google/start", get(google_start))
        .route("/google/callback", get(google_callback))
        .layer(limiter);

    // Not rate limited: cheap reads called on page load.
    limited
        .route("/me", get(me))
        .route("/methods", get(methods))
        .route("/access", get(access_list).post(grant_access))
        .route("/access/{email}", delete(revoke_access))
}

async fn access_list(
    auth: AuthUser,
    State(state): State<AuthState>,
) -> Result<Json<AccessList>, AuthError> {
    Ok(Json(service::access_list(&state, auth.user_id).await?))
}

/// 201 when added, 200 when the address could already sign in.
async fn grant_access(
    auth: AuthUser,
    State(state): State<AuthState>,
    Json(request): Json<GrantRequest>,
) -> Result<StatusCode, AuthError> {
    let added = service::grant_access(&state, auth.user_id, &request.email).await?;
    Ok(if added {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    })
}

async fn revoke_access(
    auth: AuthUser,
    State(state): State<AuthState>,
    Path(email): Path<String>,
) -> Result<StatusCode, AuthError> {
    service::revoke_access(&state, auth.user_id, &email).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn register(
    State(state): State<AuthState>,
    jar: CookieJar,
    Json(request): Json<CredentialsRequest>,
) -> Result<(CookieJar, StatusCode), AuthError> {
    let token = service::register(&state, &request.email, &request.password).await?;
    Ok((
        set_session_cookie(jar, token, state.cookie_secure),
        StatusCode::NO_CONTENT,
    ))
}

async fn login(
    State(state): State<AuthState>,
    jar: CookieJar,
    Json(request): Json<CredentialsRequest>,
) -> Result<(CookieJar, StatusCode), AuthError> {
    let token = service::login(&state, &request.email, &request.password).await?;
    Ok((
        set_session_cookie(jar, token, state.cookie_secure),
        StatusCode::NO_CONTENT,
    ))
}

async fn logout(
    auth: AuthUser,
    State(state): State<AuthState>,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), AuthError> {
    service::logout(&state.db, auth.session_id).await?;
    Ok((clear_session_cookie(jar), StatusCode::NO_CONTENT))
}

async fn me(auth: AuthUser, State(state): State<AuthState>) -> Result<Json<MeResponse>, AuthError> {
    let email = service::email_for(&state.db, auth.user_id).await?;
    let is_admin = service::is_admin(&state, auth.user_id).await?;
    Ok(Json(MeResponse { email, is_admin }))
}

async fn methods(State(state): State<AuthState>) -> Json<MethodsResponse> {
    Json(MethodsResponse {
        google: state.settings.google.is_some(),
        email: state.settings.mailer.is_some(),
        password: state.settings.passwords,
    })
}

async fn email_start(
    State(state): State<AuthState>,
    Json(request): Json<EmailStartRequest>,
) -> Result<StatusCode, AuthError> {
    service::start_email_login(&state, &request.email).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn email_verify(
    State(state): State<AuthState>,
    jar: CookieJar,
    Json(request): Json<EmailVerifyRequest>,
) -> Result<(CookieJar, StatusCode), AuthError> {
    let token = match request {
        EmailVerifyRequest::Code { email, code } => {
            service::verify_email_code(&state, &email, &code).await?
        }
        EmailVerifyRequest::Link { token } => service::verify_email_link(&state, &token).await?,
    };
    Ok((
        set_session_cookie(jar, token, state.cookie_secure),
        StatusCode::NO_CONTENT,
    ))
}

async fn google_start(
    State(state): State<AuthState>,
    jar: CookieJar,
) -> Result<(CookieJar, Redirect), AuthError> {
    let start = service::start_google_login(&state)?;
    let mut cookie = Cookie::new(GOOGLE_COOKIE, start.cookie_value);
    cookie.set_http_only(true);
    cookie.set_secure(state.cookie_secure);
    // Lax: the callback is a top-level GET navigation from Google.
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path(GOOGLE_COOKIE_PATH);
    cookie.set_max_age(time::Duration::minutes(GOOGLE_COOKIE_MAX_AGE_MINUTES));
    Ok((jar.add(cookie), Redirect::to(&start.url)))
}

/// Always ends with a redirect into the UI: home on success, the login page
/// with an error code otherwise.
async fn google_callback(
    State(state): State<AuthState>,
    jar: CookieJar,
    Query(query): Query<GoogleCallbackQuery>,
) -> (CookieJar, Redirect) {
    let pending = jar
        .get(GOOGLE_COOKIE)
        .map(|cookie| cookie.value().to_owned());
    let mut clear = Cookie::new(GOOGLE_COOKIE, "");
    clear.set_path(GOOGLE_COOKIE_PATH);
    let jar = jar.remove(clear);
    let fail = |jar, code: &str| (jar, Redirect::to(&format!("/login?error={code}")));

    if query.error.is_some() {
        return fail(jar, "cancelled");
    }
    let (Some(code), Some(returned_state), Some(pending)) = (query.code, query.state, pending)
    else {
        return fail(jar, "invalid");
    };

    match service::finish_google_login(&state, &code, &returned_state, &pending).await {
        Ok(token) => (
            set_session_cookie(jar, token, state.cookie_secure),
            Redirect::to("/"),
        ),
        Err(AuthError::NotAllowed) => fail(jar, "not_allowed"),
        Err(AuthError::Internal(message)) => {
            eprintln!("auth internal error: {message}");
            fail(jar, "failed")
        }
        Err(_) => fail(jar, "invalid"),
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::InvalidEmail => (StatusCode::BAD_REQUEST, "invalid email".to_string()),
            Self::WeakPassword => (
                StatusCode::BAD_REQUEST,
                format!(
                    "password must be between {} and {} characters",
                    crate::domain::PasswordPolicy::MIN_LENGTH,
                    crate::domain::PasswordPolicy::MAX_LENGTH
                ),
            ),
            Self::EmailTaken => (StatusCode::CONFLICT, "email already registered".to_string()),
            Self::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid email or password".to_string(),
            ),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "not authenticated".to_string()),
            Self::NotAllowed => (
                StatusCode::FORBIDDEN,
                "this account is not allowed to sign in".to_string(),
            ),
            Self::AdminOnly => (StatusCode::FORBIDDEN, "admins only".to_string()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            Self::InvalidCode => (
                StatusCode::UNAUTHORIZED,
                "invalid or expired code".to_string(),
            ),
            Self::NotConfigured(what) => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("{what} sign-in is not available"),
            ),
            Self::Internal(message) => {
                eprintln!("auth internal error: {message}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
        };

        (status, Json(ErrorBody { error: message })).into_response()
    }
}

fn set_session_cookie(jar: CookieJar, token: String, secure: bool) -> CookieJar {
    let mut cookie = Cookie::new(SESSION_COOKIE, token);
    cookie.set_http_only(true);
    cookie.set_secure(secure);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path(SESSION_COOKIE_PATH);
    cookie.set_max_age(time::Duration::days(SESSION_MAX_AGE_DAYS));
    jar.add(cookie)
}

fn clear_session_cookie(jar: CookieJar) -> CookieJar {
    let mut cookie = Cookie::new(SESSION_COOKIE, "");
    cookie.set_path(SESSION_COOKIE_PATH);
    jar.remove(cookie)
}
