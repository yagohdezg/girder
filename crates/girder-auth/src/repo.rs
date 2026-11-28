use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    Set, SqlErr,
};
use uuid::Uuid;

use crate::domain::{AuthError, Email, GrantedEmail, Session, User};

/// Persistence for the auth domain. Every query lives here; services never
/// import sea-orm directly.
pub async fn find_user_by_email<C>(db: &C, email: &Email) -> Result<Option<User>, AuthError>
where
    C: ConnectionTrait,
{
    let row = entities::users::Entity::find()
        .filter(entities::users::Column::Email.eq(email.as_str()))
        .one(db)
        .await?;

    row.map(user_from_model).transpose()
}

pub async fn find_user_by_id<C>(db: &C, id: Uuid) -> Result<Option<User>, AuthError>
where
    C: ConnectionTrait,
{
    let row = entities::users::Entity::find_by_id(id).one(db).await?;
    row.map(user_from_model).transpose()
}

pub async fn insert_user<C>(
    db: &C,
    email: &Email,
    password_hash: &str,
    is_admin: bool,
) -> Result<User, AuthError>
where
    C: ConnectionTrait,
{
    let model = entities::users::ActiveModel {
        id: Set(Uuid::now_v7()),
        email: Set(email.as_str().to_owned()),
        password_hash: Set(password_hash.to_owned()),
        is_admin: Set(is_admin),
        created_at: Set(Utc::now()),
    }
    .insert(db)
    .await
    .map_err(|error| match error.sql_err() {
        Some(SqlErr::UniqueConstraintViolation(_)) => AuthError::EmailTaken,
        _ => error.into(),
    })?;

    user_from_model(model)
}

pub async fn insert_session<C>(
    db: &C,
    token_hash: &str,
    user_id: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<(), AuthError>
where
    C: ConnectionTrait,
{
    entities::sessions::ActiveModel {
        id: Set(Uuid::now_v7()),
        token_hash: Set(token_hash.to_owned()),
        user_id: Set(user_id),
        created_at: Set(Utc::now()),
        expires_at: Set(expires_at),
        revoked_at: Set(None),
    }
    .insert(db)
    .await?;

    Ok(())
}

pub async fn find_session_by_token_hash<C>(
    db: &C,
    token_hash: &str,
) -> Result<Option<Session>, AuthError>
where
    C: ConnectionTrait,
{
    let row = entities::sessions::Entity::find()
        .filter(entities::sessions::Column::TokenHash.eq(token_hash))
        .one(db)
        .await?;

    Ok(row.map(session_from_model))
}

pub async fn revoke_session<C>(db: &C, session_id: Uuid) -> Result<(), AuthError>
where
    C: ConnectionTrait,
{
    entities::sessions::Entity::update_many()
        .col_expr(
            entities::sessions::Column::RevokedAt,
            sea_orm::sea_query::Expr::value(Utc::now()),
        )
        .filter(entities::sessions::Column::Id.eq(session_id))
        .filter(entities::sessions::Column::RevokedAt.is_null())
        .exec(db)
        .await?;

    Ok(())
}

pub struct LoginCode {
    pub id: Uuid,
    pub email: String,
    pub code_hash: String,
    pub attempts: i32,
}

pub async fn insert_login_code<C>(
    db: &C,
    email: &Email,
    code_hash: &str,
    link_hash: &str,
    expires_at: DateTime<Utc>,
) -> Result<Uuid, AuthError>
where
    C: ConnectionTrait,
{
    let id = Uuid::now_v7();
    entities::login_codes::ActiveModel {
        id: Set(id),
        email: Set(email.as_str().to_owned()),
        code_hash: Set(code_hash.to_owned()),
        link_hash: Set(link_hash.to_owned()),
        attempts: Set(0),
        expires_at: Set(expires_at),
        consumed_at: Set(None),
        created_at: Set(Utc::now()),
    }
    .insert(db)
    .await?;
    Ok(id)
}

/// Removes a code that was never delivered, so it does not count towards
/// the per-address limit.
pub async fn delete_login_code<C>(db: &C, id: Uuid) -> Result<(), AuthError>
where
    C: ConnectionTrait,
{
    entities::login_codes::Entity::delete_by_id(id)
        .exec(db)
        .await?;
    Ok(())
}

pub async fn count_login_codes_since<C>(
    db: &C,
    email: &Email,
    since: DateTime<Utc>,
) -> Result<u64, AuthError>
where
    C: ConnectionTrait,
{
    use sea_orm::PaginatorTrait;
    Ok(entities::login_codes::Entity::find()
        .filter(entities::login_codes::Column::Email.eq(email.as_str()))
        .filter(entities::login_codes::Column::CreatedAt.gte(since))
        .count(db)
        .await?)
}

/// The newest code for this address that is neither used nor expired.
pub async fn find_active_code_by_email<C>(
    db: &C,
    email: &Email,
    now: DateTime<Utc>,
) -> Result<Option<LoginCode>, AuthError>
where
    C: ConnectionTrait,
{
    use sea_orm::QueryOrder;
    Ok(entities::login_codes::Entity::find()
        .filter(entities::login_codes::Column::Email.eq(email.as_str()))
        .filter(entities::login_codes::Column::ConsumedAt.is_null())
        .filter(entities::login_codes::Column::ExpiresAt.gt(now))
        .order_by_desc(entities::login_codes::Column::CreatedAt)
        .one(db)
        .await?
        .map(login_code_from_model))
}

pub async fn find_active_code_by_link<C>(
    db: &C,
    link_hash: &str,
    now: DateTime<Utc>,
) -> Result<Option<LoginCode>, AuthError>
where
    C: ConnectionTrait,
{
    Ok(entities::login_codes::Entity::find()
        .filter(entities::login_codes::Column::LinkHash.eq(link_hash))
        .filter(entities::login_codes::Column::ConsumedAt.is_null())
        .filter(entities::login_codes::Column::ExpiresAt.gt(now))
        .one(db)
        .await?
        .map(login_code_from_model))
}

pub async fn record_failed_attempt<C>(db: &C, id: Uuid) -> Result<(), AuthError>
where
    C: ConnectionTrait,
{
    entities::login_codes::Entity::update_many()
        .col_expr(
            entities::login_codes::Column::Attempts,
            sea_orm::sea_query::ExprTrait::add(
                sea_orm::sea_query::Expr::col(entities::login_codes::Column::Attempts),
                1,
            ),
        )
        .filter(entities::login_codes::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// Marks a code used. Returns false if it was already used, so two requests
/// racing with the same code cannot both sign in.
pub async fn consume_login_code<C>(db: &C, id: Uuid) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    let result = entities::login_codes::Entity::update_many()
        .col_expr(
            entities::login_codes::Column::ConsumedAt,
            sea_orm::sea_query::Expr::value(Utc::now()),
        )
        .filter(entities::login_codes::Column::Id.eq(id))
        .filter(entities::login_codes::Column::ConsumedAt.is_null())
        .exec(db)
        .await?;
    Ok(result.rows_affected == 1)
}

fn login_code_from_model(model: entities::login_codes::Model) -> LoginCode {
    LoginCode {
        id: model.id,
        email: model.email,
        code_hash: model.code_hash,
        attempts: model.attempts,
    }
}

fn user_from_model(model: entities::users::Model) -> Result<User, AuthError> {
    let email = Email::parse(&model.email)
        .map_err(|_| AuthError::Internal("invalid email stored in database".into()))?;

    Ok(User {
        id: model.id,
        email,
        password_hash: model.password_hash,
        is_admin: model.is_admin,
    })
}

fn session_from_model(model: entities::sessions::Model) -> Session {
    Session {
        id: model.id,
        user_id: model.user_id,
        expires_at: model.expires_at,
        revoked_at: model.revoked_at,
    }
}

impl From<DbErr> for AuthError {
    fn from(error: DbErr) -> Self {
        Self::Internal(error.to_string())
    }
}

/// sea-orm entities are a persistence detail, so they stay private to this
/// module. The migrations are the source of truth for the schema.
/// Whether any account exists yet. The first one becomes admin.
pub async fn any_user<C>(db: &C) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    Ok(entities::users::Entity::find().one(db).await?.is_some())
}

/// Serialises account creation until the end of the transaction, so two
/// sign-ups on an empty instance cannot both become the first account.
pub async fn lock_user_creation<C>(db: &C) -> Result<(), AuthError>
where
    C: ConnectionTrait,
{
    db.execute_unprepared(&format!(
        "SELECT pg_advisory_xact_lock({USER_CREATION_LOCK})"
    ))
    .await?;
    Ok(())
}

/// An arbitrary constant identifying girder-auth's account-creation lock.
const USER_CREATION_LOCK: i64 = 0x6769_7264_6572_0001;

/// Addresses of accounts with the stored admin flag.
pub async fn list_admin_emails<C>(db: &C) -> Result<Vec<String>, AuthError>
where
    C: ConnectionTrait,
{
    Ok(entities::users::Entity::find()
        .filter(entities::users::Column::IsAdmin.eq(true))
        .order_by_asc(entities::users::Column::Email)
        .all(db)
        .await?
        .into_iter()
        .map(|user| user.email)
        .collect())
}

pub async fn is_email_granted<C>(db: &C, email: &Email) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    Ok(
        entities::allowed_emails::Entity::find_by_id(email.as_str().to_owned())
            .one(db)
            .await?
            .is_some(),
    )
}

pub async fn list_granted<C>(db: &C) -> Result<Vec<GrantedEmail>, AuthError>
where
    C: ConnectionTrait,
{
    let rows = entities::allowed_emails::Entity::find()
        .order_by_asc(entities::allowed_emails::Column::Email)
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| GrantedEmail {
            email: row.email,
            added_by: row.added_by,
            created_at: row.created_at,
        })
        .collect())
}

/// Returns `false` if the address was already granted.
pub async fn grant_email<C>(db: &C, email: &Email, added_by: &Email) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    if is_email_granted(db, email).await? {
        return Ok(false);
    }
    entities::allowed_emails::ActiveModel {
        email: Set(email.as_str().to_owned()),
        added_by: Set(added_by.as_str().to_owned()),
        created_at: Set(Utc::now()),
    }
    .insert(db)
    .await?;
    Ok(true)
}

/// Returns `false` if the address was not granted.
pub async fn revoke_email<C>(db: &C, email: &Email) -> Result<bool, AuthError>
where
    C: ConnectionTrait,
{
    let result = entities::allowed_emails::Entity::delete_by_id(email.as_str().to_owned())
        .exec(db)
        .await?;
    Ok(result.rows_affected > 0)
}

mod entities {
    pub mod allowed_emails {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
        #[sea_orm(table_name = "allowed_emails")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub email: String,
            pub added_by: String,
            pub created_at: DateTimeUtc,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod users {
        use sea_orm::entity::prelude::*;
        use uuid::Uuid;

        #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
        #[sea_orm(table_name = "users")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub id: Uuid,
            #[sea_orm(unique)]
            pub email: String,
            pub password_hash: String,
            pub is_admin: bool,
            pub created_at: DateTimeUtc,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod login_codes {
        use sea_orm::entity::prelude::*;
        use uuid::Uuid;

        #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
        #[sea_orm(table_name = "login_codes")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub id: Uuid,
            pub email: String,
            pub code_hash: String,
            #[sea_orm(unique)]
            pub link_hash: String,
            pub attempts: i32,
            pub expires_at: DateTimeUtc,
            pub consumed_at: Option<DateTimeUtc>,
            pub created_at: DateTimeUtc,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    pub mod sessions {
        use sea_orm::entity::prelude::*;
        use uuid::Uuid;

        #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
        #[sea_orm(table_name = "sessions")]
        pub struct Model {
            #[sea_orm(primary_key, auto_increment = false)]
            pub id: Uuid,
            #[sea_orm(unique)]
            pub token_hash: String,
            pub user_id: Uuid,
            pub created_at: DateTimeUtc,
            pub expires_at: DateTimeUtc,
            pub revoked_at: Option<DateTimeUtc>,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }
}
