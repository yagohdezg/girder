//! Schema migrations for the tables this crate owns.
//!
//! Apps add these to their own sea-orm-migration `Migrator`, before any of
//! their migrations that reference `users`:
//!
//! ```ignore
//! fn migrations() -> Vec<Box<dyn MigrationTrait>> {
//!     let mut all = girder_auth::migrations();
//!     all.push(Box::new(m20260101_000001_create_orders::Migration));
//!     all
//! }
//! ```
//!
//! Names carry a `girder_auth_` prefix so they never collide with an app's
//! own entries in `seaql_migrations`. Published migrations are never edited:
//! schema changes are new migrations appended to [`migrations`].

use sea_orm_migration::prelude::*;

/// Every migration of this crate, oldest first.
pub fn migrations() -> Vec<Box<dyn MigrationTrait>> {
    vec![Box::new(CreateTables), Box::new(AddUserAdmin)]
}

/// The column definitions are written out instead of being derived from the
/// entities in `repo`: a migration records what the schema looked like at one
/// point in time, and must not change when an entity does.
struct CreateTables;

impl MigrationName for CreateTables {
    fn name(&self) -> &str {
        "girder_auth_m20261128_000001_create_tables"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for CreateTables {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Users::Table)
                    .col(ColumnDef::new(Users::Id).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(Users::Email)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(Users::PasswordHash).string().not_null())
                    .col(
                        ColumnDef::new(Users::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Sessions::Table)
                    .col(ColumnDef::new(Sessions::Id).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(Sessions::TokenHash)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(Sessions::UserId).uuid().not_null())
                    .col(
                        ColumnDef::new(Sessions::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(Sessions::ExpiresAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(Sessions::RevokedAt).timestamp_with_time_zone())
                    .foreign_key(
                        ForeignKey::create()
                            .from(Sessions::Table, Sessions::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // token_hash's unique key already indexes it. Sessions are also
        // listed and revoked per user.
        manager
            .create_index(
                Index::create()
                    .name("idx_sessions_user_id")
                    .table(Sessions::Table)
                    .col(Sessions::UserId)
                    .to_owned(),
            )
            .await?;

        // One-time sign-in codes sent by email: a short code to type and a
        // long link token. Only their hashes are stored.
        manager
            .create_table(
                Table::create()
                    .table(LoginCodes::Table)
                    .col(
                        ColumnDef::new(LoginCodes::Id)
                            .uuid()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(LoginCodes::Email).string().not_null())
                    .col(ColumnDef::new(LoginCodes::CodeHash).string().not_null())
                    .col(
                        ColumnDef::new(LoginCodes::LinkHash)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(LoginCodes::Attempts)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(LoginCodes::ExpiresAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(LoginCodes::ConsumedAt).timestamp_with_time_zone())
                    .col(
                        ColumnDef::new(LoginCodes::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx_login_codes_email_created_at")
                    .table(LoginCodes::Table)
                    .col(LoginCodes::Email)
                    .col(LoginCodes::CreatedAt)
                    .to_owned(),
            )
            .await?;

        // Addresses an admin allowed to sign in, on top of the allowlist in
        // the server configuration.
        manager
            .create_table(
                Table::create()
                    .table(AllowedEmails::Table)
                    .col(
                        ColumnDef::new(AllowedEmails::Email)
                            .string()
                            .not_null()
                            .primary_key(),
                    )
                    // The admin's address as text: admins come from the
                    // configuration and their user row may not outlive them.
                    .col(ColumnDef::new(AllowedEmails::AddedBy).string().not_null())
                    .col(
                        ColumnDef::new(AllowedEmails::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            AllowedEmails::Table.into_iden(),
            LoginCodes::Table.into_iden(),
            Sessions::Table.into_iden(),
            Users::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

/// The first account of an instance is its admin, stored on the user. On an
/// instance that already has accounts, the oldest one becomes admin.
struct AddUserAdmin;

impl MigrationName for AddUserAdmin {
    fn name(&self) -> &str {
        "girder_auth_m20261128_000002_add_user_admin"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for AddUserAdmin {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .add_column(
                        ColumnDef::new(Users::IsAdmin)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE users SET is_admin = true \
                 WHERE id = (SELECT id FROM users ORDER BY created_at, id LIMIT 1)",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .drop_column(Users::IsAdmin)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
    Email,
    PasswordHash,
    IsAdmin,
    CreatedAt,
}

#[derive(DeriveIden)]
enum Sessions {
    Table,
    Id,
    TokenHash,
    UserId,
    CreatedAt,
    ExpiresAt,
    RevokedAt,
}

#[derive(DeriveIden)]
enum LoginCodes {
    Table,
    Id,
    Email,
    CodeHash,
    LinkHash,
    Attempts,
    ExpiresAt,
    ConsumedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum AllowedEmails {
    Table,
    Email,
    AddedBy,
    CreatedAt,
}
