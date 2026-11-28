//! Outgoing email for sign-in codes. The trait is the seam for tests and for
//! running locally without an SMTP server.

use async_trait::async_trait;
use lettre::message::{Mailbox, header::ContentType};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::domain::AuthError;

#[derive(Debug, Clone)]
pub struct OutgoingMail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// The text of the sign-in code email. `{code}`, `{link}` and `{minutes}`
/// are replaced in both the subject and the body.
#[derive(Debug, Clone)]
pub struct LoginEmail {
    pub subject: String,
    pub body: String,
}

impl Default for LoginEmail {
    fn default() -> Self {
        Self {
            subject: "Your sign-in code: {code}".to_owned(),
            body: "Your sign-in code is:\n\n    {code}\n\n\
                   Or open this link:\n{link}\n\n\
                   It expires in {minutes} minutes. If you did not ask for it, ignore this email.\n"
                .to_owned(),
        }
    }
}

impl LoginEmail {
    pub(crate) fn render(&self, to: &str, code: &str, link: &str, minutes: i64) -> OutgoingMail {
        let fill = |template: &str| {
            template
                .replace("{code}", code)
                .replace("{link}", link)
                .replace("{minutes}", &minutes.to_string())
        };
        OutgoingMail {
            to: to.to_owned(),
            subject: fill(&self.subject),
            body: fill(&self.body),
        }
    }
}

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, mail: OutgoingMail) -> Result<(), AuthError>;
}

const SMTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    /// `url` is an SMTP URL such as `smtps://user:pass@smtp.example.com:2465`
    /// or `smtp://user:pass@smtp.example.com:587?tls=required`.
    pub fn new(url: &str, from: &str) -> Result<Self, AuthError> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
            .map_err(|error| AuthError::Internal(format!("invalid SMTP_URL: {error}")))?
            // A blocked port (Hetzner blocks 25 and 465) must fail the sign-in
            // request quickly, not leave it hanging for lettre's default 60 s.
            .timeout(Some(SMTP_TIMEOUT))
            .build();
        let from = from
            .parse()
            .map_err(|error| AuthError::Internal(format!("invalid MAIL_FROM: {error}")))?;
        Ok(Self { transport, from })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: OutgoingMail) -> Result<(), AuthError> {
        let to: Mailbox = mail
            .to
            .parse()
            .map_err(|error| AuthError::Internal(format!("bad recipient: {error}")))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject)
            .header(ContentType::TEXT_PLAIN)
            .body(mail.body)
            .map_err(|error| AuthError::Internal(error.to_string()))?;
        self.transport
            .send(message)
            .await
            .map_err(|error| AuthError::Internal(format!("SMTP send failed: {error}")))?;
        Ok(())
    }
}

/// Prints mails to stdout instead of sending them. Never use in production:
/// the codes end up in the logs.
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, mail: OutgoingMail) -> Result<(), AuthError> {
        println!(
            "--- mail to {} ---\nSubject: {}\n\n{}\n---",
            mail.to, mail.subject, mail.body
        );
        Ok(())
    }
}
