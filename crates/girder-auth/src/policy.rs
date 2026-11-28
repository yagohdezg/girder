use std::collections::HashSet;

use crate::domain::Email;

/// Who may sign in, as configured on the server. Anything not explicitly
/// allowed is refused.
///
/// Admins are configured here too; they may also grant access to further
/// addresses, which are stored in the database (see `service::is_allowed`).
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    open: bool,
    admins: HashSet<String>,
    emails: HashSet<String>,
    domains: HashSet<String>,
}

impl AccessPolicy {
    /// Allows any address. For local development and tests only.
    pub fn open() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    /// Allows the listed addresses and every address at the listed domains.
    /// Entries are normalised (trimmed, lowercased, a leading `@` dropped).
    pub fn allowlist<E, D>(emails: E, domains: D) -> Self
    where
        E: IntoIterator,
        E::Item: AsRef<str>,
        D: IntoIterator,
        D::Item: AsRef<str>,
    {
        Self {
            open: false,
            admins: HashSet::new(),
            emails: emails
                .into_iter()
                .map(|e| clean(e.as_ref()))
                .filter(|e| !e.is_empty())
                .collect(),
            domains: domains
                .into_iter()
                .map(|d| clean(d.as_ref()))
                .filter(|d| !d.is_empty())
                .collect(),
        }
    }

    /// Adds the admins: they may always sign in and manage who else may.
    pub fn with_admins<A>(mut self, admins: A) -> Self
    where
        A: IntoIterator,
        A::Item: AsRef<str>,
    {
        self.admins = admins
            .into_iter()
            .map(|a| clean(a.as_ref()))
            .filter(|a| !a.is_empty())
            .collect();
        self
    }

    /// In open (local) mode everyone is an admin, so the screens can be tried.
    pub fn is_admin(&self, email: &Email) -> bool {
        self.open || self.admins.contains(email.as_str())
    }

    pub fn allows(&self, email: &Email) -> bool {
        if self.open || self.admins.contains(email.as_str()) || self.emails.contains(email.as_str())
        {
            return true;
        }
        email
            .as_str()
            .rsplit_once('@')
            .is_some_and(|(_, domain)| self.domains.contains(domain))
    }

    pub fn is_empty(&self) -> bool {
        !self.open && self.admins.is_empty() && self.emails.is_empty() && self.domains.is_empty()
    }

    pub fn admins(&self) -> Vec<String> {
        sorted(&self.admins)
    }

    pub fn emails(&self) -> Vec<String> {
        sorted(&self.emails)
    }

    pub fn domains(&self) -> Vec<String> {
        sorted(&self.domains)
    }
}

fn clean(value: &str) -> String {
    value.trim().trim_start_matches('@').to_ascii_lowercase()
}

fn sorted(values: &HashSet<String>) -> Vec<String> {
    let mut values: Vec<_> = values.iter().cloned().collect();
    values.sort();
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(raw: &str) -> Email {
        Email::parse(raw).unwrap()
    }

    #[test]
    fn allowlist_matches_exact_addresses_and_domains() {
        let policy = AccessPolicy::allowlist([" Boss@Example.org "], ["@example.com"]);
        assert!(policy.allows(&email("boss@example.org")));
        assert!(policy.allows(&email("ana@example.com")));
        assert!(!policy.allows(&email("other@example.org")));
        // A look-alike subdomain is not the domain.
        assert!(!policy.allows(&email("x@evil.example.com")));
        assert!(!policy.allows(&email("x@example.com.evil.com")));
    }

    #[test]
    fn admins_may_sign_in_and_nobody_else_is_admin() {
        let policy = AccessPolicy::allowlist(["ana@example.com"], Vec::<String>::new())
            .with_admins([" Boss@Example.org "]);
        assert!(policy.allows(&email("boss@example.org")));
        assert!(policy.is_admin(&email("boss@example.org")));
        assert!(!policy.is_admin(&email("ana@example.com")));
        assert!(
            !AccessPolicy::allowlist(Vec::<String>::new(), Vec::<String>::new())
                .with_admins(["a@b.c"])
                .is_empty()
        );
    }

    #[test]
    fn empty_allowlist_denies_everyone() {
        let policy = AccessPolicy::allowlist(Vec::<String>::new(), Vec::<String>::new());
        assert!(policy.is_empty());
        assert!(!policy.allows(&email("a@b.c")));
        assert!(AccessPolicy::open().allows(&email("a@b.c")));
    }
}
