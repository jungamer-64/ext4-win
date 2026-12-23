//! Account names on the command line. An explicit Linux account file owns its name domain for
//! the whole invocation. Other names stay Windows SIDs until a mounted filesystem interprets them.
use ext4_core::{Ext4Gid, Ext4Uid};
use ext4_security::{Principal, Sid};

/// Selects which Linux name domain a file replaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Database {
    /// User names and their login groups.
    Passwd,
    /// Group names.
    Group,
}

/// Explicit passwd and group snapshots. Account files are never discovered implicitly.
#[derive(Debug, Default)]
pub struct Accounts {
    /// passwd records, including the primary GID.
    users: Option<String>,
    /// group records. Member lists are not authority for a user's primary GID.
    groups: Option<String>,
}

/// # Errors
/// Rejects overflow, nondecimal fields, empty values and the unchanged-ID sentinel.
fn number(value: &str) -> Result<u32, String> {
    if !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
        && let Ok(id) = value.parse::<u32>()
        && id != u32::MAX
    {
        return Ok(id);
    }
    Err(format!("invalid numeric ID '{value}'"))
}

/// # Errors
/// Reject malformed numeric input rather than retrying it as an account name.
fn numeric(value: &str) -> Result<Option<u32>, String> {
    if let Some(id) = value.strip_prefix('+') {
        return number(id).map(Some);
    }
    if value.bytes().all(|c| c.is_ascii_digit()) {
        return number(value).map(Some);
    }
    Ok(None)
}

/// Parses a project, which has a number but no Windows account.
/// # Errors
/// Rejects project names and malformed numbers.
pub fn project(value: &str) -> Result<u32, String> {
    numeric(value)?.ok_or_else(|| format!("project '{value}' must be a numeric ID"))
}

/// # Errors
/// Reports an invalid SID, unresolved Windows name or unavailable lookup service.
fn windows_account(name: &str) -> Result<Sid, String> {
    #[cfg(windows)]
    {
        windows_host::resolve_identity(name).map_err(|e| format!("Windows account '{name}': {e}"))
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "Windows account resolution unavailable for '{name}'"
        ))
    }
}

/// # Errors
/// Enforces uniqueness for the requested name or login UID. The passwd file's
/// fourth field is authoritative for the login group even when a group file exists.
fn account_record(
    records: &str,
    key: &str,
    by_id: bool,
    passwd: bool,
) -> Result<(u32, Option<u32>), String> {
    let mut found = None;
    for line in records
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut fields = line.split(':');
        let invalid = || format!("invalid account record for '{key}'");
        let name = fields.next().ok_or_else(invalid)?;
        let id = fields.nth(1).ok_or_else(invalid)?;
        if (if by_id { id } else { name }) != key {
            continue;
        }
        let value = number(id)?;
        let primary = if passwd {
            Some(number(fields.next().ok_or_else(invalid)?)?)
        } else {
            None
        };
        if name.is_empty() || fields.count() != if passwd { 3 } else { 1 } {
            return Err(invalid());
        }
        if found.replace((value, primary)).is_some() {
            return Err(format!("ambiguous account '{key}'"));
        }
    }
    found.ok_or_else(|| format!("unknown account '{key}' in selected file"))
}

impl Accounts {
    /// Replaces one name domain for the rest of the invocation.
    /// # Errors
    /// Reports a file that cannot be read as text.
    pub fn load(&mut self, database: Database, path: &str) -> Result<(), String> {
        let records = std::fs::read_to_string(path).map_err(|e| format!("'{path}': {e}"))?;
        match database {
            Database::Passwd => self.users = Some(records),
            Database::Group => self.groups = Some(records),
        }
        Ok(())
    }

    /// # Errors
    /// A named account from an explicit passwd file cannot fall through to Windows.
    pub fn user(&self, value: &str) -> Result<Principal<Ext4Uid>, String> {
        if let Some(id) = numeric(value)? {
            return Ok(Principal::Numeric(Ext4Uid::from_u32(id)));
        }
        if let Some(users) = &self.users {
            let (id, _) = account_record(users, value, false, true)?;
            return Ok(Principal::Numeric(Ext4Uid::from_u32(id)));
        }
        windows_account(value).map(Principal::Windows)
    }

    /// Selects the login group recorded for a user name or UID.
    /// # Errors
    /// Windows accounts and the SID mapping do not determine a login group.
    pub fn login_group(&self, user: &str) -> Result<Principal<Ext4Gid>, String> {
        let users = self.users.as_ref().ok_or("login group requires --passwd")?;
        let (_, primary) = match numeric(user)? {
            Some(id) => account_record(users, &id.to_string(), true, true)?,
            None => account_record(users, user, false, true)?,
        };
        primary
            .map(|id| Principal::Numeric(Ext4Gid::from_u32(id)))
            .ok_or_else(|| format!("no login group for '{user}'"))
    }

    /// # Errors
    /// A named account from an explicit group file cannot fall through to Windows.
    pub fn group(&self, value: &str) -> Result<Principal<Ext4Gid>, String> {
        if let Some(id) = numeric(value)? {
            return Ok(Principal::Numeric(Ext4Gid::from_u32(id)));
        }
        if let Some(groups) = &self.groups {
            let (id, _) = account_record(groups, value, false, false)?;
            return Ok(Principal::Numeric(Ext4Gid::from_u32(id)));
        }
        windows_account(value).map(Principal::Windows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Login groups come from passwd, while explicit group names use the group database.
    #[test]
    fn explicit_files_own_their_name_domain() {
        let accounts = Accounts {
            users: Some("alice:x:1001:25::/home/alice:/bin/sh\n".into()),
            groups: Some("staff:x:26:alice\n".into()),
        };
        let uid = Principal::Numeric(Ext4Uid::from_u32(1001));
        let gid = |id| Principal::Numeric(Ext4Gid::from_u32(id));
        for value in ["alice", "1001", "+1001"] {
            assert_eq!(accounts.user(value), Ok(uid));
        }
        assert_eq!(accounts.login_group("alice"), Ok(gid(25)));
        assert_eq!(accounts.login_group("1001"), Ok(gid(25)));
        assert_eq!(accounts.group("staff"), Ok(gid(26)));
        for (kind, name, number) in [
            (ext4_core::QuotaKind::User, "alice", "1001"),
            (ext4_core::QuotaKind::Group, "staff", "26"),
        ] {
            assert_eq!(
                crate::quota::Subject::parse(kind, &accounts, name),
                crate::quota::Subject::parse(kind, &accounts, number),
            );
        }
        for value in ["nobody", "4294967295", "4294967296", ""] {
            assert!(accounts.user(value).is_err());
            assert!(accounts.group(value).is_err());
        }
        assert!(Accounts::default().login_group("alice").is_err());
        assert!(account_record("staff:x:21:\nstaff:x:31:", "staff", false, false).is_err());
    }
}
