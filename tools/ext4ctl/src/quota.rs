//! Quota subjects, volumes and number formats shared by the quota commands.
use crate::accounts::Accounts;
use core::num::NonZeroU64;
use ext4_control::quota::{ListedQuota, QuotaUpdate};
use ext4_core::{QuotaBlocks, QuotaGrace, QuotaInodes, QuotaKind};
use ext4_security::{Principal, PrincipalQuery, QuotaPrincipal, Sid};
use std::io;

/// One mounted filesystem selected before the first request.
#[cfg(windows)]
#[derive(Debug)]
pub struct Volume {
    /// Mount path when one exists, otherwise the volume name.
    label: String,
    /// Selection rechecked by every request.
    target: windows_host::VolumeTarget,
}

/// Mounted filesystems exist only behind the Windows driver.
#[cfg(not(windows))]
#[derive(Debug)]
pub enum Volume {}

#[cfg(windows)]
impl Volume {
    /// Prefers a path the operator can type over the volume name.
    fn new(target: windows_host::VolumeTarget) -> Self {
        let label = windows_host::volume_mount_paths(target.device())
            .ok()
            .and_then(|paths| paths.first().map(|path| path.display().to_string()))
            .unwrap_or_else(|| target.device().to_owned());
        Self { label, target }
    }

    /// Selects a mount point, volume name or filesystem UUID.
    /// # Errors
    /// Reports a missing, foreign or ambiguous filesystem.
    pub fn resolve(name: &str) -> Result<Self, String> {
        windows_host::VolumeTarget::resolve(name)
            .map(Self::new)
            .map_err(|error| format!("'{name}': {error}"))
    }

    /// # Errors
    /// Reports a failed volume enumeration.
    pub fn mounted() -> Result<Vec<Self>, String> {
        windows_host::VolumeTarget::mounted()
            .map(|volumes| volumes.into_iter().map(Self::new).collect())
            .map_err(|error| error.to_string())
    }

    /// Names the filesystem in reports.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Lists one domain as an administrator.
    /// # Errors
    /// A filesystem without this domain is unsupported.
    pub fn list(&self, kind: QuotaKind) -> io::Result<(QuotaGrace, Vec<ListedQuota>)> {
        windows_host::list_quotas(&self.target, kind)
            .map(|listing| (listing.grace, listing.records))
    }

    /// Reads one number as an administrator.
    /// # Errors
    /// A filesystem without this domain is unsupported.
    pub fn query(&self, kind: QuotaKind, id: u32) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
        windows_host::query_quota(&self.target, kind.subject(id))
    }

    /// Reads the caller's own record without administrative rights.
    /// # Errors
    /// A filesystem without this domain is unsupported.
    fn query_own(&self, account: QuotaPrincipal) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
        windows_host::query_own_quota(&self.target, account)
    }

    /// Finds the number of a Windows account on this filesystem.
    /// # Errors
    /// Reports a failed request separately from an unmapped account.
    fn number(&self, account: PrincipalQuery) -> io::Result<Option<u32>> {
        windows_host::resolve_principal(&self.target, account)
    }

    /// # Errors
    /// Reports whether the change was not submitted or its outcome is unknown.
    pub fn change(&self, update: QuotaUpdate) -> Result<(), String> {
        windows_host::change_quota(&self.target, update).map_err(|error| error.to_string())
    }
}

#[cfg(not(windows))]
impl Volume {
    /// # Errors
    /// Always fails, because no driver serves this host.
    pub fn resolve(name: &str) -> Result<Self, String> {
        Err(format!("'{name}': mounted quotas require Windows"))
    }

    /// # Errors
    /// Always fails, because no driver serves this host.
    pub fn mounted() -> Result<Vec<Self>, String> {
        Err("mounted quotas require Windows".into())
    }

    /// Names the filesystem in reports.
    pub fn label(&self) -> &str {
        match *self {}
    }

    /// Lists one domain as an administrator.
    /// # Errors
    /// Never reached without a mounted filesystem.
    pub fn list(&self, _: QuotaKind) -> io::Result<(QuotaGrace, Vec<ListedQuota>)> {
        match *self {}
    }

    /// Reads one number as an administrator.
    /// # Errors
    /// Never reached without a mounted filesystem.
    pub fn query(&self, _: QuotaKind, _: u32) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
        match *self {}
    }

    /// Reads the caller's own record without administrative rights.
    /// # Errors
    /// Never reached without a mounted filesystem.
    fn query_own(&self, _: QuotaPrincipal) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
        match *self {}
    }

    /// Finds the number of a Windows account on this filesystem.
    /// # Errors
    /// Never reached without a mounted filesystem.
    fn number(&self, _: PrincipalQuery) -> io::Result<Option<u32>> {
        match *self {}
    }

    /// # Errors
    /// Never reached without a mounted filesystem.
    pub fn change(&self, _: QuotaUpdate) -> Result<(), String> {
        match *self {}
    }
}

/// Selects explicit operands or every mounted filesystem, but not both.
/// # Errors
/// Rejects a missing or contradictory selection and unavailable operands.
pub fn volumes(all: bool, operands: &[String]) -> Result<Vec<Volume>, String> {
    match (all, operands) {
        (true, []) => Volume::mounted(),
        (false, []) => Err("specify a filesystem or -a".into()),
        (true, _) => Err("-a conflicts with a filesystem operand".into()),
        (false, operands) => operands.iter().map(|name| Volume::resolve(name)).collect(),
    }
}

/// One account or project before any filesystem interprets it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subject {
    /// Accounting domain of the number.
    kind: QuotaKind,
    /// Number, or a Windows account whose number can differ between filesystems.
    account: Principal<u32>,
}

impl Subject {
    /// Parses a user, group or project operand.
    /// # Errors
    /// Reports unknown accounts and project names, which have no Windows equivalent.
    pub fn parse(kind: QuotaKind, accounts: &Accounts, name: &str) -> Result<Self, String> {
        let account = match kind {
            QuotaKind::User => match accounts.user(name)? {
                Principal::Numeric(id) => Principal::Numeric(id.as_u32()),
                Principal::Windows(sid) => Principal::Windows(sid),
            },
            QuotaKind::Group => match accounts.group(name)? {
                Principal::Numeric(id) => Principal::Numeric(id.as_u32()),
                Principal::Windows(sid) => Principal::Windows(sid),
            },
            QuotaKind::Project => Principal::Numeric(crate::accounts::project(name)?),
        };
        Ok(Self { kind, account })
    }

    /// Names a user or group held by the caller's token.
    pub const fn windows(kind: QuotaKind, sid: Sid) -> Self {
        Self {
            kind,
            account: Principal::Windows(sid),
        }
    }

    /// Selects the identity domain in which a Windows account is interpreted.
    const fn windows_account(self) -> Option<PrincipalQuery> {
        match (self.account, self.kind) {
            (Principal::Windows(sid), QuotaKind::User) => Some(PrincipalQuery::User(sid)),
            (Principal::Windows(sid), QuotaKind::Group) => Some(PrincipalQuery::Group(sid)),
            _ => None,
        }
    }

    /// Selects only a token SID in the requested domain. Explicit numbers, including names
    /// from passwd or group files, are compared with the mappings of this specific volume.
    /// # Errors
    /// A failed mapping lookup must not silently change the request into an administrative one.
    fn own_principal(
        self,
        id: u32,
        token: &[Sid],
        mut resolve: impl FnMut(PrincipalQuery) -> io::Result<Option<u32>>,
    ) -> io::Result<Option<QuotaPrincipal>> {
        if let Principal::Windows(sid) = self.account {
            return Ok(self
                .windows_account()
                .filter(|_| token.contains(&sid))
                .map(|account| QuotaPrincipal {
                    account,
                    expected_id: Some(id),
                }));
        }
        for &sid in token {
            if let Some(account) = Self::windows(self.kind, sid).windows_account()
                && resolve(account)? == Some(id)
            {
                return Ok(Some(QuotaPrincipal {
                    account,
                    expected_id: Some(id),
                }));
            }
        }
        Ok(None)
    }

    /// Reads an account's quota, using unprivileged access only for one of the caller's
    /// SIDs. The driver checks that SID and its requested number before reading the ledger.
    /// # Errors
    /// Reports missing privileges, a concurrent remapping or a filesystem query failure.
    pub fn read(
        self,
        volume: &Volume,
        token: &[Sid],
    ) -> io::Result<Option<(u32, Option<ListedQuota>)>> {
        let Some(id) = self.number(volume)? else {
            return Ok(None);
        };
        let (_, record) = match self.own_principal(id, token, |sid| volume.number(sid))? {
            Some(account) => volume.query_own(account)?,
            None => volume.query(self.kind, id)?,
        };
        // Self queries also bind the number when no ledger row exists to identify it.
        Ok(Some((id, record)))
    }

    /// Finds the subject's number on one filesystem, or nothing for an unmapped account.
    /// # Errors
    /// Reports a failed resolution request.
    pub fn number(self, volume: &Volume) -> io::Result<Option<u32>> {
        match (self.account, self.windows_account()) {
            (Principal::Numeric(id), _) => Ok(Some(id)),
            (_, Some(account)) => volume.number(account),
            (Principal::Windows(_), None) => Ok(None),
        }
    }
}

/// Lowercase name of one accounting domain.
pub const fn kind_name(kind: QuotaKind) -> &'static str {
    match kind {
        QuotaKind::User => "user",
        QuotaKind::Group => "group",
        QuotaKind::Project => "project",
    }
}

/// How reports print amounts and deadlines.
#[derive(Clone, Copy, Debug, Default)]
pub struct Format {
    /// Append unit suffixes to large amounts.
    pub human: bool,
    /// Print deadlines as Unix seconds, with zero for a counter without one.
    pub raw_grace: bool,
}

/// Usage and limits of one counter as printed columns.
#[derive(Debug, Eq, PartialEq)]
pub struct Columns {
    /// Current usage.
    pub used: String,
    /// Soft limit, zero when unlimited.
    pub soft: String,
    /// Hard limit, zero when unlimited.
    pub hard: String,
    /// Remaining grace, empty when usage is within the soft limit.
    pub grace: String,
    /// Usage is above the soft limit or has reached the hard limit.
    pub over: bool,
}

/// Space and inode columns of one record.
pub fn columns(record: &ListedQuota, format: Format, now: u64) -> [Columns; 2] {
    let space = |limit: Option<QuotaBlocks>| limit.map_or(0, QuotaBlocks::as_u64);
    let inodes = |limit: Option<QuotaInodes>| limit.map_or(0, QuotaInodes::as_u64);
    [
        counter(
            [
                record.space_used.div_ceil(1024),
                space(record.space.soft),
                space(record.space.hard),
            ],
            record.space_deadline,
            (1024, ["K", "M", "G", "T"]),
            format,
            now,
        ),
        counter(
            [
                record.inodes_used,
                inodes(record.inodes.soft),
                inodes(record.inodes.hard),
            ],
            record.inode_deadline,
            (1000, ["", "k", "m", "g"]),
            format,
            now,
        ),
    ]
}

/// Formats usage, soft and hard limits of one counter in its reporting unit.
fn counter(
    [used, soft, hard]: [u64; 3],
    deadline: Option<NonZeroU64>,
    units: (u64, [&str; 4]),
    format: Format,
    now: u64,
) -> Columns {
    let amount = |value| {
        if format.human && value != 0 {
            scaled(value, units)
        } else {
            value.to_string()
        }
    };
    let past_soft = soft != 0 && used > soft;
    let grace = match (format.raw_grace, deadline.filter(|_| past_soft)) {
        (true, deadline) => deadline.map_or(0, NonZeroU64::get).to_string(),
        (false, Some(deadline)) => match deadline.get().checked_sub(now) {
            Some(left) if left != 0 => period(left),
            _ => "none".into(),
        },
        (false, None) => String::new(),
    };
    Columns {
        used: amount(used),
        soft: amount(soft),
        hard: amount(hard),
        grace,
        over: past_soft || (hard != 0 && used >= hard),
    }
}

/// Selects a unit that keeps at least two significant digits, rounding up.
fn scaled(mut value: u64, (base, units): (u64, [&str; 4])) -> String {
    let mut units = units.into_iter();
    let mut unit = units.next().unwrap_or_default();
    while value >= base.saturating_mul(10)
        && let Some(next) = units.next()
    {
        value = value.div_ceil(base);
        unit = next;
    }
    format!("{value}{unit}")
}

/// Prints whole days from two days on, otherwise hours and minutes rounded up.
pub fn period(seconds: u64) -> String {
    let minutes = seconds.div_ceil(60);
    if minutes >= 2 * 24 * 60 {
        // The addend rounds to the nearest day and cannot overflow after both divisions.
        return format!("{}days", minutes.saturating_add(12 * 60) / (24 * 60));
    }
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// Current wall clock in the unit of quota deadlines.
/// # Errors
/// Reports a clock before the Unix epoch.
pub fn now() -> Result<u64, String> {
    std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext4_core::{QuotaInodeLimits, QuotaSpaceLimits};

    /// # Errors
    /// Propagates fixture SID, numeric selector or simulated per-volume mapping failures.
    /// # Panics
    /// Only a token SID mapping to the requested ID in the requested domain may use self-query.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions distinguish matching and foreign user, group and project selectors"
    )]
    fn self_query_uses_this_volumes_token_mappings() -> Result<(), String> {
        let sid = |domain, id| Sid::unix(domain, id).map_err(|error| format!("{error:?}"));
        let user = sid(1, 3)?;
        let group = sid(2, 4)?;
        let other = sid(2, 5)?;
        let accounts = Accounts::default();
        let mapped = |subject: Subject, members: &[Sid], id: u32, on_volume: u32| {
            subject
                .own_principal(id, members, |query| {
                    Ok(match query {
                        PrincipalQuery::User(sid) if sid == user => Some(on_volume),
                        PrincipalQuery::Group(sid) if sid == group => Some(on_volume),
                        _ => None,
                    })
                })
                .map_err(|error| error.to_string())
        };
        let uid = Subject::parse(QuotaKind::User, &accounts, "42")?;
        let gid = Subject::parse(QuotaKind::Group, &accounts, "+42")?;
        assert_eq!(
            mapped(uid, &[user], 42, 42)?,
            Some(QuotaPrincipal {
                account: PrincipalQuery::User(user),
                expected_id: Some(42),
            })
        );
        assert_eq!(
            mapped(gid, &[other, group], 42, 42)?,
            Some(QuotaPrincipal {
                account: PrincipalQuery::Group(group),
                expected_id: Some(42),
            })
        );
        assert_eq!(mapped(uid, &[user], 42, 99)?, None);
        assert_eq!(
            mapped(Subject::windows(QuotaKind::User, user), &[user], 42, 42)?,
            Some(QuotaPrincipal {
                account: PrincipalQuery::User(user),
                expected_id: Some(42)
            }),
        );
        assert_eq!(mapped(gid, &[other], 42, 42)?, None);
        assert_eq!(
            mapped(
                Subject::parse(QuotaKind::Project, &accounts, "42")?,
                &[user],
                42,
                42
            )?,
            None
        );
        Ok(())
    }

    /// # Panics
    /// Expired, running and absent grace must stay distinguishable.
    #[test]
    fn columns_report_limits_and_grace() {
        let blocks = |kib| NonZeroU64::new(kib).map(QuotaBlocks::from_nonzero_kib);
        let record = ListedQuota {
            id: 7,
            space_used: 20_481 * 1024 - 1,
            inodes_used: 3,
            space: QuotaSpaceLimits {
                soft: blocks(100),
                hard: blocks(30_000),
            },
            inodes: QuotaInodeLimits {
                soft: None,
                hard: NonZeroU64::new(3).map(QuotaInodes::from_nonzero),
            },
            space_deadline: NonZeroU64::new(1000),
            inode_deadline: None,
        };
        let row = |format, now| {
            columns(&record, format, now).map(|c| {
                (
                    format!("{} {} {} {}", c.used, c.soft, c.hard, c.grace),
                    c.over,
                )
            })
        };
        let plain = Format::default();
        let inodes = ("3 0 3 ".to_owned(), true);
        assert_eq!(
            row(plain, 940),
            [("20481 100 30000 00:01".into(), true), inodes.clone()]
        );
        assert_eq!(row(plain, 1000)[0].0, "20481 100 30000 none");
        let human = Format {
            human: true,
            raw_grace: true,
        };
        assert_eq!(
            row(human, 0),
            [("21M 100K 30M 1000".into(), true), ("3 0 3 0".into(), true)]
        );
        for (seconds, text) in [
            (604_800, "7days"),
            (86_400, "24:00"),
            (172_800, "2days"),
            (61, "00:02"),
        ] {
            assert_eq!(period(seconds), text);
        }
    }
}
