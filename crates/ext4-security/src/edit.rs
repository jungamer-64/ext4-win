//! Handle-relative security edits. SID interpretation belongs to the mounted operation.
//! A mode calculated in user space is valid only for the same owner and starting mode.
use crate::{Error, IdentityMap, Sid, append_reserved, reserve, u32_at};
use alloc::vec::Vec;
use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid};

/// Buffered request on an opened inode. The driver checks the retained component grant.
pub const SET_POSIX_SECURITY_FSCTL: u32 = 0x0009_242c;

/// A Linux ID is already in its target domain. A Windows principal requires the pinned map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Principal<T> {
    /// Explicit ID or the result of a Linux name lookup.
    Numeric(T),
    /// Account resolved by Windows but not yet interpreted by the mounted filesystem.
    Windows(Sid),
}

/// Buffered query on an open path handle. It returns one little-endian numeric identity.
pub const RESOLVE_PRINCIPAL_FSCTL: u32 = 0x0009_2440;

/// A Windows account in the one identity domain where its number will be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalQuery {
    /// Look up the UID.
    User(Sid),
    /// Look up the GID.
    Group(Sid),
}

impl PrincipalQuery {
    /// Encodes the domain tag and the complete SID.
    /// # Errors
    /// Returns an allocation failure.
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        reserve(&mut out, 69)?;
        self.append_to(&mut out)?;
        Ok(out)
    }

    /// Appends the domain and SID after the enclosing request reserves the packet.
    /// # Errors
    /// Reports a reservation too small for this SID.
    fn append_to(self, out: &mut Vec<u8>) -> Result<(), Error> {
        let (tag, sid) = match self {
            Self::User(sid) => (0, sid),
            Self::Group(sid) => (1, sid),
        };
        append_reserved(out, &[tag])?;
        append_reserved(out, sid.bytes())
    }

    /// # Errors
    /// Rejects unknown domains and malformed or padded SIDs.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.split_first() {
            Some((0, sid)) => Sid::parse(sid).map(Self::User),
            Some((1, sid)) => Sid::parse(sid).map(Self::Group),
            _ => Err(Error::InvalidEncoding),
        }
    }

    /// # Errors
    /// An account without a configured number in the selected domain stays unmapped.
    pub fn resolve(self, map: &IdentityMap) -> Result<u32, Error> {
        match self {
            Self::User(sid) => map.uid(sid).map(Ext4Uid::as_u32),
            Self::Group(sid) => map.gid(sid).map(Ext4Gid::as_u32),
        }
    }
}

/// A token SID for a self-quota query, optionally bound to the requested Linux number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaPrincipal {
    /// The SID that dispatch must authorize against the effective token.
    pub account: PrincipalQuery,
    /// Reject a changed mapping before reading even an absent quota record.
    pub expected_id: Option<u32>,
}

impl QuotaPrincipal {
    /// Encodes an unqualified SID or a numeric precondition followed by the same SID packet.
    /// # Errors
    /// Reports failure to allocate the request.
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let Some(id) = self.expected_id else {
            return self.account.encode();
        };
        let mut out = Vec::new();
        reserve(&mut out, 74)?;
        append_reserved(&mut out, &[2])?;
        append_reserved(&mut out, &id.to_le_bytes())?;
        self.account.append_to(&mut out)?;
        Ok(out)
    }

    /// # Errors
    /// Rejects truncated numbers, unknown identity domains and malformed SIDs.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (expected_id, account) = if let Some(rest) = bytes.strip_prefix(&[2]) {
            let (id, account) = rest.split_at_checked(4).ok_or(Error::InvalidEncoding)?;
            (Some(u32_at(id, 0)?), account)
        } else {
            (None, bytes)
        };
        Ok(Self {
            account: PrincipalQuery::decode(account)?,
            expected_id,
        })
    }

    /// Resolves the authorized SID in the same snapshot used to select the quota record.
    /// # Errors
    /// A SID that is unmapped or no longer names the requested number cannot select a record.
    pub fn resolve(self, map: &IdentityMap) -> Result<u32, Error> {
        let id = self.account.resolve(map)?;
        if self.expected_id.is_some_and(|expected| expected != id) {
            return Err(Error::UnmappedIdentity);
        }
        Ok(id)
    }
}

/// Partial ownership operations preserve the other component at commit preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ownership {
    /// Perform a chown without replacing either numeric identity.
    Keep,
    /// Change only the UID.
    User(Principal<Ext4Uid>),
    /// Change only the GID.
    Group(Principal<Ext4Gid>),
    /// Assign both components in the same journal transaction.
    Both(Principal<Ext4Uid>, Principal<Ext4Gid>),
}

/// Changes to security components have independent authorization requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityEdit {
    /// Reject an edit whose starting security no longer matches the observed inode.
    Mode {
        /// Owner, group and permissions observed on this open.
        expected: Ext4Security,
        /// Complete replacement including special bits.
        requested: Ext4Permissions,
    },
    /// Change ownership without replaying previously observed permissions.
    Ownership(Ownership),
}

impl SecurityEdit {
    /// Setting execution privilege, including enabling execution under an existing setid
    /// bit, requires an additional requestor privilege before the operation leaves dispatch.
    pub fn requires_management(self) -> bool {
        match self {
            Self::Ownership(_) => false,
            Self::Mode {
                expected,
                requested,
            } => {
                let old = expected.permissions().as_u16();
                let new = requested.as_u16();
                new & 0o6000 != 0 && new & !old & 0o6111 != 0
            }
        }
    }

    /// Applies a validated change to the current inode, without granting component access.
    /// # Errors
    /// An unbound SID fails resolution. A stale calculation returns no replacement.
    pub fn resolve(
        self,
        current: Ext4Security,
        map: &IdentityMap,
    ) -> Result<Option<Ext4Security>, Error> {
        let assignment = match self {
            Self::Mode {
                expected,
                requested,
            } => {
                return Ok(
                    (expected == current).then(|| Ext4Security::new(current.owner(), requested))
                );
            }
            Self::Ownership(assignment) => assignment,
        };
        let user = |value| match value {
            Principal::Numeric(id) => Ok(id),
            Principal::Windows(sid) => map.uid(sid),
        };
        let group = |value| match value {
            Principal::Numeric(id) => Ok(id),
            Principal::Windows(sid) => map.gid(sid),
        };
        let owner = match assignment {
            Ownership::Keep => current.owner(),
            Ownership::User(uid) => Ext4Owner::new(user(uid)?, current.owner().gid()),
            Ownership::Group(gid) => Ext4Owner::new(current.owner().uid(), group(gid)?),
            Ownership::Both(uid, gid) => Ext4Owner::new(user(uid)?, group(gid)?),
        };
        Ok(Some(Ext4Security::new(owner, current.permissions())))
    }

    /// Encodes a discriminator and exactly its selected components. Each principal has a
    /// one-byte length followed by either a four-byte number or a complete Windows SID.
    /// # Errors
    /// Returns an allocation failure before publication.
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        reserve(&mut out, 139)?;
        match self {
            Self::Mode {
                expected,
                requested,
            } => {
                append_reserved(&mut out, &[0])?;
                for word in [
                    expected.owner().uid().as_u32(),
                    expected.owner().gid().as_u32(),
                    u32::from(expected.permissions().as_u16()),
                    u32::from(requested.as_u16()),
                ] {
                    append_reserved(&mut out, &word.to_le_bytes())?;
                }
            }
            Self::Ownership(assignment) => {
                append_reserved(
                    &mut out,
                    &[match assignment {
                        Ownership::Keep => 4,
                        Ownership::User(_) => 1,
                        Ownership::Group(_) => 2,
                        Ownership::Both(..) => 3,
                    }],
                )?;
                if let Ownership::User(uid) | Ownership::Both(uid, _) = assignment {
                    put(&mut out, uid, Ext4Uid::as_u32)?;
                }
                if let Ownership::Group(gid) | Ownership::Both(_, gid) = assignment {
                    put(&mut out, gid, Ext4Gid::as_u32)?;
                }
            }
        }
        Ok(out)
    }

    /// Decodes the whole request before checking privileges or acquiring mutation resources.
    /// # Errors
    /// Rejects unknown tags, extra bytes, invalid modes and malformed principals.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&tag, mut data) = bytes.split_first().ok_or(Error::InvalidEncoding)?;
        if tag == 0 && data.len() == 16 {
            let permissions = |offset| {
                let bits =
                    u16::try_from(u32_at(data, offset)?).map_err(|_| Error::InvalidEncoding)?;
                Ext4Permissions::new(bits).map_err(|_| Error::InvalidEncoding)
            };
            let owner = Ext4Owner::new(
                Ext4Uid::from_u32(u32_at(data, 0)?),
                Ext4Gid::from_u32(u32_at(data, 4)?),
            );
            return Ok(Self::Mode {
                expected: Ext4Security::new(owner, permissions(8)?),
                requested: permissions(12)?,
            });
        }
        let change = match tag {
            4 => Ownership::Keep,
            1 => Ownership::User(take(&mut data, Ext4Uid::from_u32)?),
            2 => Ownership::Group(take(&mut data, Ext4Gid::from_u32)?),
            3 => Ownership::Both(
                take(&mut data, Ext4Uid::from_u32)?,
                take(&mut data, Ext4Gid::from_u32)?,
            ),
            _ => return Err(Error::InvalidEncoding),
        };
        if !data.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self::Ownership(change))
    }
}

/// # Errors
/// Refuses an identity that cannot fit the reserved two-SID packet.
fn put<T>(out: &mut Vec<u8>, value: Principal<T>, id: fn(T) -> u32) -> Result<(), Error> {
    match value {
        Principal::Numeric(value) => {
            append_reserved(out, &[4])?;
            append_reserved(out, &id(value).to_le_bytes())
        }
        Principal::Windows(sid) => {
            append_reserved(
                out,
                &[u8::try_from(sid.bytes().len()).map_err(|_| Error::RecordTooLarge)?],
            )?;
            append_reserved(out, sid.bytes())
        }
    }
}

/// # Errors
/// A SID always has at least eight bytes, so no numeric field can alias a valid SID.
fn take<T>(data: &mut &[u8], id: fn(u32) -> T) -> Result<Principal<T>, Error> {
    let (&length, rest) = data.split_first().ok_or(Error::InvalidEncoding)?;
    let (value, tail) = rest
        .split_at_checked(usize::from(length))
        .ok_or(Error::InvalidEncoding)?;
    *data = tail;
    if length == 4 {
        Ok(Principal::Numeric(id(u32_at(value, 0)?)))
    } else {
        Sid::parse(value).map(Principal::Windows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// # Panics
    /// A truncated SID or UID must never turn into an unchanged component.
    /// # Errors
    /// Reports fixture and encoding errors.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the wire bytes and all incomplete prefixes are independent assertions"
    )]
    fn principals_are_typed_and_complete() -> Result<(), Error> {
        let change = SecurityEdit::Ownership(Ownership::Both(
            Principal::Numeric(Ext4Uid::from_u32(513)),
            Principal::Windows(Sid::unix(2, 22)?),
        ));
        let bytes = change.encode()?;
        assert_eq!(bytes.get(..7), Some([3, 4, 1, 2, 0, 0, 16].as_slice()));
        assert_eq!(SecurityEdit::decode(&bytes), Ok(change));
        for n in 0..bytes.len() {
            assert_eq!(
                bytes.get(..n).map(SecurityEdit::decode),
                Some(Err(Error::InvalidEncoding))
            );
        }
        Ok(())
    }
    /// # Panics
    /// A UID must not satisfy a group lookup of the same account.
    /// # Errors
    /// Reports fixture and encoding errors.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the domain tag and each malformed packet are independent assertions"
    )]
    fn principal_queries_keep_their_domain() -> Result<(), Error> {
        let user = PrincipalQuery::User(Sid::unix(1, 7)?);
        let group = PrincipalQuery::Group(Sid::unix(2, 9)?);
        let map = IdentityMap::empty();
        for (query, tag, id) in [(user, 0, 7), (group, 1, 9)] {
            let mut bytes = query.encode()?;
            assert_eq!(bytes.first(), Some(&tag));
            assert_eq!(PrincipalQuery::decode(&bytes), Ok(query));
            assert_eq!(query.resolve(&map), Ok(id));
            bytes.push(0);
            assert!(PrincipalQuery::decode(&bytes).is_err());
        }
        assert_eq!(
            PrincipalQuery::Group(Sid::unix(1, 7)?).resolve(&map),
            Err(Error::UnmappedIdentity)
        );
        assert!(PrincipalQuery::decode(&[2]).is_err());
        Ok(())
    }
    /// # Errors
    /// Synthetic user and group SID fixtures use the same wire encoding as ordinary token SIDs.
    /// # Panics
    /// A SID must still resolve to the selected number when the quota record is read.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "checks the unqualified packet, numeric precondition and wrong-domain rejection"
    )]
    fn own_quota_binds_a_token_sid_to_its_number() -> Result<(), Error> {
        let account = PrincipalQuery::User(Sid::unix(1, 73)?);
        let map = IdentityMap::empty();
        for expected_id in [None, Some(73), Some(74)] {
            let query = QuotaPrincipal {
                account,
                expected_id,
            };
            let bytes = query.encode()?;
            let decoded = QuotaPrincipal::decode(&bytes)?;
            assert_eq!(decoded, query);
            if expected_id.is_none() {
                assert_eq!(bytes, account.encode()?);
            }
            assert_eq!(
                decoded.resolve(&map),
                if expected_id == Some(74) {
                    Err(Error::UnmappedIdentity)
                } else {
                    Ok(73)
                }
            );
        }
        assert!(QuotaPrincipal::decode(&[2, 73, 0, 0, 0]).is_err());
        Ok(())
    }

    /// # Panics
    /// Stale owners must invalidate a mode calculation, including a setid transition.
    /// # Errors
    /// Propagates invalid mode or identity encodings.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assertions distinguish privilege admission from mode freshness"
    )]
    fn mode_requires_same_owner_and_starting_bits() -> Result<(), Error> {
        let wire = [0, 1, 0, 0, 0, 2, 0, 0, 0, 0xa4, 1, 0, 0, 0xed, 9, 0, 0];
        let change = SecurityEdit::decode(&wire)?;
        assert_eq!(change.encode()?, wire);
        assert!(change.requires_management());
        let start = Ext4Security::new(
            Ext4Owner::new(Ext4Uid::from_u32(1), Ext4Gid::from_u32(2)),
            Ext4Permissions::new(0o644).map_err(|_| Error::InvalidEncoding)?,
        );
        let map = IdentityMap::empty();
        let next = change.resolve(start, &map)?.ok_or(Error::InvalidEncoding)?;
        let keep = SecurityEdit::Ownership(Ownership::Keep);
        assert_eq!(keep.encode()?, [4]);
        assert_eq!(SecurityEdit::decode(&[4]), Ok(keep));
        assert_eq!(SecurityEdit::decode(&[4, 0]), Err(Error::InvalidEncoding));
        assert_eq!(keep.resolve(start, &map)?, Some(start));
        assert_eq!(next.permissions().as_u16(), 0o4755);
        assert_eq!(change.resolve(next, &map)?, None);
        let owner =
            SecurityEdit::Ownership(Ownership::User(Principal::Numeric(Ext4Uid::from_u32(5))));
        let other = owner.resolve(start, &map)?.ok_or(Error::InvalidEncoding)?;
        assert_eq!(change.resolve(other, &map)?, None);
        assert_eq!(other.owner().gid(), start.owner().gid());
        Ok(())
    }
}
