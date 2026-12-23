//! Binary user attributes and POSIX ACL snapshots have different access requirements.
use crate::{Error, field};
use ext4_core::{Ext4Gid, Ext4Owner, Ext4Permissions, Ext4Security, Ext4Uid, XattrValue};

/// Query one public user value or enumerate the public user namespace.
pub const QUERY_USER_XATTR_FSCTL: u32 = 0x0009_2430;
/// Set or remove one public user value.
pub const SET_USER_XATTR_FSCTL: u32 = 0x0009_2434;
/// Read both ACLs and their inode security in a single epoch.
pub const QUERY_POSIX_ACL_FSCTL: u32 = 0x0009_2438;
/// Change a single ACL conditional on the complete observation.
pub const SET_POSIX_ACL_FSCTL: u32 = 0x0009_243c;
/// Maximum Linux listxattr result in bytes including all NUL separators.
pub const LIST_BYTES: usize = 65_536;

/// Only this namespace may be manipulated without security-descriptor rights.
pub fn public_user_name(local: &[u8]) -> bool {
    !local.is_empty()
        && local.len() <= 250
        && !local.contains(&0)
        && !local.starts_with(b"ext4win.")
}

/// The NUL separator leaves arbitrary value bytes, including an empty value, unambiguous.
#[derive(Debug, Eq, PartialEq)]
pub struct UserEdit<'a> {
    /// Local part without the user prefix.
    pub local: &'a [u8],
    /// Absence means removal.
    pub value: Option<&'a [u8]>,
}
impl<'a> UserEdit<'a> {
    /// # Errors
    /// Rejects reserved names, incomplete packets and remove requests with a payload.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let (&tag, fields) = input.split_first().ok_or(Error::MalformedEncoding)?;
        let mut parts = fields.splitn(2, |b| *b == 0);
        let local = parts
            .next()
            .filter(|name| public_user_name(name))
            .ok_or(Error::MalformedEncoding)?;
        let data = parts.next().ok_or(Error::MalformedEncoding)?;
        let value = match tag {
            0 if data.is_empty() => None,
            1 if data.len() <= XattrValue::MAX_BYTES => Some(data),
            _ => return Err(Error::MalformedEncoding),
        };
        Ok(Self { local, value })
    }

    /// # Errors
    /// Rejects private names or unrepresentable values before opening an inode.
    pub fn encode(&self) -> Result<impl Iterator<Item = u8> + Clone + '_, Error> {
        if !public_user_name(self.local)
            || self
                .value
                .is_some_and(|value| value.len() > XattrValue::MAX_BYTES)
        {
            return Err(Error::MalformedEncoding);
        }
        Ok(core::iter::once(u8::from(self.value.is_some()))
            .chain(self.local.iter().copied())
            .chain([0])
            .chain(self.value.unwrap_or_default().iter().copied()))
    }
}

/// Fixed little-endian lengths bound both ACL byte strings independently.
const HEADER: usize = 20;
/// Maximum reply, including both potentially external ACL values.
pub const ACL_BYTES: usize = HEADER + 2 * XattrValue::MAX_BYTES;

/// A single observation doubles as the optimistic precondition for an ACL edit.
/// Slot contents use ext4's compact ACL encoding. Empty slots have no stored ACL.
#[derive(Debug, Eq, PartialEq)]
pub struct AclSnapshot<'a> {
    /// Owner and permissions that the ACL projects.
    pub security: Ext4Security,
    /// Current access ACL, if stored.
    pub access: &'a [u8],
    /// Child inheritance ACL, if stored.
    pub default_acl: &'a [u8],
}
impl<'a> AclSnapshot<'a> {
    /// # Errors
    /// Rejects unrepresentable slot lengths before exposing the byte stream.
    pub fn encode(&self) -> Result<impl Iterator<Item = u8> + Clone + '_, Error> {
        let length = |v: &[u8]| {
            u32::try_from(v.len())
                .ok()
                .filter(|_| v.len() <= XattrValue::MAX_BYTES)
                .ok_or(Error::MalformedEncoding)
        };
        let words = [
            self.security.owner().uid().as_u32(),
            self.security.owner().gid().as_u32(),
            u32::from(self.security.permissions().as_u16()),
            length(self.access)?,
            length(self.default_acl)?,
        ];
        Ok(words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .chain(self.access.iter().copied())
            .chain(self.default_acl.iter().copied()))
    }
    /// # Errors
    /// Rejects truncation, invalid mode bits and oversized slots. Any tail belongs to the edit.
    pub fn split(input: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let word = |offset| field(input, offset).map(u32::from_le_bytes);
        let size = |offset| {
            usize::try_from(word(offset)?)
                .ok()
                .filter(|n| *n <= XattrValue::MAX_BYTES)
                .ok_or(Error::MalformedEncoding)
        };
        let owner = Ext4Owner::new(Ext4Uid::from_u32(word(0)?), Ext4Gid::from_u32(word(4)?));
        let permissions =
            Ext4Permissions::new(u16::try_from(word(8)?).map_err(|_| Error::MalformedEncoding)?)
                .map_err(|_| Error::MalformedEncoding)?;
        let body = input.get(HEADER..).ok_or(Error::MalformedEncoding)?;
        let (access, remaining) = body
            .split_at_checked(size(12)?)
            .ok_or(Error::MalformedEncoding)?;
        let (default_acl, tail) = remaining
            .split_at_checked(size(16)?)
            .ok_or(Error::MalformedEncoding)?;
        Ok((
            Self {
                security: Ext4Security::new(owner, permissions),
                access,
                default_acl,
            },
            tail,
        ))
    }
}

/// Selects which of the two protected slots follows a conditional observation.
pub const fn acl_tag(kind: ext4_core::AclKind) -> u8 {
    match kind {
        ext4_core::AclKind::Access => 0,
        ext4_core::AclKind::Default => 1,
    }
}

/// # Errors
/// Rejects an unknown slot or an empty payload. The ext4 ACL header alone removes a slot.
pub fn acl_replacement(tail: &[u8]) -> Result<(ext4_core::AclKind, &[u8]), Error> {
    let (&tag, value) = tail.split_first().ok_or(Error::MalformedEncoding)?;
    let kind = [ext4_core::AclKind::Access, ext4_core::AclKind::Default]
        .into_iter()
        .find(|kind| acl_tag(*kind) == tag)
        .ok_or(Error::MalformedEncoding)?;
    if !(4..=XattrValue::MAX_BYTES).contains(&value.len()) {
        return Err(Error::MalformedEncoding);
    }
    Ok((kind, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// # Panics
    /// Empty fields, private metadata and binary values have different wire behavior.
    #[test]
    fn binary_and_private_names() {
        assert_eq!(
            UserEdit::decode(b"\x01x\0").map(|e| e.value),
            Ok(Some([].as_slice()))
        );
        assert_eq!(UserEdit::decode(b"\x00x\0").map(|e| e.value), Ok(None));
        assert_eq!(
            UserEdit::decode(b"\x01x\0\0a").map(|e| e.value),
            Ok(Some(b"\0a".as_slice()))
        );
        for invalid in [
            b"\x00x\0x".as_slice(),
            b"\x01ext4win.eas\0",
            b"\x01\0",
            b"\x01x",
        ] {
            assert_eq!(UserEdit::decode(invalid), Err(Error::MalformedEncoding));
        }
    }
    /// # Panics
    /// A truncated snapshot must not consume an edit as a complete ACL.
    #[test]
    fn acl_lengths_bound_the_tail() {
        let packet = [
            1, 0, 0, 0, 2, 0, 0, 0, 0xa4, 1, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 9, 8, 7, 6,
        ];
        assert_eq!(
            AclSnapshot::split(&packet).map(|(s, t)| (s.access, s.default_acl, t)),
            Ok(([9].as_slice(), [8, 7].as_slice(), [6].as_slice()))
        );
        assert!(
            packet
                .get(..22)
                .is_some_and(|v| AclSnapshot::split(v).is_err())
        );
    }
}
