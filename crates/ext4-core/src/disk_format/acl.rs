//! Validated ext4 POSIX ACLs and their relation to inode permission fields.

use alloc::vec::Vec;

use crate::disk::endian::{DiskOffset, le_u16, le_u32};
use crate::disk_format::inode::{Ext4Gid, Ext4Permissions, Ext4Security, Ext4Uid};
use crate::disk_format::xattr::{XattrName, XattrNamespace, XattrValue};
use crate::memory::{self, FallibleVec};
use crate::{Error, Result};

/// Read, write and execute bits in one POSIX ACL entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AclPermissions(u16);

impl AclPermissions {
    /// Returns the three permission bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Rejects bits outside an ACL entry's permission domain.
    /// # Errors
    /// Returns invalid ACL for an unknown permission bit.
    pub fn parse(bits: u16) -> Result<Self> {
        if bits & !7 != 0 {
            Err(Error::InvalidAcl)
        } else {
            Ok(Self(bits))
        }
    }
}

/// One named user entry, independent of the inode owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AclUser {
    /// Filesystem user identity.
    uid: Ext4Uid,
    /// Permissions before application of the ACL mask.
    permissions: AclPermissions,
}
impl AclUser {
    /// Binds an unmasked permission class to a filesystem user.
    pub const fn new(uid: Ext4Uid, permissions: AclPermissions) -> Self {
        Self { uid, permissions }
    }
    /// Returns the filesystem identity.
    pub const fn uid(self) -> Ext4Uid {
        self.uid
    }
    /// Returns permissions before masking.
    pub const fn permissions(self) -> AclPermissions {
        self.permissions
    }
}

/// One named group entry, independent of the inode owning group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AclGroup {
    /// Filesystem group identity.
    gid: Ext4Gid,
    /// Permissions before application of the ACL mask.
    permissions: AclPermissions,
}
impl AclGroup {
    /// Binds an unmasked permission class to a filesystem group.
    pub const fn new(gid: Ext4Gid, permissions: AclPermissions) -> Self {
        Self { gid, permissions }
    }
    /// Returns the filesystem identity.
    pub const fn gid(self) -> Ext4Gid {
        self.gid
    }
    /// Returns permissions before masking.
    pub const fn permissions(self) -> AclPermissions {
        self.permissions
    }
}

/// Canonically ordered ACL with unique named identities and a mask whenever names exist.
/// Only named entries carry an identity in the ext4 version-one disk encoding.
#[derive(Debug, Eq, PartialEq)]
pub struct PosixAcl {
    /// Owner class.
    owner: AclPermissions,
    /// Sorted unique named users.
    users: Vec<AclUser>,
    /// Owning group, before masking.
    group: AclPermissions,
    /// Sorted unique named groups.
    groups: Vec<AclGroup>,
    /// Group-class ceiling, required when any named entry exists.
    mask: Option<AclPermissions>,
    /// Class selected only when neither user nor group membership matches.
    other: AclPermissions,
}

impl PosixAcl {
    /// Selects the base permissions when an inode has no stored access ACL.
    pub const fn from_mode(mode: Ext4Permissions) -> Self {
        let bits = mode.as_u16();
        Self {
            owner: AclPermissions((bits >> 6) & 7),
            group: AclPermissions((bits >> 3) & 7),
            other: AclPermissions(bits & 7),
            mask: None,
            users: Vec::new(),
            groups: Vec::new(),
        }
    }
    /// Builds a policy from unmasked entries ordered by ID within their respective domains.
    /// # Errors
    /// Rejects duplicate or unordered IDs, or named entries without a group-class mask.
    pub fn from_entries(
        owner: AclPermissions,
        users: Vec<AclUser>,
        group: AclPermissions,
        groups: Vec<AclGroup>,
        mask: Option<AclPermissions>,
        other: AclPermissions,
    ) -> Result<Self> {
        if (mask.is_none() && (!users.is_empty() || !groups.is_empty()))
            || !users.is_sorted_by(|a, b| a.uid.as_u32() < b.uid.as_u32())
            || !groups.is_sorted_by(|a, b| a.gid.as_u32() < b.gid.as_u32())
        {
            return Err(Error::InvalidAcl);
        }
        Ok(Self {
            owner,
            users,
            group,
            groups,
            mask,
            other,
        })
    }

    /// Parses an ext4 version-one ACL payload, including reduced base-entry widths.
    /// # Errors
    /// Maps malformed ACLs to `InvalidAcl`, including truncated fields, invalid permissions,
    /// out-of-order or repeated identities and a missing required mask. Allocation failure
    /// while retaining named users or groups remains `OutOfMemory`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let parse = || -> Result<Self> {
            if le_u32(bytes, DiskOffset::new(0))? != 1 {
                return Err(Error::InvalidAcl);
            }
            let mut cursor = AclCursor { bytes, offset: 4 };
            let owner = cursor.permissions(1)?;
            let mut users: Vec<AclUser> = Vec::new();
            while cursor.tag()? == Some(2) {
                let permissions = cursor.permissions(2)?;
                let uid = Ext4Uid::from_u32(cursor.identity()?);
                users.try_push(AclUser { uid, permissions })?;
            }
            let group = cursor.permissions(4)?;
            let mut groups: Vec<AclGroup> = Vec::new();
            while cursor.tag()? == Some(8) {
                let permissions = cursor.permissions(8)?;
                let gid = Ext4Gid::from_u32(cursor.identity()?);
                groups.try_push(AclGroup { gid, permissions })?;
            }
            let mask = if cursor.tag()? == Some(16) {
                Some(cursor.permissions(16)?)
            } else {
                None
            };
            let other = cursor.permissions(32)?;
            if cursor.offset != bytes.len() {
                return Err(Error::InvalidAcl);
            }
            Self::from_entries(owner, users, group, groups, mask, other)
        };
        parse().map_err(|error| match error {
            Error::OutOfMemory => error,
            _ => Error::InvalidAcl,
        })
    }

    /// Returns the owner permissions.
    pub const fn owner(&self) -> AclPermissions {
        self.owner
    }
    /// Returns unmasked owning-group permissions.
    pub const fn group(&self) -> AclPermissions {
        self.group
    }
    /// Returns permissions for unmatched subjects.
    pub const fn other(&self) -> AclPermissions {
        self.other
    }
    /// Returns the group-class ceiling, when present.
    pub const fn mask(&self) -> Option<AclPermissions> {
        self.mask
    }
    /// Returns sorted named users.
    pub fn users(&self) -> &[AclUser] {
        &self.users
    }
    /// Returns sorted named groups.
    pub fn groups(&self) -> &[AclGroup] {
        &self.groups
    }

    /// Copies an ACL without hiding allocation failure.
    /// # Errors
    /// Returns out-of-memory before exposing a partial copy.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            owner: self.owner,
            users: memory::copied_slice(&self.users)?,
            group: self.group,
            groups: memory::copied_slice(&self.groups)?,
            mask: self.mask,
            other: self.other,
        })
    }

    /// Derives inode rwx bits while retaining its independent special bits.
    /// # Errors
    /// Returns an invalid inode permission encoding.
    pub fn mode(&self, mode: Ext4Permissions) -> Result<Ext4Permissions> {
        Ext4Permissions::new(
            (mode.as_u16() & !0o777)
                | (self.owner.0 << 6)
                | (self.mask.unwrap_or(self.group).0 << 3)
                | self.other.0,
        )
    }

    /// Applies chmod to the owner, group class and other; named entries remain masked.
    pub(crate) fn chmod(&mut self, mode: Ext4Permissions) {
        let bits = mode.as_u16();
        self.owner = AclPermissions((bits >> 6) & 7);
        if let Some(mask) = &mut self.mask {
            *mask = AclPermissions((bits >> 3) & 7);
        } else {
            self.group = AclPermissions((bits >> 3) & 7);
        }
        self.other = AclPermissions(bits & 7);
    }

    /// Restricts inherited base classes by the requested creation mode.
    fn restrict(&mut self, mode: Ext4Permissions) {
        let bits = mode.as_u16();
        self.owner.0 &= (bits >> 6) & 7;
        if let Some(mask) = &mut self.mask {
            mask.0 &= (bits >> 3) & 7;
        } else {
            self.group.0 &= (bits >> 3) & 7;
        }
        self.other.0 &= bits & 7;
    }

    /// Serializes the ext4 reduced-width ACL payload.
    /// # Errors
    /// Returns an error on allocation failure or if the encoded value exceeds the xattr limit.
    pub fn value(&self) -> Result<XattrValue> {
        let mut bytes = Vec::new();
        // Version and three base entries take 16 bytes, plus four for a mask.
        // Reserve only for representable xattrs; keep validation after encoding.
        let fixed = if self.mask.is_some() { 20 } else { 16 };
        if let Some(len) = self
            .users
            .len()
            .checked_add(self.groups.len())
            .and_then(|named| named.checked_mul(8))
            .and_then(|named| named.checked_add(fixed))
            && len <= XattrValue::MAX_BYTES
        {
            bytes
                .try_reserve_exact(len)
                .map_err(|_| Error::OutOfMemory)?;
        }
        bytes.try_extend_from_slice(&1_u32.to_le_bytes())?;
        append_entry(&mut bytes, 1, self.owner, None)?;
        for entry in &self.users {
            append_entry(&mut bytes, 2, entry.permissions, Some(entry.uid.as_u32()))?;
        }
        append_entry(&mut bytes, 4, self.group, None)?;
        for entry in &self.groups {
            append_entry(&mut bytes, 8, entry.permissions, Some(entry.gid.as_u32()))?;
        }
        if let Some(mask) = self.mask {
            append_entry(&mut bytes, 16, mask, None)?;
        }
        append_entry(&mut bytes, 32, self.other, None)?;
        XattrValue::from_owned(bytes)
    }
}

/// Inode owner/mode and access ACL whose permission projections agree.
/// Immutable construction keeps the disk's two representations from becoming independent authorities.
#[derive(Debug, Eq, PartialEq)]
pub struct Ext4Access {
    /// Inode field projection, validated against the optional ACL.
    security: Ext4Security,
    /// Access policy beyond the three inode classes.
    acl: Option<PosixAcl>,
}
impl Ext4Access {
    /// Constructs an inode-class policy when no access ACL exists.
    pub const fn from_mode(security: Ext4Security) -> Self {
        Self {
            security,
            acl: None,
        }
    }
    /// Validates agreement of inode fields and an independently decoded ACL.
    /// # Errors
    /// Returns invalid ACL when its base classes disagree with inode rwx bits.
    pub fn new(security: Ext4Security, acl: Option<PosixAcl>) -> Result<Self> {
        if let Some(acl) = &acl
            && acl.mode(security.permissions())? != security.permissions()
        {
            return Err(Error::InvalidAcl);
        }
        Ok(Self { security, acl })
    }
    /// Returns owner and inode-mode fields.
    pub const fn security(&self) -> Ext4Security {
        self.security
    }
    /// Returns the validated extended access policy, when stored.
    pub const fn acl(&self) -> Option<&PosixAcl> {
        self.acl.as_ref()
    }
    /// Computes the child access policy from the containing directory's default ACL.
    /// A default without a mask is fully expressed by the child's mode bits.
    /// # Errors
    /// Returns an invalid permission representation.
    pub(crate) fn inherit(security: Ext4Security, default: Option<PosixAcl>) -> Result<Self> {
        let Some(mut acl) = default else {
            return Ok(Self::from_mode(security));
        };
        acl.restrict(security.permissions());
        let security = Ext4Security::new(security.owner(), acl.mode(security.permissions())?);
        Self::new(security, acl.mask.is_some().then_some(acl))
    }
}

/// The two ACL xattr roles with distinct inode-kind and inheritance contracts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AclKind {
    /// Current inode access.
    Access,
    /// Child-creation policy, valid only on directories.
    Default,
}
impl AclKind {
    /// Classifies only the two reserved POSIX ACL slots.
    pub(crate) fn of(name: &XattrName) -> Option<Self> {
        if name.namespace() != XattrNamespace::System {
            return None;
        }
        match name.local() {
            super::xattr::POSIX_ACL_ACCESS_NAME => Some(Self::Access),
            super::xattr::POSIX_ACL_DEFAULT_NAME => Some(Self::Default),
            _ => None,
        }
    }
    /// Decodes the matching reserved slot without allocating a lookup name.
    /// # Errors
    /// Returns invalid ACL or allocation failure from its named entries.
    pub(crate) fn read(self, set: &super::xattr::XattrSet) -> Result<Option<PosixAcl>> {
        set.entries()
            .find(|(name, _)| Self::of(name) == Some(self))
            .map(|(_, value)| {
                if Self::is_absent_value(value) {
                    Ok(None)
                } else {
                    PosixAcl::parse(value.bytes()).map(Some)
                }
            })
            .transpose()
            .map(Option::flatten)
    }

    /// A version header without entries denotes the absence of an ACL.
    pub(crate) fn is_absent_value(value: &XattrValue) -> bool {
        value.bytes() == 1_u32.to_le_bytes()
    }

    /// Returns the logical xattr name.
    /// # Errors
    /// Returns name allocation failure.
    pub fn name(self) -> Result<XattrName> {
        XattrName::new(
            XattrNamespace::System,
            match self {
                Self::Access => super::xattr::POSIX_ACL_ACCESS_NAME,
                Self::Default => super::xattr::POSIX_ACL_DEFAULT_NAME,
            },
        )
    }
}

/// Checked cursor for the variable-width external representation.
struct AclCursor<'a> {
    /// Complete ACL value.
    bytes: &'a [u8],
    /// Next byte field.
    offset: usize,
}
impl AclCursor<'_> {
    /// Inspects the next tag without consuming it.
    /// # Errors
    /// Returns truncated-structure for an incomplete tag.
    fn tag(&self) -> Result<Option<u16>> {
        if self.offset == self.bytes.len() {
            Ok(None)
        } else {
            le_u16(self.bytes, DiskOffset::new(self.offset)).map(Some)
        }
    }
    /// Consumes the fixed header of an expected entry.
    /// # Errors
    /// Returns invalid ACL or truncated fields.
    fn permissions(&mut self, tag: u16) -> Result<AclPermissions> {
        if self.tag()? != Some(tag) {
            return Err(Error::InvalidAcl);
        }
        let offset = self.offset.checked_add(2).ok_or(Error::InvalidAcl)?;
        let permissions = AclPermissions::parse(le_u16(self.bytes, DiskOffset::new(offset))?)?;
        self.offset = self.offset.checked_add(4).ok_or(Error::InvalidAcl)?;
        Ok(permissions)
    }
    /// Consumes the identity following a named entry header.
    /// # Errors
    /// Rejects the undefined-identity sentinel and truncated input.
    fn identity(&mut self) -> Result<u32> {
        let identity = le_u32(self.bytes, DiskOffset::new(self.offset))?;
        if identity == u32::MAX {
            return Err(Error::InvalidAcl);
        }
        self.offset = self.offset.checked_add(4).ok_or(Error::InvalidAcl)?;
        Ok(identity)
    }
}

/// Encodes one external entry with an identity only for named subjects.
/// # Errors
/// Returns output allocation failure.
fn append_entry(
    bytes: &mut Vec<u8>,
    tag: u16,
    permissions: AclPermissions,
    identity: Option<u32>,
) -> Result<()> {
    bytes.try_extend_from_slice(&tag.to_le_bytes())?;
    bytes.try_extend_from_slice(&permissions.0.to_le_bytes())?;
    if let Some(identity) = identity {
        bytes.try_extend_from_slice(&identity.to_le_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    fn acl_values_preserve_base_masked_and_named_wire_bytes() -> Result<()> {
        let base = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 32, 0, 1, 0];
        let masked = [1, 0, 0, 0, 1, 0, 7, 0, 4, 0, 5, 0, 16, 0, 4, 0, 32, 0, 1, 0];
        let named = [
            1, 0, 0, 0, 1, 0, 7, 0, 2, 0, 5, 0, 233, 3, 0, 0, 4, 0, 5, 0, 8, 0, 2, 0, 211, 1, 0, 0,
            16, 0, 4, 0, 32, 0, 1, 0,
        ];
        for wire in [base.as_slice(), &masked, &named] {
            let acl = PosixAcl::parse(wire)?;
            let value = acl.value()?;
            assert_eq!(value.bytes(), wire);
            assert_eq!(PosixAcl::parse(value.bytes())?, acl);
        }
        Ok(())
    }

    #[test]
    fn inherited_base_policy_is_only_the_child_mode() -> Result<()> {
        let request = Ext4Security::new(
            crate::Ext4Owner::new(Ext4Uid::from_u32(1), Ext4Gid::from_u32(2)),
            Ext4Permissions::new(0o2755)?,
        );
        let base = [1, 0, 0, 0, 1, 0, 6, 0, 4, 0, 7, 0, 32, 0, 0, 0];
        let child = Ext4Access::inherit(request, Some(PosixAcl::parse(&base)?))?;
        assert_eq!(child.acl(), None);
        assert_eq!(child.security().permissions().as_u16(), 0o2650);
        let masked = [1, 0, 0, 0, 1, 0, 6, 0, 4, 0, 7, 0, 16, 0, 6, 0, 32, 0, 0, 0];
        let child = Ext4Access::inherit(request, Some(PosixAcl::parse(&masked)?))?;
        assert_eq!(child.security().permissions().as_u16(), 0o2640);
        assert_eq!(
            child
                .acl()
                .and_then(PosixAcl::mask)
                .map(AclPermissions::bits),
            Some(4)
        );
        Ok(())
    }

    #[test]
    fn disk_acl_vectors() -> Result<()> {
        let bytes = [
            1, 0, 0, 0, 1, 0, 7, 0, 2, 0, 6, 0, 233, 3, 0, 0, 4, 0, 4, 0, 8, 0, 2, 0, 100, 0, 0, 0,
            16, 0, 6, 0, 32, 0, 0, 0,
        ];
        let acl = PosixAcl::parse(&bytes)?;
        assert_eq!(acl.value()?.bytes(), bytes);
        assert_eq!(
            acl.users().first().ok_or(Error::InvalidAcl)?.uid().as_u32(),
            1001
        );
        assert_eq!(
            acl.groups()
                .first()
                .ok_or(Error::InvalidAcl)?
                .gid()
                .as_u32(),
            100
        );
        for length in 0..bytes.len() {
            assert_eq!(
                PosixAcl::parse(bytes.get(..length).ok_or(Error::InvalidAcl)?),
                Err(Error::InvalidAcl)
            );
        }
        for (offset, value) in [(0, 2), (6, 8), (8, 8), (28, 32)] {
            let mut bad = bytes;
            *bad.get_mut(offset).ok_or(Error::InvalidAcl)? = value;
            assert_eq!(PosixAcl::parse(&bad), Err(Error::InvalidAcl));
        }
        let mut duplicate = bytes[..16].to_vec();
        duplicate.extend_from_slice(&bytes[8..]);
        assert_eq!(PosixAcl::parse(&duplicate), Err(Error::InvalidAcl));
        let mut no_mask = bytes[..28].to_vec();
        no_mask.extend_from_slice(&bytes[32..]);
        assert_eq!(PosixAcl::parse(&no_mask), Err(Error::InvalidAcl));
        Ok(())
    }
}
