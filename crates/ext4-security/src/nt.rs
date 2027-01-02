//! Windows descriptors stored with an inode, and the defaults of inodes without one.
//!
//! A stored descriptor is the whole access policy of its inode. The inode owner, mode and POSIX
//! ACL neither constrain nor extend it. Inheritance itself belongs to the native security
//! runtime; this module owns the persistent value and the descriptors that start a chain.
use crate::descriptor::AceKind;
use crate::descriptor::native::{NativeAcl, NativeImage};
use crate::{Components, Error, MAX_DESCRIPTOR_BYTES, Sid};
use alloc::vec::Vec;

/// Persistent value layout preceding the self-relative descriptor.
const VALUE_VERSION: [u8; 4] = 1_u32.to_le_bytes();
/// `SE_DACL_PROTECTED`: a parent's inheritable entries stop here.
const DACL_PROTECTED: u16 = 0x1000;
/// `SE_DACL_AUTO_INHERITED`: children record which entries came from their directory.
const DACL_AUTO_INHERITED: u16 = 0x0400;
/// Object and container inheritance.
const INHERIT: u8 = 0x3;
/// The entry applies to children only.
const INHERIT_ONLY: u8 = 0x8;
/// `FILE_ALL_ACCESS`.
const FULL: u32 = 0x001F_01FF;
/// Read, write, execute and delete, without child deletion or security changes.
const MODIFY: u32 = 0x0013_01BF;
/// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`.
const READ_EXECUTE: u32 = 0x0012_00A9;
/// `FILE_ADD_SUBDIRECTORY`.
const ADD_DIRECTORY: u32 = 0x4;

/// `BUILTIN\Administrators`.
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
/// `NT AUTHORITY\SYSTEM`.
const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// `BUILTIN\Users`.
const USERS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
/// `NT AUTHORITY\Authenticated Users`.
const AUTHENTICATED: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];

/// Inheritance flags, access mask and SID bytes of one allow entry.
type Grant = (u8, u32, &'static [u8]);

/// Constant image with the DWORD alignment that the native runtime requires.
#[repr(C, align(4))]
struct AlignedImage([u8; 72]);

/// Self-relative descriptor with an access list alone. `SE_DACL_DEFAULTED` lets entries
/// inherited from a parent take its place.
static UNINHERITED_ACCESS: AlignedImage = AlignedImage([
    // Header: revision, SE_SELF_RELATIVE | SE_DACL_DEFAULTED | SE_DACL_PRESENT, list offset.
    1, 0, 0x0C, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
    // List: revision, size, two entries.
    2, 0, 52, 0, 2, 0, 0, 0, // Administrators receive full control, and so do children.
    0, INHERIT, 24, 0, 0xFF, 0x01, 0x1F, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0,
    // The system receives the same.
    0, INHERIT, 20, 0, 0xFF, 0x01, 0x1F, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
]);

/// Access of an inode whose directory passes no entries on: administrators and the system
/// alone. The security runtime would otherwise consult the calling token's default list, which
/// has no relation to this volume. The aligned descriptor names no owner.
#[must_use]
pub fn uninherited_access() -> &'static [u8] {
    &UNINHERITED_ACCESS.0
}

/// Initial policy of a volume whose root carries no stored descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeTemplate {
    /// Ordinary users may change everything below the root, as on a formatted data volume.
    Data,
    /// The volume holds a Linux installation. Ordinary users may only add directories to the
    /// root, and never receive more than Linux grants to every user below it.
    LinuxSystem,
}

/// Owned self-relative descriptor with an owner, a group and DWORD alignment.
#[derive(Debug)]
pub struct NtDescriptor {
    /// Image accepted by the native validator, or built by it.
    image: NativeImage,
}

impl NtDescriptor {
    /// Copies and validates a complete self-relative descriptor.
    /// # Errors
    /// Rejects oversized or malformed images and descriptors without an owner or group.
    /// Reports allocation failure.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::RecordTooLarge);
        }
        let image = NativeImage::copy(bytes)?;
        if !image.is_valid_descriptor() {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self { image })
    }

    /// Decodes the persistent value of an inode.
    /// # Errors
    /// Rejects an unknown version and every image that `parse` rejects.
    pub fn from_value(value: &[u8]) -> Result<Self, Error> {
        Self::parse(
            value
                .strip_prefix(&VALUE_VERSION)
                .ok_or(Error::InvalidEncoding)?,
        )
    }

    /// Encodes the persistent value of an inode. Equal policies produce equal bytes.
    /// # Errors
    /// Reports allocation failure.
    pub fn to_value(&self) -> Result<Vec<u8>, Error> {
        let mut value = Vec::new();
        let length = VALUE_VERSION
            .len()
            .checked_add(self.bytes().len())
            .ok_or(Error::RecordTooLarge)?;
        crate::reserve(&mut value, length)?;
        crate::append_reserved(&mut value, &VALUE_VERSION)?;
        crate::append_reserved(&mut value, self.bytes())?;
        Ok(value)
    }

    /// Complete immutable self-relative image.
    pub fn bytes(&self) -> &[u8] {
        self.image.bytes()
    }

    /// `SECURITY_DESCRIPTOR_CONTROL` bits.
    pub fn control(&self) -> u16 {
        // Every accepted image starts with a complete fixed header.
        self.bytes()
            .get(2..4)
            .and_then(|bits| bits.try_into().ok())
            .map_or(0, u16::from_le_bytes)
    }

    /// Policy of a volume root without a stored descriptor.
    /// # Errors
    /// Reports allocation or native construction failure.
    pub fn volume_root(template: VolumeTemplate) -> Result<Self, Error> {
        match template {
            VolumeTemplate::Data => Self::build(&[
                (INHERIT, FULL, &ADMINISTRATORS),
                (INHERIT, FULL, &SYSTEM),
                (INHERIT, MODIFY, &AUTHENTICATED),
                (INHERIT, READ_EXECUTE, &USERS),
            ]),
            VolumeTemplate::LinuxSystem => Self::build(&[
                (INHERIT, FULL, &ADMINISTRATORS),
                (INHERIT, FULL, &SYSTEM),
                (INHERIT, READ_EXECUTE, &USERS),
                (INHERIT | INHERIT_ONLY, MODIFY, &AUTHENTICATED),
                (0, ADD_DIRECTORY, &AUTHENTICATED),
            ]),
        }
    }

    /// Policy of a Linux system volume's top-level entry without a stored descriptor. It is
    /// protected, so editing the root does not spread the root's grants into the installation.
    /// # Errors
    /// Reports allocation or native construction failure.
    pub fn system_entry() -> Result<Self, Error> {
        let mut descriptor = Self::build(&[
            (INHERIT, FULL, &ADMINISTRATORS),
            (INHERIT, FULL, &SYSTEM),
            (INHERIT, READ_EXECUTE, &USERS),
        ])?;
        descriptor.image.add_control(DACL_PROTECTED);
        Ok(descriptor)
    }

    /// Policy of an inode whose containing directory cannot be determined.
    /// # Errors
    /// Reports allocation or native construction failure.
    pub fn administrators_only() -> Result<Self, Error> {
        let mut descriptor =
            Self::build(&[(INHERIT, FULL, &ADMINISTRATORS), (INHERIT, FULL, &SYSTEM)])?;
        descriptor.image.add_control(DACL_PROTECTED);
        Ok(descriptor)
    }

    /// Removes every grant that is not limited to administrators, the system, a service, one
    /// account or a group that administrators created, and stops inheritance. Denials remain.
    /// # Errors
    /// Reports a malformed access list or allocation failure.
    pub fn withhold_general_access(self) -> Result<Self, Error> {
        let source = self.bytes();
        let offset =
            usize::try_from(crate::u32_at(source, 16)?).map_err(|_| Error::InvalidEncoding)?;
        if offset == 0 {
            // An absent list grants everything to everyone.
            return Self::administrators_only();
        }
        let (head, list) = source
            .split_at_checked(offset)
            .ok_or(Error::InvalidEncoding)?;
        let mut bytes = Vec::new();
        crate::reserve(&mut bytes, source.len())?;
        crate::append_reserved(&mut bytes, head)?;
        retain_entries(list, &mut bytes, |kind, entry| match access_effect(kind) {
            AccessEffect::Deny | AccessEffect::None => true,
            AccessEffect::Allow => names_individual(entry),
            AccessEffect::OpaqueAllow => false,
        })?;
        let mut image = NativeImage::copy(&bytes)?;
        image.add_control(DACL_PROTECTED);
        Ok(Self { image })
    }

    /// Builds a descriptor owned by the administrators group. It starts automatic inheritance,
    /// so tools can replace the entries that its children received.
    /// # Errors
    /// Reports allocation or native construction failure.
    fn build(grants: &[Grant]) -> Result<Self, Error> {
        let owner = Sid::parse(&ADMINISTRATORS)?;
        let mut length = 8_usize;
        for (_, _, sid) in grants {
            length = length
                .checked_add(8)
                .and_then(|length| length.checked_add(sid.len()))
                .ok_or(Error::RecordTooLarge)?;
        }
        let mut list = NativeAcl::new(length)?;
        for (flags, mask, sid) in grants {
            list.push(AceKind::Allow, *flags, *mask, Sid::parse(sid)?)?;
        }
        let mut image = NativeImage::build(owner, owner, Some(&list), Components::ALL)?;
        image.add_control(DACL_AUTO_INHERITED);
        Ok(Self { image })
    }
}

/// How one access-list entry type takes part in a decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccessEffect {
    /// Grants rights to the SID at a fixed offset.
    Allow,
    /// Grants rights to a principal at a type-dependent position.
    OpaqueAllow,
    /// Refuses rights.
    Deny,
    /// Takes no part in the decision.
    None,
}

/// Classifies a native entry type.
const fn access_effect(kind: u8) -> AccessEffect {
    match kind {
        0 | 9 => AccessEffect::Allow,
        1 | 6 | 10 | 12 => AccessEffect::Deny,
        4 | 5 | 11 => AccessEffect::OpaqueAllow,
        _ => AccessEffect::None,
    }
}

/// Appends the access list at the start of `source` with only the entries selected by `keep`,
/// then the bytes after that list. The list retains its size, as a native list may contain
/// free space after its last entry.
/// # Errors
/// Rejects a list whose header or entries exceed its declared size, or a target without
/// reserved storage for the complete source.
fn retain_entries(
    source: &[u8],
    target: &mut Vec<u8>,
    keep: impl Fn(u8, &[u8]) -> bool,
) -> Result<(), Error> {
    const HEADER: usize = 8;
    let half = |list: &[u8], at: usize| -> Result<usize, Error> {
        let end = at.checked_add(2).ok_or(Error::InvalidEncoding)?;
        Ok(usize::from(u16::from_le_bytes(
            list.get(at..end)
                .ok_or(Error::InvalidEncoding)?
                .try_into()
                .map_err(|_| Error::InvalidEncoding)?,
        )))
    };
    let (list, rest) = source
        .split_at_checked(half(source, 2)?)
        .ok_or(Error::InvalidEncoding)?;
    let mut entries = list.get(HEADER..).ok_or(Error::InvalidEncoding)?;
    let mut kept = 0_u16;
    let mut body = Vec::new();
    crate::reserve(&mut body, entries.len())?;
    let capacity = entries.len();
    for _ in 0..half(list, 4)? {
        let length = half(entries, 2)?;
        if length < HEADER {
            return Err(Error::InvalidEncoding);
        }
        let (entry, following) = entries
            .split_at_checked(length)
            .ok_or(Error::InvalidEncoding)?;
        if keep(*entry.first().ok_or(Error::InvalidEncoding)?, entry) {
            crate::append_reserved(&mut body, entry)?;
            kept = kept.checked_add(1).ok_or(Error::InvalidEncoding)?;
        }
        entries = following;
    }
    while body.len() < capacity {
        crate::append_reserved(&mut body, &[0])?;
    }
    crate::append_reserved(target, list.get(..4).ok_or(Error::InvalidEncoding)?)?;
    crate::append_reserved(target, &kept.to_le_bytes())?;
    crate::append_reserved(target, list.get(6..HEADER).ok_or(Error::InvalidEncoding)?)?;
    crate::append_reserved(target, &body)?;
    crate::append_reserved(target, rest)
}

/// Whether the entry's SID identifies administrators, the system, one service, or a principal
/// that an administrator created. An unrecognized principal counts as general, so the decision
/// can only withhold access.
///
/// Accounts and groups created on a machine or domain have the same SID form, and a volume
/// outlives the machine that could tell them apart. Both therefore keep an explicit grant; only
/// the predefined groups that hold every user lose theirs.
fn names_individual(entry: &[u8]) -> bool {
    /// Relative IDs of the groups holding every user or guest of a machine or domain.
    const DOMAIN_WIDE: [u32; 3] = [513, 514, 515];
    let Some(sid) = entry.get(8..) else {
        return false;
    };
    let (Some(header), Ok(first)) = (sid.get(..8), crate::u32_at(sid, 8)) else {
        return false;
    };
    let Some((&parts, &authority)) = header.get(1).zip(header.get(7)) else {
        return false;
    };
    let last = usize::from(parts)
        .checked_mul(4)
        .and_then(|length| length.checked_add(4))
        .and_then(|offset| crate::u32_at(sid, offset).ok());
    match (authority, first) {
        // Creator placeholders resolve to the owner of one object.
        (3, _) => true,
        (5, 18) => parts == 1,
        (5, 32) => parts == 2 && last == Some(544),
        // Per-service and per-virtual-machine accounts.
        (5, 80 | 83) => parts > 2,
        (5, 21) => parts == 5 && last.is_some_and(|id| !DOMAIN_WIDE.contains(&id)),
        // Accounts and groups of a directory service, indistinguishable in the same way.
        (12, 1) => parts == 5,
        // Unix users; a Unix group can hold every user.
        (22, 1) => parts == 2,
        _ => false,
    }
}
