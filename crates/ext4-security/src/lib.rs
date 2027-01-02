//! Portable Windows identity/access policy with native Windows descriptor construction.
//!
//! Inode ownership and validated POSIX access policies remain authoritative. Identity tables only interpret those facts at
//! the Windows boundary. A table belongs to one filesystem UUID and one publication generation.
#![no_std]
#![feature(vec_push_within_capacity)]
#![deny(unsafe_code)]

extern crate alloc;

mod control;
mod creation;
mod descriptor;
mod edit;
mod identity;
#[cfg(windows)]
mod nt;
pub use edit::{
    Ownership, Principal, PrincipalQuery, QuotaPrincipal, RESOLVE_PRINCIPAL_FSCTL,
    SET_POSIX_SECURITY_FSCTL, SecurityEdit,
};
mod rights;
pub use control::{
    CONTROL_REPLY_BYTES, MappingReply, MappingState, PublicationOutcome, Replacement,
};
pub use creation::{ChildKind, child_security};
#[cfg(windows)]
pub use descriptor::Descriptor;
pub use descriptor::{Components, MAX_DESCRIPTOR_BYTES, required_permissions};
pub use identity::{
    GroupMapping, IdentityMap, MappingSnapshot, Sid, UserMapping, parse_uuid, uuid_text,
};
#[cfg(windows)]
pub use nt::{NtDescriptor, VolumeTemplate, uninherited_access};
pub use rights::{
    AccessDecision, BASE_RIGHTS, CONTROLLED_RIGHTS, EXECUTE_RIGHTS, MAXIMUM_ALLOWED,
    MAXIMUM_CANDIDATES, READ_RIGHTS, WRITE_RIGHTS, evaluate_access, mode_rights, rights_mode,
};

/// Maximum complete identity record accepted by the control and persistent boundaries.
pub const MAX_MAPPING_BYTES: usize = 65_536;
/// Buffered administrator control query; requires a readable control-device handle.
pub const QUERY_IDENTITY_IOCTL: u32 = 0x0008_6004;
/// Buffered administrator table replacement; requires a writable control-device handle.
pub const REPLACE_IDENTITY_IOCTL: u32 = 0x0008_a008;
/// Buffered mounted-volume query returning the core-validated filesystem UUID.
pub const QUERY_VOLUME_IDENTITY_FSCTL: u32 = 0x0009_2410;

/// Machine-readable failure of the portable identity and descriptor boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid encoding, unsupported version, invalid SID or invalid component selection.
    InvalidEncoding,
    /// A SID or numeric identity is repeated within one identity domain.
    DuplicateIdentity,
    /// Logical record size exceeds the control boundary's explicit byte budget.
    RecordTooLarge,
    /// Physical memory could not be reserved.
    AllocationFailed,
    /// The descriptor cannot represent the inode owner/mode contract.
    UnrepresentableDescriptor,
    /// An effective user or primary group has no configured numeric identity.
    UnmappedIdentity,
    /// Windows RTL rejected native descriptor construction with this exact NTSTATUS.
    NativeFailure(i32),
}

/// Fallibly reserves additional storage without hiding allocation failure.
/// # Errors
/// Returns `AllocationFailed` if the vector cannot reserve `count` additional elements.
pub(crate) fn reserve<T>(values: &mut alloc::vec::Vec<T>, count: usize) -> Result<(), Error> {
    values
        .try_reserve(count)
        .map_err(|_| Error::AllocationFailed)
}

/// Writes an encoded field within storage already reserved by the owning encoder.
/// No field append may introduce an implicit allocation or allocator abort.
/// # Errors
/// Returns record-too-large if the prepared storage cannot contain the field.
pub(crate) fn append_reserved(bytes: &mut alloc::vec::Vec<u8>, field: &[u8]) -> Result<(), Error> {
    for byte in field {
        bytes
            .push_within_capacity(*byte)
            .map_err(|_| Error::RecordTooLarge)?;
    }
    Ok(())
}

/// Reads one checked little-endian scalar from boundary bytes.
/// # Errors
/// Returns `InvalidEncoding` if the four-byte range overflows or extends past `bytes`.
pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let end = offset.checked_add(4).ok_or(Error::InvalidEncoding)?;
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..end)
            .ok_or(Error::InvalidEncoding)?
            .try_into()
            .map_err(|_| Error::InvalidEncoding)?,
    ))
}
