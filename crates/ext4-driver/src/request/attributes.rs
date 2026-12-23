//! User attributes exclude Windows metadata. Security controls select only the two ACL
//! slots and compare the entire starting observation inside the journal transaction.
use super::DriverMutationPass;
use crate::{
    irp::{ActiveIrp, IrpCompletion, PendingIrpLease},
    kernel::status::{DriverError, DriverResult},
    state::{AttributeAccess as Access, MountedVolumeAccess, OpenedObject},
};
use ext4_control::attributes::{AclSnapshot, LIST_BYTES, UserEdit, public_user_name};
use ext4_core::{
    AclKind, CommittedReadPass, EpochReadPass, NodeId, PosixAcl, XattrName, XattrNamespace,
    XattrSet, XattrValue,
};

/// # Errors
/// Rejects stale links, wrong handle kinds or insufficient component rights.
fn target(active: &ActiveIrp<'_>, access: Access) -> DriverResult<NodeId> {
    let opened = OpenedObject::decode(active.current_stack()?.file_object()?)?;
    opened.require_linked()?;
    opened.require_attribute_access(access)?;
    Ok(opened.node())
}

/// # Errors
/// A short buffer never presents a partial value to the caller.
fn reply(active: &mut ActiveIrp<'_>, bytes: &[u8]) -> DriverResult<IrpCompletion> {
    let length = active
        .current_stack()?
        .file_system_control()?
        .output_buffer_length()
        .prefix(bytes.len())?;
    crate::memory::copy_exact(active.buffered_output(length)?, bytes)?;
    IrpCompletion::from_usize(bytes.len())
}

/// # Errors
/// Rejects protected names, absent values and name lists outside the Linux byte budget.
pub(crate) fn query_user(
    mut request: PendingIrpLease<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    super::file_system_control::authorize_path_handle(&mut request, volume)?;
    request.with_active(|active| {
        let node = target(active, Access::ReadUser)?;
        let control = active.current_stack()?.file_system_control()?;
        let local = active.buffered_input(control.input_buffer_length())?;
        if !local.is_empty() {
            if !public_user_name(local) {
                return Err(DriverError::AccessDenied);
            }
            let name = XattrName::new(XattrNamespace::User, local)?;
            let value = read
                .read_xattr(node, &name)?
                .ok_or(DriverError::NonexistentEaEntry)?;
            return reply(active, value.bytes());
        }
        let attributes = read.read_xattrs(node)?;
        let names = || {
            attributes.entries().filter_map(|(name, _)| {
                (name.namespace() == XattrNamespace::User && public_user_name(name.local()))
                    .then_some(name.local())
            })
        };
        let size = names().try_fold(0usize, |total, name| {
            total
                .checked_add(b"user.\0".len())
                .and_then(|n| n.checked_add(name.len()))
                .filter(|n| *n <= LIST_BYTES)
                .ok_or(DriverError::BufferOverflow)
        })?;
        let bytes = names().flat_map(|name| b"user.".iter().chain(name).copied().chain([0]));
        let out = active.buffered_output(control.output_buffer_length().prefix(size)?)?;
        for (out, byte) in out.iter_mut().zip(bytes) {
            *out = byte;
        }
        IrpCompletion::from_usize(size)
    })
}

/// # Errors
/// Rejects output buffers on writes. Missing names fail removal without publication.
pub(crate) fn set_user(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
) -> DriverResult<()> {
    super::file_system_control::authorize_path_handle(&mut request, volume)?;
    request.with_active(|active| {
        let node = target(active, Access::WriteUser)?;
        let control = active.current_stack()?.file_system_control()?;
        if !control.output_buffer_length().is_empty() {
            return Err(DriverError::InvalidBufferSize);
        }
        let edit = UserEdit::decode(active.buffered_input(control.input_buffer_length())?)?;
        let name = XattrName::new(XattrNamespace::User, edit.local)?;
        let node = mutation.node(node)?;
        match edit.value {
            Some(value) => mutation.set_xattr(node, name, XattrValue::new(value)?)?,
            None => {
                mutation
                    .remove_xattr(node, &name)?
                    .ok_or(DriverError::NonexistentEaEntry)?;
            }
        }
        Ok(())
    })
}

/// # Errors
/// Propagates allocation failure for the canonical ACL names.
fn snapshot(security: ext4_core::Ext4Security, attrs: &XattrSet) -> DriverResult<AclSnapshot<'_>> {
    let slot = |kind: AclKind| -> DriverResult<&[u8]> {
        Ok(attrs.get(&kind.name()?).map_or(&[], XattrValue::bytes))
    };
    Ok(AclSnapshot {
        security,
        access: slot(AclKind::Access)?,
        default_acl: slot(AclKind::Default)?,
    })
}

/// # Errors
/// Validates the observed policy and reply capacity before returning either ACL.
pub(crate) fn query_acl(
    mut request: PendingIrpLease<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
) -> DriverResult<IrpCompletion> {
    super::file_system_control::authorize_path_handle(&mut request, volume)?;
    request.with_active(|active| {
        let node = target(active, Access::ReadAcl)?;
        let control = active.current_stack()?.file_system_control()?;
        if !control.input_buffer_length().is_empty() {
            return Err(DriverError::InvalidBufferSize);
        }
        let observation = read.observe_node(node)?;
        let (metadata, attrs) = observation.parts();
        let record = snapshot(metadata.security(), attrs)?;
        let bytes = record.encode()?;
        let length = bytes.clone().count();
        let output = active.buffered_output(control.output_buffer_length().prefix(length)?)?;
        for (to, from) in output.iter_mut().zip(bytes) {
            *to = from;
        }
        IrpCompletion::from_usize(length)
    })
}

/// Applies the setid rule of mode edits to the permission bits an access ACL would store.
/// The observation it is judged against is compared again inside the mutation.
/// # Errors
/// Rejects malformed snapshots and replacement policies before the request is queued.
pub(crate) fn acl_requires_management(input: &[u8]) -> DriverResult<bool> {
    let (expected, tail) = AclSnapshot::split(input)?;
    let (kind, value) = ext4_control::attributes::acl_replacement(tail)?;
    if kind == AclKind::Default || value == 1_u32.to_le_bytes() {
        return Ok(false);
    }
    let requested = PosixAcl::parse(value)?.mode(expected.security.permissions())?;
    Ok(ext4_security::SecurityEdit::Mode {
        expected: expected.security,
        requested,
    }
    .requires_management())
}

/// # Errors
/// Rejects edits built from a stale owner, mode or ACL. The core validates slot encoding,
/// inode kind and resulting permissions in the same mutation that stores the policy.
pub(crate) fn set_acl(
    mut request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    volume: &MountedVolumeAccess<'_>,
) -> DriverResult<()> {
    super::file_system_control::authorize_path_handle(&mut request, volume)?;
    request.with_active(|active| {
        let node = target(active, Access::WriteAcl)?;
        let control = active.current_stack()?.file_system_control()?;
        if !control.output_buffer_length().is_empty() {
            return Err(DriverError::InvalidBufferSize);
        }
        let (expected, tail) =
            AclSnapshot::split(active.buffered_input(control.input_buffer_length())?)?;
        let (kind, bytes) = ext4_control::attributes::acl_replacement(tail)?;
        {
            let current = mutation.observe_node(node)?;
            let (metadata, attrs) = current.parts();
            if snapshot(metadata.security(), attrs)? != expected {
                return Err(ext4_core::Error::ReadConflict.into());
            }
        }
        let node = mutation.node(node)?;
        mutation.set_xattr(node, kind.name()?, XattrValue::new(bytes)?)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates malformed fixture packets.
    /// # Panics
    /// An access ACL must not enable setid execution that the same mode edit could not.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "each assertion separates a privilege decision from fallible packet decoding"
    )]
    fn access_acl_follows_the_setid_rule_of_mode_edits() -> DriverResult<()> {
        // Owner, group, mode and two empty slots, followed by the edited slot and its value.
        let packet = |mode: u16, slot: u8, owner: u8| {
            let mut bytes = alloc::vec![0_u8; 20];
            for (to, from) in bytes.iter_mut().skip(8).zip(mode.to_le_bytes()) {
                *to = from;
            }
            bytes.push(slot);
            bytes.extend([1, 0, 0, 0, 1, 0, owner, 0, 4, 0, 4, 0, 32, 0, 4, 0]);
            bytes
        };
        assert!(acl_requires_management(&packet(0o4644, 0, 7))?);
        assert!(!acl_requires_management(&packet(0o4744, 0, 7))?);
        assert!(!acl_requires_management(&packet(0o4644, 0, 6))?);
        assert!(!acl_requires_management(&packet(0o644, 0, 7))?);
        assert!(!acl_requires_management(&packet(0o4644, 1, 7))?);
        let mut removal = packet(0o4644, 0, 7);
        removal.truncate(25);
        assert!(!acl_requires_management(&removal)?);
        assert!(acl_requires_management(&[]).is_err());
        Ok(())
    }
}
