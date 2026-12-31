//! Windows descriptor boundary for authoritative ext4 ownership and POSIX access policy.
use super::DriverMutationPass;
use crate::irp::{CapturedRequestorOutput, IrpCompletion, PendingIrpLease};
use crate::kernel::status::{DriverError, DriverResult};
use crate::security_descriptor::{SecurityDescriptorRef, SecuritySelection};
use crate::state::OpenedObject;
use ext4_core::{CommittedReadPass, Ext4Access, NodeId};
use ext4_security::{Components, Descriptor, IdentityMap};

/// The image lifetime ends with the synchronous access check, before any suspension.
#[derive(Debug)]
enum DescriptorImage<'a> {
    /// Extended ACLs and independently captured mappings require private projection.
    Owned(Descriptor),
    /// The mount retains a mode projection for the exact same immutable mapping.
    Pinned(core::cell::Ref<'a, Descriptor>),
}

/// Complete DWORD-aligned native descriptor retained through access checks.
#[derive(Debug)]
pub(crate) struct CreateSecurityDescriptor<'a> {
    /// RTL-built image owns its native alignment and complete initialized storage.
    descriptor: DescriptorImage<'a>,
    /// Validated policy retained for request-specific group-class checks.
    access: Ext4Access,
    /// Immutable identity interpretation pinned by the operation.
    map: &'a IdentityMap,
}
impl<'a> CreateSecurityDescriptor<'a> {
    /// Projects a validated access policy with its pinned identity table.
    /// # Errors
    /// Returns descriptor validation or allocation failure.
    pub(crate) fn from_access(access: Ext4Access, map: &'a IdentityMap) -> DriverResult<Self> {
        let descriptor = Descriptor::encode(&access, map, Components::ALL)?;
        Ok(Self {
            descriptor: DescriptorImage::Owned(descriptor),
            access,
            map,
        })
    }
    /// The target policy is observed anew for every open, including an oplock retry.
    /// Only its self-relative representation may be shared between native checks.
    /// # Errors
    /// Returns projection failures for the selected owner, group and access policy.
    pub(super) fn for_open(
        access: Ext4Access,
        map: &'a IdentityMap,
        descriptors: &'a crate::identity::OpenDescriptors,
    ) -> DriverResult<Self> {
        match descriptors.open_mode(map, &access)? {
            Some(image) => Ok(Self {
                descriptor: DescriptorImage::Pinned(image),
                access,
                map,
            }),
            None => Self::from_access(access, map),
        }
    }

    /// Loads and projects a node using the operation's pinned identity table.
    /// # Errors
    /// Propagates metadata, validation and allocation failures.
    pub(crate) fn for_node(
        read: &mut impl CommittedReadPass,
        node: NodeId,
        map: &'a IdentityMap,
    ) -> DriverResult<Self> {
        Self::from_access(read.load_access(node)?, map)
    }
    /// Borrows the encoded descriptor during one native check.
    #[expect(
        unsafe_code,
        reason = "the shared native descriptor owner establishes layout, alignment and complete storage"
    )]
    pub(crate) fn as_native(&self) -> SecurityDescriptorRef<'_> {
        unsafe {
            // SAFETY: The immutable RTL-built image owns DWORD-aligned storage.
            SecurityDescriptorRef::from_validated_bytes(
                match &self.descriptor {
                    DescriptorImage::Owned(image) => image.bytes(),
                    DescriptorImage::Pinned(image) => image.bytes(),
                },
                &self.access,
                self.map,
            )
        }
    }
}
/// Executes a descriptor query with the table captured at operation admission.
/// # Errors
/// Propagates request, access metadata, descriptor encoding, length and copy failures. A short
/// buffer returns an overflow completion with the required length without copying a prefix.
pub(crate) fn query(
    request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    volume: &crate::state::MountedVolumeAccess<'_>,
    map: &IdentityMap,
) -> DriverResult<IrpCompletion> {
    let request = QuerySecurityRequest::decode(request, volume)?;
    let access = request.node.observe(read)?.access()?;
    let descriptor = Descriptor::encode(
        &access,
        map,
        Components::new(request.selection.required_information())?,
    )?;
    let required = descriptor.bytes().len();
    if let Some(shortfall) = short_output_completion(required, request.output.capacity()) {
        return shortfall;
    }
    request.output.copy_from_owned(descriptor.bytes())?;
    IrpCompletion::from_usize(required)
}

/// Selects the size-probe completion for an output that cannot hold the whole descriptor.
///
/// Nothing is copied, and the warning status carries the required length. Windows converts this
/// to `STATUS_BUFFER_TOO_SMALL` for the caller.
fn short_output_completion(
    required: usize,
    capacity: usize,
) -> Option<DriverResult<IrpCompletion>> {
    (required > capacity).then(|| IrpCompletion::buffer_overflow(required))
}
/// Whether setting a representable descriptor produced metadata requiring commit.
#[derive(Debug)]
pub(crate) enum SetSecurityOutcome {
    /// The selected fields already describe the committed inode; no journal write is needed.
    Unchanged,
    /// The replacement has been staged and requires acceptance before success.
    Staged,
}

/// Selects the representation already captured and checked in the issuing thread.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum SecuritySource {
    /// Windows security descriptor and selection.
    Descriptor,
    /// Buffered inode control with requestor privilege checked before dispatch.
    Posix,
    /// Conditional access or default ACL replacement.
    Acl,
}

/// Stages a representable POSIX security change, or reports unchanged fields without staging.
/// # Errors
/// Propagates request, metadata and staging failures. The selected descriptor fields must map
/// to the supported POSIX projection; arbitrary Windows ACLs cannot be applied.
pub(crate) fn set(
    request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    map: &IdentityMap,
    source: SecuritySource,
    volume: &crate::state::MountedVolumeAccess<'_>,
) -> DriverResult<SetSecurityOutcome> {
    let (node, current, security) = match source {
        SecuritySource::Acl => {
            super::attributes::set_acl(request, mutation, volume)?;
            return Ok(SetSecurityOutcome::Staged);
        }
        SecuritySource::Descriptor => {
            let request = SetSecurityRequest::decode(request)?;
            let current = mutation.load_access(request.node)?;
            let security = Descriptor::decode(
                request.descriptor,
                map,
                Components::new(request.selection.required_information())?,
                &current,
            )?;
            (request.node, current.security(), security)
        }
        SecuritySource::Posix => {
            let mut request = request;
            super::file_system_control::authorize_path_handle(&mut request, volume)?;
            let (node, edit) = request.with_active(|active| {
                let stack = active.current_stack()?;
                let opened = OpenedObject::decode(stack.file_object()?)?;
                opened.require_linked()?;
                let control = stack.file_system_control()?;
                let bytes = active.buffered_input(control.input_buffer_length())?;
                let edit = ext4_security::SecurityEdit::decode(bytes)?;
                opened.require_security_write(&edit)?;
                Ok::<_, DriverError>((opened.node(), edit))
            })?;
            let current = mutation.load_access(node)?.security();
            let security = edit
                .resolve(current, map)?
                .ok_or(ext4_core::Error::ReadConflict)?;
            if matches!(edit, ext4_security::SecurityEdit::Ownership(_)) {
                let target = mutation.node(node)?;
                mutation.chown(target, security.owner())?;
                return Ok(SetSecurityOutcome::Staged);
            }
            if security == current {
                let target = mutation.node(node)?;
                mutation.touch_change_time(target)?;
                return Ok(SetSecurityOutcome::Staged);
            }
            (node, current, security)
        }
    };
    if security == current {
        return Ok(SetSecurityOutcome::Unchanged);
    }
    let node = mutation.node(node)?;
    mutation.set_posix_security(node, security)?;
    Ok(SetSecurityOutcome::Staged)
}
/// A query borrows the queued output and copies the encoded descriptor only if it fits.
struct QuerySecurityRequest<'a> {
    /// Captured destination. Its capacity may be smaller than the encoded descriptor.
    output: &'a mut CapturedRequestorOutput,
    /// Selected security descriptor components.
    selection: SecuritySelection,
    /// ext4 node selected by the opened FILE_OBJECT.
    node: crate::request::OpenedInode<'a>,
}

impl<'a> QuerySecurityRequest<'a> {
    /// Pairs the live opened node with the captured selection and requestor output.
    /// # Errors
    ///
    /// Returns a stack, file-object or open-context error. A queued request without the captured
    /// query-security payload is an invariant violation.
    fn decode(
        mut request: PendingIrpLease<'a>,
        volume: &'a crate::state::MountedVolumeAccess<'_>,
    ) -> Result<Self, DriverError> {
        let node = request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened_file = OpenedObject::decode(file_object)?;
            super::OpenedInode::select(&opened_file, volume)
        })?;
        let (selection, output) = request.query_security_parts()?;
        Ok(Self {
            output,
            selection,
            node,
        })
    }
}

/// A set operation reads the descriptor snapshot retained by the queued request.
struct SetSecurityRequest<'a> {
    /// Selected security descriptor components.
    selection: SecuritySelection,
    /// Immutable bytes borrowed from the capture for the duration of this request lease.
    descriptor: &'a [u8],
    /// ext4 node selected by the opened FILE_OBJECT.
    node: NodeId,
}

impl<'a> SetSecurityRequest<'a> {
    /// Pairs the live opened node with the captured selection and descriptor bytes.
    /// # Errors
    ///
    /// Returns a stack, file-object or open-context error. A queued request without the captured
    /// set-security payload is an invariant violation.
    fn decode(mut request: PendingIrpLease<'a>) -> Result<Self, DriverError> {
        let node = request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened_file = OpenedObject::decode(file_object)?;
            opened_file.require_linked()?;
            Ok::<_, DriverError>(opened_file.node())
        })?;
        let (selection, descriptor) = request.set_security_parts()?;
        Ok(Self {
            selection,
            descriptor,
            node,
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::short_output_completion;
    use crate::irp::IrpCompletion;

    #[test]
    fn short_descriptor_output_reports_overflow_with_required_length() {
        assert_eq!(
            short_output_completion(32, 31),
            Some(IrpCompletion::buffer_overflow(32))
        );
        assert_eq!(
            short_output_completion(32, 0),
            Some(IrpCompletion::buffer_overflow(32))
        );
        assert_eq!(short_output_completion(32, 32), None);
    }
}
