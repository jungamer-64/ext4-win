//! Windows descriptor boundary for authoritative ext4 ownership and POSIX access policy.
use super::DriverMutationPass;
use crate::access_authority::{AccessAuthority, AccessSnapshot};
use crate::irp::{CapturedRequestorOutput, IrpCompletion, PendingIrpLease};
use crate::kernel::status::{DriverError, DriverResult};
use crate::security_descriptor::{
    OwnerAssignment, SecurityDescriptorRef, SecuritySelection, SetSecurityInput,
};
use crate::state::OpenedObject;
use ext4_core::{CommittedReadPass, DirectoryNodeId, Ext4Access, NodeId};
use ext4_security::{Components, Descriptor, IdentityMap, NtDescriptor};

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
    /// Image together with the authority that gives it meaning.
    source: DescriptorSource<'a>,
}

/// Owned descriptor of one access authority.
#[derive(Debug)]
enum DescriptorSource<'a> {
    /// Projection of inode ownership, mode and POSIX ACL.
    Posix {
        /// RTL-built image owns its native alignment and complete initialized storage.
        image: DescriptorImage<'a>,
        /// Validated policy retained for request-specific group-class checks.
        access: Ext4Access,
        /// Immutable identity interpretation pinned by the operation.
        map: &'a IdentityMap,
    },
    /// Stored or inherited Windows descriptor.
    Nt(NtDescriptor),
}

impl<'a> CreateSecurityDescriptor<'a> {
    /// Projects a validated access policy with its pinned identity table.
    /// # Errors
    /// Returns descriptor validation or allocation failure.
    pub(crate) fn from_access(access: Ext4Access, map: &'a IdentityMap) -> DriverResult<Self> {
        let image = DescriptorImage::Owned(Descriptor::encode(&access, map, Components::ALL)?);
        Ok(Self {
            source: DescriptorSource::Posix { image, access, map },
        })
    }

    /// Takes the complete Windows policy of one inode.
    pub(crate) const fn from_nt(descriptor: NtDescriptor) -> Self {
        Self {
            source: DescriptorSource::Nt(descriptor),
        }
    }

    /// The target policy is observed anew for every open, including an oplock retry.
    /// Only a mode projection's self-relative representation may be shared between native checks.
    /// # Errors
    /// Returns projection or resolution failures for the observed inode.
    pub(super) fn for_open(
        read: &mut impl CommittedReadPass,
        observed: &ext4_core::NodeObservation,
        parent: Option<DirectoryNodeId>,
        authority: AccessAuthority<'a>,
        descriptors: &'a crate::identity::OpenDescriptors,
    ) -> DriverResult<Self> {
        if let AccessAuthority::Posix(map) = authority {
            let access = observed.access()?;
            if let Some(image) = descriptors.open_mode(map, &access)? {
                return Ok(Self {
                    source: DescriptorSource::Posix {
                        image: DescriptorImage::Pinned(image),
                        access,
                        map,
                    },
                });
            }
        }
        Self::for_observed(read, observed, parent, authority)
    }

    /// Resolves the policy of an inode that the caller already observed in this pass.
    /// # Errors
    /// Propagates projection, resolution and allocation failures.
    pub(crate) fn for_observed(
        read: &mut impl CommittedReadPass,
        observed: &ext4_core::NodeObservation,
        parent: Option<DirectoryNodeId>,
        authority: AccessAuthority<'a>,
    ) -> DriverResult<Self> {
        match authority {
            AccessAuthority::Posix(map) => Self::from_access(observed.access()?, map),
            AccessAuthority::Nt(volume) => {
                volume.resolve(read, observed, parent).map(Self::from_nt)
            }
        }
    }

    /// Loads and resolves a file reached through `parent`, or a directory.
    /// # Errors
    /// Propagates metadata, validation and allocation failures.
    pub(crate) fn for_node(
        read: &mut impl CommittedReadPass,
        node: NodeId,
        parent: Option<DirectoryNodeId>,
        authority: AccessAuthority<'a>,
    ) -> DriverResult<Self> {
        let observed = read.observe_node(node)?;
        Self::for_observed(read, &observed, parent, authority)
    }

    /// Loads and resolves a directory, whose own parent entry locates inherited policy.
    /// # Errors
    /// Propagates metadata, validation and allocation failures.
    pub(crate) fn for_directory(
        read: &mut impl CommittedReadPass,
        directory: DirectoryNodeId,
        authority: AccessAuthority<'a>,
    ) -> DriverResult<Self> {
        Self::for_node(read, NodeId::Directory(directory), None, authority)
    }

    /// Returns the Windows policy when that model is selected.
    pub(super) const fn nt(&self) -> Option<&NtDescriptor> {
        match &self.source {
            DescriptorSource::Nt(descriptor) => Some(descriptor),
            DescriptorSource::Posix { .. } => None,
        }
    }

    /// Borrows the encoded descriptor during one native check.
    #[expect(
        unsafe_code,
        reason = "the shared native descriptor owner establishes layout, alignment and complete storage"
    )]
    pub(crate) fn as_native(&self) -> SecurityDescriptorRef<'_> {
        match &self.source {
            DescriptorSource::Posix { image, access, map } => unsafe {
                // SAFETY: The immutable RTL-built image owns DWORD-aligned storage.
                SecurityDescriptorRef::from_validated_bytes(
                    match image {
                        DescriptorImage::Owned(image) => image.bytes(),
                        DescriptorImage::Pinned(image) => image.bytes(),
                    },
                    access,
                    map,
                )
            },
            DescriptorSource::Nt(descriptor) => SecurityDescriptorRef::from_nt(descriptor),
        }
    }
}

/// Directory through which an open handle reached its inode, while that link still exists.
pub(crate) fn opened_parent(opened: &OpenedObject<'_>) -> Option<DirectoryNodeId> {
    match &*opened.location() {
        crate::state::OpenedLocation::DirectoryEntry { parent, .. } if !opened.delete_pending() => {
            Some(*parent)
        }
        _ => None,
    }
}

/// Executes a descriptor query with the authority captured at operation admission.
/// # Errors
/// Propagates request, access metadata, descriptor resolution, length and copy failures. A short
/// buffer returns an overflow completion with the required length without copying a prefix.
pub(crate) fn query(
    request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    volume: &crate::state::MountedVolumeAccess<'_>,
    authority: AccessAuthority<'_>,
) -> DriverResult<IrpCompletion> {
    let request = QuerySecurityRequest::decode(request, volume)?;
    let observed = request.node.observe(read)?;
    match authority {
        AccessAuthority::Posix(map) => {
            let components = request.selection.posix_components()?;
            let descriptor = Descriptor::encode(&observed.access()?, map, components)?;
            copy_descriptor(descriptor.bytes(), request.output)
        }
        AccessAuthority::Nt(volume) => {
            let descriptor = volume.resolve(read, &observed, request.parent)?;
            let selected =
                crate::kernel::security_object::select(&descriptor, request.selection.queried())?;
            copy_descriptor(selected.as_slice(), request.output)
        }
    }
}

/// Publishes the complete selected descriptor or the length that it needs.
/// # Errors
/// Propagates length conversion and captured-output copy failures.
fn copy_descriptor(
    bytes: &[u8],
    output: &mut CapturedRequestorOutput,
) -> DriverResult<IrpCompletion> {
    if let Some(shortfall) = short_output_completion(bytes.len(), output.capacity()) {
        return shortfall;
    }
    output.copy_from_owned(bytes)?;
    IrpCompletion::from_usize(bytes.len())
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

/// Stages a security change, or reports unchanged fields without staging.
/// # Errors
/// Propagates request, metadata and staging failures. Under the Linux model the selected
/// descriptor fields must map to the supported projection of owner, group and mode.
pub(crate) fn set(
    request: PendingIrpLease<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    access: &AccessSnapshot,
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
            let map = match access.authority() {
                AccessAuthority::Posix(map) => map,
                AccessAuthority::Nt(volume) => return modify(&request, mutation, volume),
            };
            let components = request.input.selection.posix_components()?;
            let current = mutation.load_access(request.node)?;
            let security = Descriptor::decode(request.input.descriptor, map, components, &current)?;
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
                .resolve(current, access.map())?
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

/// Composes the captured modification with the effective descriptor and stores the result. The
/// inode's own ownership and mode belong to Linux and keep their values.
/// # Errors
/// Rejects an owner that the requestor cannot assign and components outside owner, group and
/// both lists. Propagates resolution, composition and attribute staging failures.
fn modify(
    request: &SetSecurityRequest<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    volume: &crate::access_authority::VolumeSecurity,
) -> DriverResult<SetSecurityOutcome> {
    let information = request.input.selection.modified()?;
    if request.input.owner == OwnerAssignment::Refused {
        return Err(DriverError::SecurityCheckFailed(
            wdk_sys::STATUS_INVALID_OWNER,
        ));
    }
    let observed = mutation.observe_node(request.node)?;
    let current = volume.resolve(mutation, &observed, request.parent)?;
    let modified =
        crate::kernel::security_object::modify(&current, information, request.input.descriptor)?;
    // An inherited policy that the request confirms must still become this inode's own.
    if crate::access_authority::is_stored(&observed) && modified.bytes() == current.bytes() {
        return Ok(SetSecurityOutcome::Unchanged);
    }
    crate::access_authority::store(&modified, mutation, request.node)?;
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
    /// Directory through which the handle reached the node.
    parent: Option<DirectoryNodeId>,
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
        let (node, parent) = request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened_file = OpenedObject::decode(file_object)?;
            Ok::<_, DriverError>((
                super::OpenedInode::select(&opened_file, volume)?,
                opened_parent(&opened_file),
            ))
        })?;
        let (selection, output) = request.query_security_parts()?;
        Ok(Self {
            output,
            selection,
            node,
            parent,
        })
    }
}

/// A set operation reads the descriptor snapshot retained by the queued request.
struct SetSecurityRequest<'a> {
    /// Immutable capture borrowed for the duration of this request lease.
    input: SetSecurityInput<'a>,
    /// ext4 node selected by the opened FILE_OBJECT.
    node: NodeId,
    /// Directory through which the handle reached the node.
    parent: Option<DirectoryNodeId>,
}

impl<'a> SetSecurityRequest<'a> {
    /// Pairs the live opened node with the captured selection and descriptor bytes.
    /// # Errors
    ///
    /// Returns a stack, file-object or open-context error. A queued request without the captured
    /// set-security payload is an invariant violation.
    fn decode(mut request: PendingIrpLease<'a>) -> Result<Self, DriverError> {
        let (node, parent) = request.with_active(|active| {
            let file_object = active.current_stack()?.file_object()?;
            let opened_file = OpenedObject::decode(file_object)?;
            opened_file.require_linked()?;
            Ok::<_, DriverError>((opened_file.node(), opened_parent(&opened_file)))
        })?;
        Ok(Self {
            input: request.set_security_parts()?,
            node,
            parent,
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
