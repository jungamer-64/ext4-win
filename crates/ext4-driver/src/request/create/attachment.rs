//! Prepared FILE_OBJECT attachment and rollback ownership for create claims.

use alloc::boxed::Box;
use core::{ffi::c_void, ptr::NonNull};

use ext4_core::NodeId;

use crate::{
    irp::{
        CreateDeletion, CreateParameters, CreateSynchronizationMode, CreateTransferBuffering,
        ExistingOperationAccess, GrantedAccess, RegularFileWriteAccess, ShareAccess,
    },
    kernel::{name_expression::NameCase, status::DriverResult},
    memory,
    state::{
        DataTransferMode, FileControlBlock, HandleDeletion, KernelDevice, KernelFileObject,
        LinkLease, MountedVolumeAccess, NoIntermediateTransfer, NormalizedNameAccess, OpenedHandle,
        OpenedLocationLease, OpenedNodeMode, OpenedVolumeHandle, PendingFileDeletion,
        UninitializedFileObject, VolumeControlBlock, WriteCommitment, abandon_file_control_block,
    },
};

use super::DriverMutationPass;

/// Per-handle policy decoded from one create/open request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CreateHandlePolicy {
    /// Stream lifetime required by this create, independently of per-handle buffering.
    file_mode: crate::irp::CreateFileMode,
    /// Access explicitly requested for the returned handle.
    granted_access: GrantedAccess,
    /// Virtual access used only to preflight an existing-object operation.
    existing_operation_access: ExistingOperationAccess,
    /// Share mask used for Windows share-access accounting.
    share_access: ShareAccess,
    /// Data transfer buffering policy stored on the opened handle.
    data_transfer_mode: DataTransferMode,
    /// Create-time oplock behavior retained until FCB admission completes.
    oplock_policy: crate::irp::OplockCreatePolicy,
    /// Regular-file write authority retained by the per-handle state.
    regular_file_write_access: RegularFileWriteAccess,
    /// Delete authority and create-time namespace lifecycle retained by the handle.
    deletion: HandleDeletion,
    /// FILE_OBJECT flags projected from create options.
    file_object_flags: CreateFileObjectFlags,
}

impl CreateHandlePolicy {
    /// Projects handle policy fields from decoded create parameters.
    /// # Errors
    ///
    /// Returns an error when requested transfer buffering cannot be satisfied by the mounted device.
    pub(super) fn from_authorized(
        parameters: CreateParameters,
        granted_access: GrantedAccess,
        device: KernelDevice,
    ) -> DriverResult<Self> {
        let file_object_flags = CreateFileObjectFlags::from_parameters(parameters);
        Ok(Self {
            file_mode: parameters.file_mode(),
            granted_access,
            existing_operation_access: granted_access
                .including_for_operation(parameters.existing_operation_required_access()),
            share_access: parameters.share_access(),
            data_transfer_mode: match (parameters.file_mode(), parameters.transfer_buffering()) {
                (
                    crate::irp::CreateFileMode::Ordinary,
                    CreateTransferBuffering::IntermediateAllowed,
                ) => DataTransferMode::Cached,
                (_, CreateTransferBuffering::NoIntermediate)
                | (crate::irp::CreateFileMode::PagingFile, _) => {
                    DataTransferMode::Direct(NoIntermediateTransfer::from_device(device)?)
                }
            },
            oplock_policy: parameters.oplock_policy(),
            regular_file_write_access: granted_access.regular_file_write_access(),
            deletion: HandleDeletion::from_create(
                parameters.deletion(),
                granted_access.delete_access(),
                granted_access.file_attributes_write_access(),
            )?,
            file_object_flags,
        })
    }

    /// Selects the stream lifetime and corresponding native admission protocol.
    pub(super) const fn file_mode(self) -> crate::irp::CreateFileMode {
        self.file_mode
    }

    /// Returns access explicitly requested for the returned handle.
    pub(super) const fn granted_access(self) -> GrantedAccess {
        self.granted_access
    }

    /// Returns virtual access that existing handles must share for this operation.
    pub(super) const fn existing_operation_access(self) -> ExistingOperationAccess {
        self.existing_operation_access
    }

    /// Returns the share access mask.
    pub(super) const fn share_access(self) -> ShareAccess {
        self.share_access
    }

    /// Returns data transfer buffering policy.
    const fn data_transfer_mode(self) -> DataTransferMode {
        self.data_transfer_mode
    }

    /// Returns the oplock admission policy selected by create flags.
    pub(super) const fn oplock_policy(self) -> crate::irp::OplockCreatePolicy {
        self.oplock_policy
    }

    /// Returns create-time namespace deletion requested for this handle.
    pub(super) const fn deletion(self) -> CreateDeletion {
        self.deletion.create_deletion()
    }

    /// Returns the deletion authority and lifecycle stored in the opened handle.
    const fn handle_deletion(self) -> HandleDeletion {
        self.deletion
    }

    /// Returns the regular-file write authority selected by desired access.
    pub(super) const fn regular_file_write_access(self) -> RegularFileWriteAccess {
        self.regular_file_write_access
    }

    /// Returns FILE_OBJECT flags projected from create options.
    pub(super) const fn file_object_flags(self) -> CreateFileObjectFlags {
        self.file_object_flags
    }
}

/// FILE_OBJECT flags selected by create options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CreateFileObjectFlags {
    /// Raw WDK `FILE_OBJECT::Flags` bits.
    raw: wdk_sys::ULONG,
}

impl CreateFileObjectFlags {
    /// Projects FILE_OBJECT flags from decoded create parameters.
    const fn from_parameters(parameters: CreateParameters) -> Self {
        let mut raw = 0;
        if matches!(parameters.name_case(), NameCase::Exact) {
            raw |= wdk_sys::FO_OPENED_CASE_SENSITIVE;
        }
        if matches!(parameters.write_commitment(), WriteCommitment::FlushThrough) {
            raw |= wdk_sys::FO_WRITE_THROUGH;
        }
        if matches!(
            parameters.transfer_buffering(),
            CreateTransferBuffering::NoIntermediate
        ) || matches!(
            parameters.file_mode(),
            crate::irp::CreateFileMode::PagingFile
        ) {
            raw |= wdk_sys::FO_NO_INTERMEDIATE_BUFFERING;
        }
        match parameters.synchronization_mode() {
            CreateSynchronizationMode::Asynchronous => {}
            CreateSynchronizationMode::SynchronousAlert => {
                raw |= wdk_sys::FO_SYNCHRONOUS_IO | wdk_sys::FO_ALERTABLE_IO;
            }
            CreateSynchronizationMode::SynchronousNonAlert => {
                raw |= wdk_sys::FO_SYNCHRONOUS_IO;
            }
        }
        Self { raw }
    }
}

/// Prepared node contexts and rollback authority for their exact FILE_OBJECT.
#[derive(Debug)]
pub(super) struct PreparedNodeAttachment {
    /// Rolls back share access and FCB retention if attachment is abandoned.
    claim: PendingFileControlBlockClaim,
    /// Allocated before acceptance and transferred to FILE_OBJECT as its CCB.
    handle: Box<OpenedHandle>,
    /// Native projection of the admitted handle mode.
    flags: CreateFileObjectFlags,
    /// Exact selected link to mark on publication or arm for paging cleanup.
    pending_deletion: Option<PendingFileDeletion>,
    /// Publishes a last-active-handle allocation-release obligation.
    allocation_reserved: bool,
}

impl PreparedNodeAttachment {
    /// Allocates the handle while the provisional claim still owns rollback.
    /// # Errors
    /// Returns handle allocation failure.
    pub(super) fn prepare(
        claim: PendingFileControlBlockClaim,
        node: NodeId,
        mode: OpenedNodeMode,
        location: OpenedLocationLease,
        policy: CreateHandlePolicy,
        pending_deletion: Option<PendingFileDeletion>,
        allocation_reserved: bool,
    ) -> DriverResult<Self> {
        let handle = prepare_handle(node, mode, location, policy)?;
        Ok(Self {
            claim,
            handle,
            flags: policy.file_object_flags(),
            pending_deletion,
            allocation_reserved,
        })
    }

    /// Borrows the retained stream for native admission while rollback remains armed.
    pub(super) const fn claim(&self) -> &PendingFileControlBlockClaim {
        &self.claim
    }

    /// Supplies the selected link for delete-on-close revalidation after suspension.
    pub(super) const fn pending_deletion(&self) -> Option<&PendingFileDeletion> {
        self.pending_deletion.as_ref()
    }

    /// Keeps the short spellings through which the create reached this node.
    pub(super) fn with_opened_aliases(mut self, aliases: crate::state::OpenedAliases) -> Self {
        self.handle.set_opened_aliases(aliases);
        self
    }

    /// Attaches an admitted open or accepted create without allocating.
    pub(super) fn publish(self, operations: &mut MountedVolumeAccess<'_>) {
        let Self {
            claim,
            handle,
            flags,
            pending_deletion,
            allocation_reserved,
        } = self;
        let pending_deletion = pending_deletion.and_then(|pending| {
            if handle.create_deletion() == CreateDeletion::KernelPagingDeleteOnClose {
                handle.arm_paging_file_cleanup_deletion(pending);
                None
            } else {
                Some(pending)
            }
        });
        let (fcb, file_object) = claim.consume();
        publish_node_stream(file_object, fcb, handle, flags);
        if allocation_reserved {
            publish_create_allocation(fcb);
        }
        if let Some(pending) = pending_deletion {
            operations.set_file_delete_pending(fcb, pending);
        }
    }
}

/// Builds the handle around the link lease that its share admission acquired.
/// # Errors
/// Returns CCB or directory cursor allocation failure; the caller's claim still owns rollback.
fn prepare_handle(
    node: NodeId,
    mode: OpenedNodeMode,
    location: OpenedLocationLease,
    policy: CreateHandlePolicy,
) -> DriverResult<Box<OpenedHandle>> {
    let normalized = NormalizedNameAccess::for_open(&location.location(), policy.granted_access());
    memory::boxed_try_with(|| {
        OpenedHandle::new(
            node,
            mode,
            location,
            policy.handle_deletion(),
            policy.data_transfer_mode(),
            policy.granted_access(),
            normalized,
        )
        .map(|handle| handle.with_retained_share(policy.file_mode()))
    })
}

/// The prepared claim or attached FILE_OBJECT retains this exact stream through publication.
#[expect(
    unsafe_code,
    reason = "create publication consumes a live FCB claim only after acceptance"
)]
fn publish_create_allocation(fcb: NonNull<FileControlBlock>) {
    let fcb = unsafe {
        // SAFETY: The attached FILE_OBJECT retains the claim's FCB at this publication boundary.
        fcb.as_ref()
    };
    fcb.publish_allocation_reservation(true);
}

/// FCB reference and share claim that rolls back unless publication consumes it.
#[derive(Debug)]
pub(super) struct PendingFileControlBlockClaim {
    /// Open FCB reference and share claim.
    fcb: NonNull<FileControlBlock>,
    /// Exact create FILE_OBJECT used for share accounting.
    file_object: KernelFileObject,
    /// Slot whose delete sharing counts this claim, independent of the handle being prepared.
    /// Consumption releases it, which leaves nothing for rollback to remove.
    link: Option<LinkLease>,
}

impl PendingFileControlBlockClaim {
    /// Takes rollback ownership immediately after the ledger admits the FCB/share pair.
    pub(super) const fn new(
        fcb: NonNull<FileControlBlock>,
        file_object: KernelFileObject,
        link: LinkLease,
    ) -> Self {
        Self {
            fcb,
            file_object,
            link: Some(link),
        }
    }

    /// Revalidates raw initialization only while this claim retains the exact FCB witness owner.
    /// # Errors
    /// Rejects stale or mismatched witnesses, unsupported storage and core read failures.
    #[expect(
        unsafe_code,
        reason = "the unpublished share/reference claim pins the FCB through its locked witness observation"
    )]
    pub(super) fn contiguous_storage(
        &self,
        file: ext4_core::FileNodeId,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<ext4_core::ContiguousFileStorage> {
        let retained = unsafe {
            // SAFETY: The claim owns this FCB until consume or Drop; its ledger protects the fact.
            self.fcb.as_ref().paging_storage()
        };
        match retained {
            Some(storage) => Ok(mutation.retained_contiguous_file_storage(file, storage)?),
            None => Ok(mutation.contiguous_file_storage(file)?),
        }
    }

    /// Observes the native acknowledged prefix while this provisional claim retains its FCB.
    #[expect(
        unsafe_code,
        reason = "the unpublished share/reference claim pins its FCB through observation"
    )]
    pub(super) fn paging_file_length(&self) -> u64 {
        unsafe {
            // SAFETY: This claim owns the FCB reference until consume or Drop.
            self.fcb.as_ref().paging_file_length()
        }
    }

    /// Returns the exact FCB retained by this provisional share claim.
    pub(super) const fn file_control_block(&self) -> NonNull<FileControlBlock> {
        self.fcb
    }

    /// Returns the exact FILE_OBJECT used for share accounting and later attachment.
    pub(super) const fn file_object(&self) -> KernelFileObject {
        self.file_object
    }

    /// Disarms rollback and returns the exact attachment values.
    fn consume(mut self) -> (NonNull<FileControlBlock>, KernelFileObject) {
        drop(self.link.take());
        (self.fcb, self.file_object)
    }
}

impl Drop for PendingFileControlBlockClaim {
    fn drop(&mut self) {
        if let Some(link) = self.link.take() {
            abandon_file_control_block(self.fcb, self.file_object, &link);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the pending claim is reactor-owned while its IRP and mounted VCB retain raw identities"
)]
// SAFETY: The top-level create IRP pins the FILE_OBJECT, and the mounted VCB pins the FCB ledger;
// only the reactor thread consumes or drops this claim.
unsafe impl Send for PendingFileControlBlockClaim {}

/// Publishes prepared node contexts through the stable FILE_OBJECT captured before acceptance.
#[expect(
    unsafe_code,
    reason = "successful create exclusively publishes one advanced header and prepared CCB"
)]
fn publish_node_stream(
    file_object: KernelFileObject,
    fcb: NonNull<FileControlBlock>,
    handle: Box<OpenedHandle>,
    file_object_flags: CreateFileObjectFlags,
) {
    let fcb = unsafe {
        // SAFETY: The ledger-owned FCB is retained by the open claim being published.
        fcb.as_ref()
    };
    let retained_share = handle.retained_share();
    let sections = fcb.stream_section_objects().unwrap_or_else(|_| {
        crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption().bugcheck()
    });
    unsafe {
        // SAFETY: Successful create transfers the prepared stream and CCB at its sole attachment
        // transition; the open claim retains their storage until terminal close.
        file_object.publish_stream_contexts(
            fcb.stream_header().as_ptr(),
            Box::into_raw(handle).cast::<c_void>(),
            sections.as_ptr(),
            file_object_flags.raw,
        );
    }
    fcb.publish_share_attachment(retained_share);
}

/// Publishes the mounted volume's header-based stream and one per-handle CCB.
#[expect(
    unsafe_code,
    reason = "successful volume create exclusively publishes one advanced header and prepared CCB"
)]
pub(super) fn publish_volume_stream(
    file_object: UninitializedFileObject<'_>,
    volume: NonNull<VolumeControlBlock>,
    handle: Box<OpenedVolumeHandle>,
    file_object_flags: CreateFileObjectFlags,
) {
    let volume = unsafe {
        // SAFETY: The mounted VCB retains this stable pointer through the direct volume open.
        volume.as_ref()
    };
    let sections = volume.stream_section_objects().unwrap_or_else(|_| {
        crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption().bugcheck()
    });
    unsafe {
        // SAFETY: This sole successful volume create transfers the prepared CCB to FILE_OBJECT;
        // the open retains its mounted header and section storage through close.
        file_object.kernel_file_object().publish_stream_contexts(
            volume.stream_header().as_ptr(),
            Box::into_raw(handle).cast::<c_void>(),
            sections.as_ptr(),
            file_object_flags.raw | wdk_sys::FO_VOLUME_OPEN,
        );
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    use crate::irp::ReceivedIrp;

    const TEST_FILE_OPEN_DISPOSITION_OPTIONS: wdk_sys::ULONG = 1 << 24;

    /// Decodes create parameters through the dispatch boundary.
    /// # Errors
    ///
    /// Returns an error when the fixed test stack cannot be decoded as a create/open request.
    #[expect(
        unsafe_code,
        reason = "the live stack fixtures satisfy ReceivedIrp's raw dispatch-pair contract"
    )]
    fn decoded_create_parameters(
        options: wdk_sys::ULONG,
        desired_access: wdk_sys::ACCESS_MASK,
    ) -> DriverResult<CreateParameters> {
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: NonNull::<wdk_sys::FILE_OBJECT>::dangling().as_ptr(),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let mut irp = wdk_sys::IRP::default();
        let mut security_context = wdk_sys::IO_SECURITY_CONTEXT {
            DesiredAccess: desired_access,
            ..wdk_sys::IO_SECURITY_CONTEXT::default()
        };
        stack.Parameters.Create = wdk_sys::_IO_STACK_LOCATION__bindgen_ty_1__bindgen_ty_1 {
            SecurityContext: core::ptr::addr_of_mut!(security_context),
            Options: TEST_FILE_OPEN_DISPOSITION_OPTIONS | options,
            FileAttributes: 0,
            ShareAccess: 0,
            EaLength: 0,
            ..Default::default()
        };
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::addr_of_mut!(stack);

        let mut received = unsafe {
            // SAFETY: Both stack-local fixtures remain live through the active decode operation.
            ReceivedIrp::decode(
                core::ptr::addr_of_mut!(device),
                core::ptr::addr_of_mut!(irp),
            )?
        };
        received.with_active(|active| Ok(active.current_stack()?.create()?.parameters()))
    }

    #[test]
    fn create_file_object_flags_project_write_transfer_and_synchronization_modes() {
        let parameters = decoded_create_parameters(
            wdk_sys::FILE_WRITE_THROUGH
                | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING
                | wdk_sys::FILE_SYNCHRONOUS_IO_ALERT,
            wdk_sys::FILE_READ_DATA | wdk_sys::SYNCHRONIZE,
        );
        assert!(parameters.is_ok());
        if let Ok(parameters) = parameters {
            let flags = CreateFileObjectFlags::from_parameters(parameters);

            assert_eq!(
                flags.raw,
                wdk_sys::FO_WRITE_THROUGH
                    | wdk_sys::FO_NO_INTERMEDIATE_BUFFERING
                    | wdk_sys::FO_SYNCHRONOUS_IO
                    | wdk_sys::FO_ALERTABLE_IO
            );
        }
    }

    #[test]
    fn create_file_object_flags_project_nonalert_synchronous_io() {
        let parameters =
            decoded_create_parameters(wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT, wdk_sys::SYNCHRONIZE);
        assert!(parameters.is_ok());
        if let Ok(parameters) = parameters {
            let flags = CreateFileObjectFlags::from_parameters(parameters);

            assert_eq!(flags.raw, wdk_sys::FO_SYNCHRONOUS_IO);
        }
    }
}
