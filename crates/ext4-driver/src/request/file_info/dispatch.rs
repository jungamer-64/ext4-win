//! Top-level file-information, notification, lock, and oplock dispatch.

use super::*;

/// Kernel-only scan lifetime control runs without queue admission or a handle lane. A balancing
/// disable must progress even if every ordinary actor slot is waiting for that same scan.
/// # Errors
/// Returns origin, input, file-kind or section-count admission errors before changing state.
pub(crate) fn set_purge_failure_mode(active: &mut ActiveIrp<'_>) -> DriverResult<IrpCompletion> {
    active.require_kernel_requestor()?;
    let current = active.current_stack()?;
    let control = current.file_system_control()?;
    if !control.output_buffer_length().is_empty() {
        return Err(DriverError::InvalidParameter);
    }
    let input = active.buffered_input(control.input_buffer_length().prefix(4)?)?;
    let change = match LittleEndianInput::new(input).read_u32(WireOffset::new(0))? {
        wdk_sys::SET_PURGE_FAILURE_MODE_ENABLED => {
            crate::kernel::section::ScanSectionChange::Enable
        }
        wdk_sys::SET_PURGE_FAILURE_MODE_DISABLED => {
            crate::kernel::section::ScanSectionChange::Disable
        }
        _ => return Err(DriverError::InvalidParameter),
    };
    let opened = OpenedRegularFile::decode(current.file_object()?)?;
    opened.file_control_block().change_scan_section(change)?;
    Ok(IrpCompletion::EMPTY)
}

/// Executes file information queries. `serial` is the volume serial also published by
/// `FileFsVolumeInformation`.
/// # Errors
///
/// Propagates stack, handle, access, metadata lookup and packing failures. A truncated name
/// can instead return a completion with overflow status.
pub(crate) fn query(
    request: PendingIrpLease<'_>,
    read: &mut ext4_core::EpochReadPass<'_, '_, '_>,
    serial: crate::state::VolumeSerialNumber,
    device_information: impl FnOnce() -> wdk_sys::FILE_FS_DEVICE_INFORMATION,
) -> DriverResult<IrpCompletion> {
    query_file_information(request, read, serial, device_information)
}

/// Resolves a set-information request for completion, further checks or staged publication.
/// # Errors
///
/// Propagates decoding, authorization, handle coordination and mutation errors. Oplock checks
/// and waits for handle release are resolutions, not failures.
pub(crate) fn set(
    request: PendingIrpLease<'_>,
    operations: &mut MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    continuation: SetFileContinuation<'_>,
    mapping: &ext4_security::IdentityMap,
) -> DriverResult<SetFileResolution> {
    set_file_information(request, operations, mutation, continuation, mapping)
}

/// Transfers one queued directory-change IRP to the VCB's FsRtl notification list.
#[expect(
    unsafe_code,
    reason = "the active notification IRP retains the mounted VCB borrowed for FsRtl registration"
)]
pub(crate) fn notify_change_directory(
    mut owned: OwnedIrp,
    access: &MountedVolumeAccess<'_>,
) -> crate::irp::reactor::OperationTransition {
    let registration = owned.request().with_active(|active| {
        let owner = active.current_stack()?.file_object()?.address();
        DirectoryNotificationRequest::decode(active).and_then(|mut request| {
            let volume = request.opened_directory().volume();
            if !access.owns_volume(volume) {
                return Err(DriverError::InvalidDeviceRequest);
            }
            access.authorize_handle(owner)?;
            // A file-ID open has no selected link, but this directory's sole
            // namespace link still governs new watches. Leave the IRP with
            // the reactor if removal has already been accepted.
            access.ensure_directory_openable(request.opened_directory().id())?;
            let registration = request.registration()?;
            let vcb = unsafe {
                // SAFETY: OpenedDirectory was decoded from this active pending IRP.
                volume.as_ref()
            };
            Ok((NonNull::from(vcb.directory_change_notifier()), registration))
        })
    });
    match registration {
        Ok((notifier, registration)) => {
            match owned.delegate_directory_notification(notifier, registration) {
                Ok(_status) => crate::irp::reactor::OperationTransition::Retired,
                Err(completion) => crate::irp::reactor::OperationTransition::Complete(completion),
            }
        }
        Err(error) => {
            crate::irp::reactor::OperationTransition::Complete(owned.prepare_result(Err(error)))
        }
    }
}

/// Directory notification selected from a valid notify-change IRP.
#[derive(Debug)]
pub(crate) struct DirectoryNotificationRequest<'owner> {
    /// Opened directory whose FILE_OBJECT owns this notification.
    opened_directory: OpenedDirectory<'owner>,
    /// Change kinds that may complete this request.
    completion_filter: DirectoryChangeFilter,
    /// Direct-child or descendant directory scope.
    watch_scope: DirectoryWatchScope,
}

impl<'owner> DirectoryNotificationRequest<'owner> {
    /// Decodes the active directory-change stack location.
    /// # Errors
    ///
    /// Returns an error when the stack is malformed or its FILE_OBJECT is not an opened directory.
    fn decode(target: &'owner mut ActiveIrp<'_>) -> DriverResult<Self> {
        let current = target.current_stack()?;
        let file_object = current.file_object()?;
        let stack = current.notify_directory()?;
        Ok(Self {
            opened_directory: OpenedDirectory::decode(file_object)?,
            completion_filter: stack.completion_filter(),
            watch_scope: stack.watch_scope(),
        })
    }

    /// Returns the directory that owns this notification request.
    pub(crate) fn opened_directory(&self) -> &OpenedDirectory<'owner> {
        &self.opened_directory
    }

    /// Collects the CCB name and context, captured filter and subtree flag for registration.
    /// # Errors
    ///
    /// Propagates failure to prepare the opened directory's notification name. This step neither
    /// validates the captured filter again nor submits a native registration.
    fn registration(&mut self) -> DriverResult<DirectoryNotificationRegistration> {
        let full_directory_name = self.opened_directory.notification_directory_name()?;
        Ok(DirectoryNotificationRegistration::new(
            full_directory_name,
            self.opened_directory.notification_context(),
            self.completion_filter.bits(),
            self.watch_scope.watches_subtree(),
        ))
    }
}

/// Executes byte-range lock requests.
/// # Errors
///
/// Returns an error when the lock stack is malformed or the target is not an opened regular file.
pub(crate) fn lock_control(target: &mut ActiveIrp<'_>) -> DriverResult<NonNull<FileControlBlock>> {
    let file_object = target.current_stack()?.file_object()?;
    let opened = OpenedRegularFile::decode(file_object)?;
    Ok(NonNull::from(opened.file_control_block()))
}

/// Selects the live namespace stream for an already captured oplock request.
/// # Errors
/// Returns an error if the FILE_OBJECT no longer decodes as a namespace handle.
pub(crate) fn oplock_control(
    target: &mut ActiveIrp<'_>,
) -> DriverResult<NonNull<FileControlBlock>> {
    let file_object = target.current_stack()?.file_object()?;
    let opened = OpenedObject::decode(file_object)?;
    Ok(NonNull::from(opened.file_control_block()))
}
