//! Current-stack decoding and bounded requestor-buffer access.

use super::*;

/// Non-null current IRP stack location.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CurrentIrpStackLocation<'owner> {
    /// Current stack location selected by the I/O Manager.
    pub(super) stack: NonNull<wdk_sys::IO_STACK_LOCATION>,
    /// Prevents this view from outliving the active completion-owner borrow.
    pub(super) owner: core::marker::PhantomData<&'owner wdk_sys::IO_STACK_LOCATION>,
}

impl<'owner> CurrentIrpStackLocation<'owner> {
    /// Borrows the I/O Manager-owned stack location for the duration of one decode.
    ///
    /// Decodes re-borrow through this accessor instead of retaining a reference, because the
    /// stack location stays I/O Manager-owned while the IRP is active.
    #[expect(
        unsafe_code,
        reason = "the stack location is I/O Manager-owned memory that this view reaches only through its raw pointer"
    )]
    fn location(&self) -> &wdk_sys::IO_STACK_LOCATION {
        unsafe {
            // SAFETY: Construction borrows the active completion owner for `'owner`, which keeps
            // this non-null stack location live; the returned borrow is bounded by `&self`.
            self.stack.as_ref()
        }
    }
    /// Reads the major-function discriminator retained by the current active IRP owner.
    pub(super) fn raw_major_function(self) -> wdk_sys::UCHAR {
        self.location().MajorFunction
    }
    /// Decodes the device-scoped Plug and Play minor without requiring a FILE_OBJECT.
    pub(crate) fn pnp_minor(self) -> PnpMinor {
        PnpMinor::decode(self.raw_minor_function())
    }
    /// Selects the Cache Manager MDL protocol before any byte-buffer capture.
    /// # Errors
    ///
    /// Rejects unknown read/write minor bits rather than treating them as ordinary byte I/O.
    pub(crate) fn mdl_action(self, write: bool) -> DriverResult<Option<MdlAction>> {
        MdlAction::decode(self.raw_minor_function(), write)
    }
    /// Decodes the initialized input and writable output extents of system-buffer requests.
    /// # Errors
    /// Rejects operations without a supported system-buffer contract, direct/neither control
    /// methods, and lengths outside the Rust slice domain.
    #[expect(
        unsafe_code,
        reason = "the active owner retains the current stack and its operation-specific buffer extents"
    )]
    pub(super) fn buffered_lengths(self) -> DriverResult<BufferedSystemBufferLengths> {
        let stack = self.location();
        let (input, output) = match u32::from(stack.MajorFunction) {
            wdk_sys::IRP_MJ_CREATE => {
                let input = unsafe {
                    // SAFETY: The I/O Manager copies the create EA list into this input extent.
                    stack.Parameters.Create.EaLength
                };
                (input, 0)
            }
            wdk_sys::IRP_MJ_DEVICE_CONTROL => {
                let code = unsafe {
                    // SAFETY: This major initializes the device-control code in this union arm.
                    stack.Parameters.DeviceIoControl.IoControlCode
                };
                if code & 3 != 0 {
                    return Err(DriverError::InvalidDeviceRequest);
                }
                let input = unsafe {
                    // SAFETY: METHOD_BUFFERED initializes this input prefix in SystemBuffer.
                    stack.Parameters.DeviceIoControl.InputBufferLength
                };
                let output = unsafe {
                    // SAFETY: The same control method reserves this writable output extent.
                    stack.Parameters.DeviceIoControl.OutputBufferLength
                };
                (input, output)
            }
            wdk_sys::IRP_MJ_FILE_SYSTEM_CONTROL => {
                if self.file_system_control_minor() != FileSystemControlMinorFunction::UserFsRequest
                {
                    return Err(DriverError::InvalidDeviceRequest);
                }
                let code = unsafe {
                    // SAFETY: This minor initializes the filesystem-control code in this arm.
                    stack.Parameters.FileSystemControl.FsControlCode
                };
                if code & 3 != 0 {
                    return Err(DriverError::InvalidDeviceRequest);
                }
                let input = unsafe {
                    // SAFETY: METHOD_BUFFERED initializes this input prefix in SystemBuffer.
                    stack.Parameters.FileSystemControl.InputBufferLength
                };
                let output = unsafe {
                    // SAFETY: The same control method reserves this writable output extent.
                    stack.Parameters.FileSystemControl.OutputBufferLength
                };
                (input, output)
            }
            wdk_sys::IRP_MJ_SET_INFORMATION => {
                let input = unsafe {
                    // SAFETY: Set-information requests initialize this system-buffer input extent.
                    stack.Parameters.SetFile.Length
                };
                (input, 0)
            }
            wdk_sys::IRP_MJ_SET_VOLUME_INFORMATION => {
                let input = unsafe {
                    // SAFETY: Set-volume requests initialize this system-buffer input extent.
                    stack.Parameters.SetVolume.Length
                };
                (input, 0)
            }
            wdk_sys::IRP_MJ_SET_EA => {
                let input = unsafe {
                    // SAFETY: Set-EA requests initialize this system-buffer input extent.
                    stack.Parameters.SetEa.Length
                };
                (input, 0)
            }
            wdk_sys::IRP_MJ_QUERY_INFORMATION => {
                let output = unsafe {
                    // SAFETY: Query-information requests reserve this system-buffer output extent.
                    stack.Parameters.QueryFile.Length
                };
                (0, output)
            }
            wdk_sys::IRP_MJ_QUERY_VOLUME_INFORMATION => {
                let output = unsafe {
                    // SAFETY: Query-volume requests reserve this system-buffer output extent.
                    stack.Parameters.QueryVolume.Length
                };
                (0, output)
            }
            _ => return Err(DriverError::InvalidDeviceRequest),
        };
        Ok(BufferedSystemBufferLengths {
            initialized_input: IrpBufferLength::from_ulong(input)?,
            writable_output: IrpBufferLength::from_ulong(output)?,
        })
    }

    /// Decodes this stack location's filesystem-control minor function.
    pub(crate) fn file_system_control_minor(self) -> FileSystemControlMinorFunction {
        match u32::from(self.raw_minor_function()) {
            MOUNT_VOLUME_MINOR_FUNCTION => FileSystemControlMinorFunction::MountVolume,
            value if value == wdk_sys::IRP_MN_VERIFY_VOLUME => {
                FileSystemControlMinorFunction::VerifyVolume
            }
            value if value == wdk_sys::IRP_MN_USER_FS_REQUEST => {
                FileSystemControlMinorFunction::UserFsRequest
            }
            _ => FileSystemControlMinorFunction::Unsupported,
        }
    }

    /// Decodes this stack location's directory-control minor function.
    pub(crate) fn directory_control_minor(self) -> DirectoryControlMinorFunction {
        match u32::from(self.raw_minor_function()) {
            value if value == wdk_sys::IRP_MN_QUERY_DIRECTORY => {
                DirectoryControlMinorFunction::QueryDirectory
            }
            value if value == wdk_sys::IRP_MN_NOTIFY_CHANGE_DIRECTORY => {
                DirectoryControlMinorFunction::NotifyChangeDirectory
            }
            value if value == wdk_sys::IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX => {
                DirectoryControlMinorFunction::NotifyChangeDirectoryEx
            }
            _ => DirectoryControlMinorFunction::Unsupported,
        }
    }

    /// Unlock requests release existing file-lock waiters without acquiring a new lock.
    pub(crate) fn releases_byte_range_lock(self) -> bool {
        matches!(
            u32::from(self.raw_minor_function()),
            wdk_sys::IRP_MN_UNLOCK_SINGLE
                | wdk_sys::IRP_MN_UNLOCK_ALL
                | wdk_sys::IRP_MN_UNLOCK_ALL_BY_KEY
        )
    }

    /// Returns the raw minor-function byte for local enum decoding only.
    fn raw_minor_function(self) -> wdk_sys::UCHAR {
        let stack = self.location();
        stack.MinorFunction
    }

    /// Decodes the FILE_OBJECT carried by the current stack location.
    /// # Errors
    ///
    /// Returns an error when the public IRP stack view cannot produce a kernel FILE_OBJECT.
    pub(crate) fn file_object(self) -> Result<ActiveFileObject<'owner>, DriverError> {
        Ok(ActiveFileObject {
            address: self.kernel_file_object()?,
            owner: core::marker::PhantomData,
        })
    }

    /// Decodes the FILE_OBJECT carried by the current stack location.
    /// # Errors
    ///
    /// Returns an error when the raw `FileObject` pointer in the current stack location is null.
    #[expect(
        unsafe_code,
        reason = "the FILE_OBJECT is read from the I/O Manager-owned stack location and wrapped as a kernel handle from its raw pointer"
    )]
    fn kernel_file_object(self) -> Result<KernelFileObject, DriverError> {
        let stack = self.location();
        unsafe {
            // SAFETY: The active IRP stack retains its FILE_OBJECT for this owner-bound view.
            KernelFileObject::from_raw(stack.FileObject)
        }
        .ok_or(DriverError::InvalidParameter)
    }

    /// Decodes mount-volume parameters from the current stack location.
    /// # Errors
    ///
    /// Returns an error when the VPB or target device object is null, or the output length is not
    /// representable.
    #[expect(
        unsafe_code,
        reason = "mount parameters are the MountVolume arm of the stack-location C union, valid only for IRP_MN_MOUNT_VOLUME and read through the raw stack pointer"
    )]
    pub(crate) fn mount_volume(self) -> Result<MountVolumeStack, DriverError> {
        let stack = self.location();
        let mount = unsafe {
            // SAFETY: The caller has selected this accessor only for
            // IRP_MN_MOUNT_VOLUME, where the MountVolume union arm is active.
            stack.Parameters.MountVolume
        };

        let Some(vpb) = (unsafe {
            // SAFETY: The I/O Manager retains the mount VPB through this active mount IRP.
            KernelVpb::from_raw(mount.Vpb)
        }) else {
            return Err(DriverError::InvalidParameter);
        };
        let Some(target_device) = (unsafe {
            // SAFETY: The I/O Manager retains the mount target device through this mount IRP.
            KernelDevice::from_raw(mount.DeviceObject)
        }) else {
            return Err(DriverError::InvalidParameter);
        };

        Ok(MountVolumeStack {
            vpb,
            target_device,
            output_buffer_length: IrpBufferLength::from_ulong(mount.OutputBufferLength)?,
        })
    }

    /// Captures only the initialized kernel verify union, without retaining a stack borrow.
    /// # Errors
    /// Rejects a missing VPB or mounted target device.
    #[expect(
        unsafe_code,
        reason = "kernel-origin verify admission selects this initialized union and retains the supplied objects through IRP completion"
    )]
    pub(crate) fn verify_volume(self) -> DriverResult<VerifyVolumeTarget> {
        let stack = self.location();
        // SAFETY: Capture calls this only for the IRP_MN_VERIFY_VOLUME kernel union arm.
        let verify = unsafe { stack.Parameters.VerifyVolume };
        // SAFETY: The I/O Manager retains this VPB through the pending verify IRP.
        let vpb =
            unsafe { KernelVpb::from_raw(verify.Vpb) }.ok_or(DriverError::InvalidParameter)?;
        // SAFETY: The same IRP retains its mounted filesystem target device.
        let device = unsafe { KernelDevice::from_raw(verify.DeviceObject) }
            .ok_or(DriverError::InvalidParameter)?;
        Ok(VerifyVolumeTarget { device, vpb })
    }

    /// Decodes user file-system-control parameters from the current stack location.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT is absent, buffer lengths are invalid, or the FSCTL
    /// code is unsupported.
    #[expect(
        unsafe_code,
        reason = "FSCTL parameters are the FileSystemControl arm of the stack-location C union, valid only for IRP_MN_USER_FS_REQUEST"
    )]
    pub(crate) fn file_system_control(self) -> Result<FileSystemControlStack, DriverError> {
        let stack = self.location();
        let control = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MN_USER_FS_REQUEST, where FileSystemControl is active.
            stack.Parameters.FileSystemControl
        };
        self.kernel_file_object()?;
        Ok(FileSystemControlStack {
            input_buffer_length: IrpBufferLength::from_ulong(control.InputBufferLength)?,
            output_buffer_length: IrpBufferLength::from_ulong(control.OutputBufferLength)?,
            fs_control_code: FsControlCode::from_raw(control.FsControlCode)?,
        })
    }

    /// Copies the raw IOCTL code and both lengths from `DeviceIoControl`. This decode does not
    /// require a buffered method; `buffered_lengths` checks that before system-buffer access.
    ///
    /// # Errors
    /// Rejects a missing file object or either length outside the supported buffer range.
    #[expect(
        unsafe_code,
        reason = "IRP_MJ_DEVICE_CONTROL selects the DeviceIoControl union arm containing the code and both lengths"
    )]
    pub(crate) fn device_control(self) -> Result<DeviceControlStack, DriverError> {
        let stack = self.location();
        let control = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_DEVICE_CONTROL.
            stack.Parameters.DeviceIoControl
        };
        self.kernel_file_object()?;
        Ok(DeviceControlStack {
            input_buffer_length: IrpBufferLength::from_ulong(control.InputBufferLength)?,
            output_buffer_length: IrpBufferLength::from_ulong(control.OutputBufferLength)?,
            io_control_code: control.IoControlCode,
        })
    }

    /// Decodes create/open parameters from the current stack location.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT or security context is absent, EA length is invalid, or
    /// create parameters are unsupported.
    #[expect(
        unsafe_code,
        reason = "create parameters and the security context are the Create arm of the stack-location C union, valid only for IRP_MJ_CREATE"
    )]
    pub(crate) fn create(self) -> Result<CreateStack, DriverError> {
        let stack = self.location();
        let create = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_CREATE,
            // where the Create union arm is active.
            stack.Parameters.Create
        };
        self.kernel_file_object()?;
        let Some(security_context) = NonNull::new(create.SecurityContext) else {
            return Err(DriverError::InvalidParameter);
        };
        let security_context = unsafe {
            // SAFETY: The I/O manager supplies a live security context for
            // IRP_MJ_CREATE while this stack location is active.
            security_context.as_ref()
        };
        Ok(CreateStack {
            file_attributes: u32::from(create.FileAttributes),
            parameters: CreateParameters::decode(
                security_context.DesiredAccess,
                create.Options,
                create.ShareAccess,
                IrpBufferLength::from_ulong(create.EaLength)?,
                stack.Flags,
            )?,
        })
    }

    /// Locates the same I/O Manager storage for authorization and terminal grant publication.
    /// # Errors
    /// A missing context rejects create before attachment.
    #[expect(
        unsafe_code,
        reason = "the active IRP stack retains its create security context and ACCESS_STATE for the owner-bound view"
    )]
    fn create_access_pointer(self) -> DriverResult<NonNull<wdk_sys::ACCESS_STATE>> {
        let stack = self.location();
        let create = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_CREATE.
            stack.Parameters.Create
        };
        let security_context =
            NonNull::new(create.SecurityContext).ok_or(DriverError::InvalidParameter)?;
        let access_state = unsafe {
            // SAFETY: The I/O Manager retains the security context for this create IRP.
            NonNull::new(security_context.as_ref().AccessState)
        }
        .ok_or(DriverError::InvalidParameter)?;
        Ok(access_state)
    }

    /// The successful attachment has consumed the last retry. No preliminary grant may
    /// enter a later name resolution as a right supplied by the I/O Manager.
    #[expect(
        unsafe_code,
        reason = "the create completion owner exclusively updates the retained native access state before notification"
    )]
    pub(super) fn publish_create_grant(self, granted: GrantedAccess) {
        let Ok(mut pointer) = self.create_access_pointer() else {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        };
        let state = unsafe {
            // SAFETY: The create IRP retains this access state through terminal completion.
            pointer.as_mut()
        };
        state.PreviouslyGrantedAccess = granted.as_raw();
        state.RemainingDesiredAccess = 0;
    }

    /// Borrows the live ACCESS_STATE carried by an active create stack.
    /// # Errors
    ///
    /// Returns an error when the security context/access state is absent or requestor mode is not
    /// one of the two WDK processor modes.
    pub(super) fn create_access_state(
        self,
        requestor_mode: wdk_sys::KPROCESSOR_MODE,
        policy: CreateAccessCheck,
    ) -> DriverResult<CreateAccessState<'owner>> {
        let access_state = self.create_access_pointer()?;
        let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let user_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::UserMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        if requestor_mode != kernel_mode && requestor_mode != user_mode {
            return Err(DriverError::InvalidParameter);
        }
        let parameters = self.create()?.parameters();
        Ok(CreateAccessState {
            access_state,
            access_check: policy,
            intent: parameters.intent(),
            disposition: parameters.disposition(),
            access_mode: match policy {
                CreateAccessCheck::HonorRequestorMode => requestor_mode,
                CreateAccessCheck::ForceUserMode => user_mode,
            },
            owner: core::marker::PhantomData,
        })
    }

    /// Decodes query-volume-information parameters.
    /// # Errors
    ///
    /// Returns an error when the output length is not representable or the volume information class
    /// is unsupported.
    #[expect(
        unsafe_code,
        reason = "volume query parameters are the QueryVolume arm of the stack-location C union, valid only for IRP_MJ_QUERY_VOLUME_INFORMATION"
    )]
    pub(crate) fn query_volume(self) -> Result<QueryVolumeStack, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_QUERY_VOLUME_INFORMATION, where QueryVolume is active.
            stack.Parameters.QueryVolume
        };
        Ok(QueryVolumeStack {
            length: IrpBufferLength::from_ulong(query.Length)?,
            information_class: QueryVolumeInformationClass::from_raw(query.FsInformationClass)?,
        })
    }

    /// Decodes set-volume-information parameters.
    /// # Errors
    ///
    /// Returns an error when the input length is not representable or the volume information class
    /// is unsupported.
    #[expect(
        unsafe_code,
        reason = "volume set parameters are the SetVolume arm of the stack-location C union, valid only for IRP_MJ_SET_VOLUME_INFORMATION"
    )]
    pub(crate) fn set_volume(self) -> Result<SetVolumeStack, DriverError> {
        let stack = self.location();
        let set = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_SET_VOLUME_INFORMATION, where SetVolume is active.
            stack.Parameters.SetVolume
        };
        Ok(SetVolumeStack {
            length: IrpBufferLength::from_ulong(set.Length)?,
            information_class: SetVolumeInformationClass::from_raw(set.FsInformationClass)?,
        })
    }

    /// Decodes query-file-information parameters.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT is absent, the output length is invalid, or the file
    /// information class is unsupported.
    #[expect(
        unsafe_code,
        reason = "file query parameters are the QueryFile arm of the stack-location C union, valid only for IRP_MJ_QUERY_INFORMATION"
    )]
    pub(crate) fn query_file(self) -> Result<QueryFileStack, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_QUERY_INFORMATION, where QueryFile is active.
            stack.Parameters.QueryFile
        };
        self.kernel_file_object()?;
        Ok(QueryFileStack {
            length: IrpBufferLength::from_ulong(query.Length)?,
            information_class: QueryFileInformationClass::from_raw(query.FileInformationClass)?,
        })
    }

    /// Decodes the operation before reading any class-specific inputs. Only link and rename
    /// consult the optional target directory; only end-of-file selects `AdvanceOnly`.
    ///
    /// # Errors
    /// Rejects a missing file object, unsupported class, unusable target or invalid input length.
    #[expect(
        unsafe_code,
        reason = "the SetFile class selects AdvanceOnly for end-of-file and the optional target for link or rename"
    )]
    pub(crate) fn set_file(self) -> Result<SetFileStack<'owner>, DriverError> {
        let stack = self.location();
        let set = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_SET_INFORMATION, where SetFile is active.
            stack.Parameters.SetFile
        };
        self.kernel_file_object()?;
        let parent = || -> DriverResult<NamespaceParent<'owner>> {
            if set.FileObject.is_null() {
                return Ok(NamespaceParent::SourceDirectory);
            }
            let target = unsafe {
                // SAFETY: The I/O Manager retains SetFile.FileObject through this pending IRP.
                KernelFileObject::from_raw(set.FileObject)
            }
            .ok_or(DriverError::InvalidParameter)?;
            Ok(NamespaceParent::TargetDirectory(ActiveFileObject {
                address: target,
                owner: core::marker::PhantomData,
            }))
        };
        let operation = match set.FileInformationClass {
            wdk_sys::_FILE_INFORMATION_CLASS::FileBasicInformation => SetFileOperation::Basic,
            40 => SetFileOperation::ShortName,
            76 => SetFileOperation::KnownFolder,
            wdk_sys::_FILE_INFORMATION_CLASS::FileCaseSensitiveInformation => {
                SetFileOperation::CaseSensitive
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FilePositionInformation => SetFileOperation::Position,
            wdk_sys::_FILE_INFORMATION_CLASS::FileValidDataLengthInformation => {
                SetFileOperation::ValidDataLength
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileEndOfFileInformation => {
                let advance_only = unsafe {
                    // SAFETY: End-of-file operations initialize the AdvanceOnly union arm.
                    set.__bindgen_anon_1.__bindgen_anon_1.AdvanceOnly
                };
                if advance_only != 0 {
                    SetFileOperation::AdvanceValidDataLength
                } else {
                    SetFileOperation::Resize
                }
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileAllocationInformation => {
                SetFileOperation::Allocation
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileDispositionInformation => {
                SetFileOperation::Disposition
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileDispositionInformationEx => {
                SetFileOperation::DispositionEx
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileLinkInformation => {
                SetFileOperation::Link(parent()?)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileLinkInformationEx => {
                SetFileOperation::LinkEx(parent()?)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileRenameInformation => {
                SetFileOperation::Rename(parent()?)
            }
            wdk_sys::_FILE_INFORMATION_CLASS::FileRenameInformationEx => {
                SetFileOperation::RenameEx(parent()?)
            }
            _ => return Err(DriverError::InvalidInfoClass),
        };
        Ok(SetFileStack {
            length: IrpBufferLength::from_ulong(set.Length)?,
            operation,
        })
    }

    /// Selects the directory cursor and emission mode. Independent enumeration takes priority
    /// over an explicit index, then restart; otherwise the current cursor is used.
    ///
    /// # Errors
    /// Rejects a missing file object, invalid output length or unsupported record layout.
    #[expect(
        unsafe_code,
        reason = "directory query parameters are the QueryDirectory arm of the stack-location C union, valid only for IRP_MN_QUERY_DIRECTORY"
    )]
    pub(crate) fn query_directory(self) -> Result<QueryDirectoryStack, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MN_QUERY_DIRECTORY, where QueryDirectory is active.
            stack.Parameters.QueryDirectory
        };
        let cursor_position = if stack_flag(stack.Flags, wdk_sys::SL_NO_CURSOR_UPDATE) {
            DirectoryCursorPosition::Independent
        } else if stack_flag(stack.Flags, wdk_sys::SL_INDEX_SPECIFIED) {
            DirectoryCursorPosition::Index(DirectoryEntryIndex(query.FileIndex))
        } else if stack_flag(stack.Flags, wdk_sys::SL_RESTART_SCAN) {
            DirectoryCursorPosition::Restart
        } else {
            DirectoryCursorPosition::Current
        };
        let entry_emission = if stack_flag(stack.Flags, wdk_sys::SL_RETURN_SINGLE_ENTRY) {
            DirectoryEntryEmission::Single
        } else {
            DirectoryEntryEmission::Multiple
        };
        self.kernel_file_object()?;
        Ok(QueryDirectoryStack {
            cursor_position,
            entry_emission,
            length: IrpBufferLength::from_ulong(query.Length)?,
            information_class: DirectoryInformationClass::from_raw(query.FileInformationClass)?,
        })
    }

    /// Projects the optional query pattern descriptor from the already selected directory
    /// stack. A null pointer means no pattern was supplied.
    ///
    /// # Errors
    /// The projection returns `Ok` even for an absent pattern. Capture and decoding of the
    /// pointed-to bytes are separate, fallible steps.
    #[expect(
        unsafe_code,
        reason = "the search pattern is a UNICODE_STRING pointer in the QueryDirectory union arm, read through the raw stack pointer during capture"
    )]
    pub(crate) fn query_directory_file_name(
        self,
    ) -> Result<Option<NonNull<wdk_sys::UNICODE_STRING>>, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MN_QUERY_DIRECTORY.
            stack.Parameters.QueryDirectory
        };
        Ok(NonNull::new(query.FileName))
    }

    /// Decodes directory-change-notification parameters.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT is absent or the notification filter is empty or
    /// contains unsupported bits.
    #[expect(
        unsafe_code,
        reason = "notification parameters are the NotifyDirectory arm of the stack-location C union, valid only for IRP_MN_NOTIFY_CHANGE_DIRECTORY"
    )]
    pub(crate) fn notify_directory(self) -> Result<NotifyDirectoryStack, DriverError> {
        let stack = self.location();
        let notify = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MN_NOTIFY_CHANGE_DIRECTORY, where NotifyDirectory is active.
            stack.Parameters.NotifyDirectory
        };
        self.kernel_file_object()?;
        Ok(NotifyDirectoryStack {
            completion_filter: DirectoryChangeFilter::from_raw(notify.CompletionFilter)?,
            watch_scope: DirectoryWatchScope::from_stack_flags(stack.Flags),
        })
    }

    /// Checks the extended notification filter and returns just the requested record layout.
    ///
    /// # Errors
    /// Rejects a missing file object, invalid completion filter or class other than standard,
    /// extended or full notification information.
    #[expect(
        unsafe_code,
        reason = "extended notification parameters are the NotifyDirectoryEx arm of the stack-location C union, valid only for IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX"
    )]
    pub(crate) fn notify_directory_ex(
        self,
    ) -> Result<DirectoryNotifyInformationClass, DriverError> {
        let stack = self.location();
        let notify = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX, where NotifyDirectoryEx is active.
            stack.Parameters.NotifyDirectoryEx
        };
        self.kernel_file_object()?;
        DirectoryChangeFilter::from_raw(notify.CompletionFilter)?;
        DirectoryNotifyInformationClass::from_raw(notify.DirectoryNotifyInformationClass)
    }

    /// Decodes the EA enumeration cursor, single-entry flag and reply capacity. An explicit
    /// index takes precedence over restart; `query_ea_name_list` handles the list separately.
    ///
    /// # Errors
    /// Rejects a missing file object or an unrepresentable reply length.
    #[expect(
        unsafe_code,
        reason = "EA query parameters are the QueryEa arm of the stack-location C union, valid only for IRP_MJ_QUERY_EA"
    )]
    pub(crate) fn query_ea(self) -> Result<QueryEaStack, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_QUERY_EA,
            // where QueryEa is active.
            stack.Parameters.QueryEa
        };
        let cursor_position = if stack_flag(stack.Flags, wdk_sys::SL_INDEX_SPECIFIED) {
            EaCursorPosition::Index(EaEntryIndex::from_u32(query.EaIndex))
        } else if stack_flag(stack.Flags, wdk_sys::SL_RESTART_SCAN) {
            EaCursorPosition::Restart
        } else {
            EaCursorPosition::Current
        };
        let entry_emission = if stack_flag(stack.Flags, wdk_sys::SL_RETURN_SINGLE_ENTRY) {
            EaEntryEmission::Single
        } else {
            EaEntryEmission::Multiple
        };
        self.kernel_file_object()?;
        Ok(QueryEaStack {
            cursor_position,
            entry_emission,
            length: IrpBufferLength::from_ulong(query.Length)?,
        })
    }

    /// Takes quota selectors and the reply length from the quota-specific union arm.
    ///
    /// # Errors
    /// Returns a missing FILE_OBJECT or an invalid I/O length at the capture boundary.
    #[expect(
        unsafe_code,
        reason = "only the IRP_MJ_QUERY_QUOTA capture selects the QueryQuota stack arm"
    )]
    pub(crate) fn query_quota(self) -> DriverResult<super::QuotaQueryStack> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The query-quota major selects this arm for the retained stack.
            stack.Parameters.QueryQuota
        };
        self.kernel_file_object()?;
        Ok(super::QuotaQueryStack {
            length: IrpBufferLength::from_ulong(query.Length)?,
            list_length: IrpBufferLength::from_ulong(query.SidListLength)?,
            has_start: !query.StartSid.is_null(),
            restart: stack_flag(stack.Flags, wdk_sys::SL_RESTART_SCAN),
            single: stack_flag(stack.Flags, wdk_sys::SL_RETURN_SINGLE_ENTRY),
        })
    }

    /// Reads the set-quota input extent only after confirming a file object is present.
    ///
    /// # Errors
    /// Returns a missing file object or a quota-set extent outside the IRP length domain.
    #[expect(
        unsafe_code,
        reason = "the live IRP_MJ_SET_QUOTA stack selects the SetQuota union arm whose Length bounds input capture"
    )]
    pub(super) fn set_quota_length(self) -> DriverResult<IrpBufferLength> {
        self.kernel_file_object()?;
        let parameters = unsafe {
            // SAFETY: The set-quota dispatch has selected this union arm.
            self.location().Parameters.SetQuota
        };
        IrpBufferLength::from_ulong(parameters.Length)
    }

    /// Returns the source address and size for an owned EA selection copy. A zero length means
    /// no list, regardless of the pointer value.
    ///
    /// # Errors
    /// Rejects an unrepresentable length or a null address for a nonempty list.
    #[expect(
        unsafe_code,
        reason = "the EA name list is a raw pointer in the QueryEa union arm, read through the stack pointer during capture"
    )]
    pub(crate) fn query_ea_name_list(
        self,
    ) -> Result<Option<(NonNull<c_void>, IrpBufferLength)>, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_QUERY_EA.
            stack.Parameters.QueryEa
        };
        let length = IrpBufferLength::from_ulong(query.EaListLength)?;
        if length.is_empty() {
            return Ok(None);
        }
        let address = NonNull::new(query.EaList).ok_or(DriverError::InvalidParameter)?;
        Ok(Some((address, length)))
    }

    /// Decodes set-EA parameters.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT is absent or the set-EA input length is invalid.
    #[expect(
        unsafe_code,
        reason = "EA set parameters are the SetEa arm of the stack-location C union, valid only for IRP_MJ_SET_EA"
    )]
    pub(crate) fn set_ea(self) -> Result<SetEaStack, DriverError> {
        let stack = self.location();
        let set = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_SET_EA,
            // where SetEa is active.
            stack.Parameters.SetEa
        };
        self.kernel_file_object()?;
        Ok(SetEaStack {
            length: IrpBufferLength::from_ulong(set.Length)?,
        })
    }

    /// Decodes query-security parameters.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT is absent, requested security bits are unsupported, or
    /// the output length is invalid.
    #[expect(
        unsafe_code,
        reason = "security query parameters are the QuerySecurity arm of the stack-location C union, valid only for IRP_MJ_QUERY_SECURITY"
    )]
    pub(crate) fn query_security(self) -> Result<QuerySecurityStack, DriverError> {
        let stack = self.location();
        let query = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_QUERY_SECURITY, where QuerySecurity is active.
            stack.Parameters.QuerySecurity
        };
        self.kernel_file_object()?;
        Ok(QuerySecurityStack {
            selection: SecuritySelection::from_raw(query.SecurityInformation)?,
            length: IrpBufferLength::from_ulong(query.Length)?,
        })
    }

    /// Decodes set-security parameters.
    /// # Errors
    ///
    /// Returns an error when the FILE_OBJECT or security descriptor is absent, or requested security
    /// bits are unsupported.
    #[expect(
        unsafe_code,
        reason = "security set parameters and the descriptor pointer are the SetSecurity arm of the stack-location C union, valid only for IRP_MJ_SET_SECURITY"
    )]
    pub(crate) fn set_security(self) -> Result<SetSecurityStack, DriverError> {
        let stack = self.location();
        let set = unsafe {
            // SAFETY: The caller selects this accessor only for
            // IRP_MJ_SET_SECURITY, where SetSecurity is active.
            stack.Parameters.SetSecurity
        };
        let Some(security_descriptor) = NonNull::new(set.SecurityDescriptor) else {
            return Err(DriverError::InvalidParameter);
        };
        self.kernel_file_object()?;
        Ok(SetSecurityStack {
            selection: SecuritySelection::from_raw(set.SecurityInformation)?,
            security_descriptor,
        })
    }

    /// Captures the read length, lock key and either an absolute offset or the current position.
    ///
    /// # Errors
    /// Rejects a missing file object, invalid length or negative offset other than the
    /// current-position marker. End-of-file is a write-only marker.
    #[expect(
        unsafe_code,
        reason = "read parameters and the QuadPart byte offset are C union fields of the stack location, valid only for IRP_MJ_READ"
    )]
    pub(crate) fn read(self) -> Result<ReadStack, DriverError> {
        let stack = self.location();
        let read = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_READ,
            // where Read is active.
            stack.Parameters.Read
        };
        let byte_offset = unsafe {
            // SAFETY: ByteOffset uses the QuadPart arm for read/write stack locations.
            read.ByteOffset.QuadPart
        };
        self.kernel_file_object()?;
        Ok(ReadStack {
            length: IrpBufferLength::from_ulong(read.Length)?,
            starting_point: ReadStartingPoint::from_quad(byte_offset)?,
            key: ByteRangeLockKey::from_ulong(read.Key),
        })
    }

    /// Captures the write length and lock key, leaving current-position and append markers
    /// unresolved for the operation that owns the handle.
    ///
    /// # Errors
    /// Rejects a missing file object, invalid length or any other negative offset.
    #[expect(
        unsafe_code,
        reason = "write parameters and the QuadPart byte offset are C union fields of the stack location, valid only for IRP_MJ_WRITE"
    )]
    pub(crate) fn write(self) -> Result<WriteStack, DriverError> {
        let stack = self.location();
        let write = unsafe {
            // SAFETY: The caller selects this accessor only for IRP_MJ_WRITE,
            // where Write is active.
            stack.Parameters.Write
        };
        let byte_offset = unsafe {
            // SAFETY: ByteOffset uses the QuadPart arm for read/write stack locations.
            write.ByteOffset.QuadPart
        };
        self.kernel_file_object()?;
        Ok(WriteStack {
            length: IrpBufferLength::from_ulong(write.Length)?,
            starting_point: WriteStartingPoint::from_quad(byte_offset)?,
            key: ByteRangeLockKey::from_ulong(write.Key),
        })
    }
}

/// Native system-buffer input initialization and output capacity are independent extents.
#[derive(Debug)]
pub(super) struct BufferedSystemBufferLengths {
    /// Prefix copied from the requestor before dispatch.
    pub(super) initialized_input: IrpBufferLength,
    /// Output capacity reserved by the I/O Manager, potentially uninitialized.
    pub(super) writable_output: IrpBufferLength,
}

/// Returns an IRP MDL data buffer address as kernel memory.
/// # Errors
///
/// Returns an error when `length` exceeds the MDL byte count or the MDL cannot be mapped to system
/// address space.
#[expect(
    unsafe_code,
    reason = "direct I/O exposes data only through the IRP's I/O Manager-owned MDL, which must be read and mapped through raw pointers"
)]
pub(super) fn mdl_data_buffer_address(
    mdl: NonNull<wdk_sys::MDL>,
    length: IrpBufferLength,
) -> Result<NonNull<u8>, DriverError> {
    let byte_count = unsafe {
        // SAFETY: The IRP's MdlAddress is non-null and retained by the I/O Manager until the
        // completion owner completes this IRP.
        // No reference spans fields that mapping may update.
        (*mdl.as_ptr()).ByteCount
    };
    let mdl_len = usize::try_from(byte_count).map_err(|_| DriverError::InvalidParameter)?;
    if length.as_usize() > mdl_len {
        return Err(DriverError::InvalidParameter);
    }

    let address = mapped_mdl_address(mdl)?;
    Ok(address.cast())
}

/// Reuses the system address of an already mapped or nonpaged MDL. Only other MDLs
/// reach the locked-page mapping call.
///
/// # Errors
/// Returns `InvalidParameter` for a missing advertised address or unusable mapping arguments,
/// and `InsufficientResources` if a new mapping cannot be obtained.
#[expect(
    unsafe_code,
    reason = "raw field reads end before a new mapping can update the MDL; an existing mapping is reused"
)]
fn mapped_mdl_address(mdl: NonNull<wdk_sys::MDL>) -> Result<NonNull<c_void>, DriverError> {
    let flags = unsafe {
        // SAFETY: The active IRP retains this initialized MDL. Copy only its mapping flags before
        // MmMapLockedPagesSpecifyCache may update the descriptor.
        (*mdl.as_ptr()).MdlFlags
    };
    let flags = u32::from(u16::from_ne_bytes(flags.to_ne_bytes()));
    let mapped_flags = wdk_sys::MDL_MAPPED_TO_SYSTEM_VA | wdk_sys::MDL_SOURCE_IS_NONPAGED_POOL;
    if flags & mapped_flags != 0 {
        let address = unsafe {
            // SAFETY: The mapping flags establish the initialized system address; the active
            // IRP retains the mapping and no reference to the mutable descriptor is formed.
            (*mdl.as_ptr()).MappedSystemVa
        };
        return NonNull::new(address).ok_or(DriverError::InvalidParameter);
    }

    let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
        .map_err(|_| DriverError::InvalidParameter)?;
    let priority = u32::try_from(wdk_sys::_MM_PAGE_PRIORITY::NormalPagePriority)
        .map_err(|_| DriverError::InvalidParameter)?
        | wdk_sys::MdlMappingNoExecute;
    let address = unsafe {
        // SAFETY: The MDL belongs to the active IRP and describes locked pages
        // supplied by the I/O Manager for direct I/O. No Rust reference to the MDL is live while
        // this native call updates its mapping fields.
        crate::kernel::ffi::MmMapLockedPagesSpecifyCache(
            mdl.as_ptr(),
            kernel_mode,
            wdk_sys::_MEMORY_CACHING_TYPE::MmCached,
            core::ptr::null_mut(),
            0,
            priority,
        )
    };
    NonNull::new(address).ok_or(DriverError::InsufficientResources)
}

/// Buffer length accepted at the IRP stack boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct IrpBufferLength(pub(super) usize);

impl IrpBufferLength {
    /// Narrows a declared extent to a completely covered publication prefix.
    /// # Errors
    /// Rejects a prefix larger than the I/O-manager-declared buffer.
    pub(crate) fn prefix(self, bytes: usize) -> DriverResult<Self> {
        if bytes > self.0 {
            Err(DriverError::BufferTooSmall)
        } else {
            Ok(Self(bytes))
        }
    }

    /// Decodes a WDK `ULONG` byte count into the driver length domain.
    /// # Errors
    ///
    /// Returns an error when `value` exceeds the maximum Rust slice length.
    pub(super) fn from_ulong(value: wdk_sys::ULONG) -> Result<Self, DriverError> {
        let length = usize::try_from(value).map_err(|_| DriverError::InvalidParameter)?;
        let max_slice_len =
            usize::try_from(isize::MAX).map_err(|_| DriverError::InvalidParameter)?;
        if length > max_slice_len {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self(length))
    }

    /// Returns the validated byte count.
    pub(crate) const fn as_usize(self) -> usize {
        self.0
    }

    /// Returns whether the request supplied an empty buffer.
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Directory entry index selected by a query-directory request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryEntryIndex(pub(super) u32);

impl DirectoryEntryIndex {
    /// Returns the cursor index.
    pub(crate) const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Initial directory cursor position requested by the I/O Manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryCursorPosition {
    /// Scan from the beginning with a request-local search and continuation.
    Independent,
    /// Continue from the existing CCB cursor.
    Current,
    /// Restart at the beginning of the directory.
    Restart,
    /// Seek to a caller-supplied directory index.
    Index(DirectoryEntryIndex),
}

/// Directory entry emission cardinality requested by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryEntryEmission {
    /// Emit as many matching entries as fit.
    Multiple,
    /// Emit at most one matching entry.
    Single,
}

/// Scope selected for a directory-change notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryWatchScope {
    /// Observe changes directly below the opened directory.
    DirectChildren,
    /// Observe changes below the opened directory and every descendant.
    Subtree,
}

impl DirectoryWatchScope {
    /// Decodes the directory-control watch-tree stack flag.
    fn from_stack_flags(flags: wdk_sys::UCHAR) -> Self {
        if stack_flag(flags, wdk_sys::SL_WATCH_TREE) {
            Self::Subtree
        } else {
            Self::DirectChildren
        }
    }

    /// Returns whether this request asks to observe every descendant directory.
    pub(crate) const fn watches_subtree(self) -> bool {
        matches!(self, Self::Subtree)
    }
}

/// Validated set of file-system changes requested by a directory notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryChangeFilter(pub(super) wdk_sys::ULONG);

impl DirectoryChangeFilter {
    /// Returns the validated Windows completion-filter mask.
    pub(crate) const fn bits(self) -> wdk_sys::ULONG {
        self.0
    }
    /// Decodes a Windows completion-filter bit set.
    /// # Errors
    ///
    /// Returns an error when no notification kind is selected or the bit set contains a kind that
    /// Windows does not define for directory notifications.
    pub(super) fn from_raw(value: wdk_sys::ULONG) -> Result<Self, DriverError> {
        if value == 0 || value & !wdk_sys::FILE_NOTIFY_VALID_MASK != 0 {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self(value))
    }
}

/// EA entry index selected by a query-EA request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EaEntryIndex(pub(super) u32);

impl EaEntryIndex {
    /// Creates an EA entry index from the Windows one-based index field.
    pub(crate) const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Returns the caller-supplied one-based EA entry index.
    pub(crate) const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Starting position selected by a query-EA request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EaCursorPosition {
    /// Continue from the FILE_OBJECT-owned cursor.
    Current,
    /// Restart at the first EA.
    Restart,
    /// Start at a caller-supplied one-based index.
    Index(EaEntryIndex),
}

/// EA entry emission cardinality requested by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EaEntryEmission {
    /// Emit as many selected EAs as fit.
    Multiple,
    /// Emit at most one selected EA.
    Single,
}

/// Tests one WDK `IO_STACK_LOCATION::Flags` bit while keeping raw flags local to decode.
pub(super) fn stack_flag(flags: wdk_sys::UCHAR, bit: u32) -> bool {
    u32::from(flags) & bit != 0
}
