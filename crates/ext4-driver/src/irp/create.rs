//! Create-request access, sharing, disposition, and option contracts.

use super::*;
#[cfg(not(test))]
use crate::memory::DriverVec;

/// Create options fixed before target lookup and handle authorization.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CreateParameters {
    desired_access: DesiredAccess,
    share_access: ShareAccess,
    disposition: CreateDisposition,
    target_requirement: CreateTargetRequirement,
    write_commitment: WriteCommitment,
    transfer_buffering: CreateTransferBuffering,
    oplock_policy: OplockCreatePolicy,
    synchronization_mode: CreateSynchronizationMode,
    reparse_point_mode: CreateReparsePointMode,
    name_interpretation: CreateNameInterpretation,
    deletion: CreateDeletion,
    ea_length: IrpBufferLength,
    access_check: CreateAccessCheck,
    name_case: NameCase,
    target_selection: CreateTargetSelection,
    unsupported_flags: UnsupportedCreateFlags,
    file_mode: CreateFileMode,
    require_writable_exclusive: bool,
    no_ea_knowledge: bool,
    intent: CreateIntent,
}

impl CreateParameters {
    /// Decodes raw WDK create parameters at the IRP boundary.
    /// # Errors
    ///
    /// Rejects unsupported share bits, dispositions and option bits, as well as conflicting
    /// flags or insufficient access for the selected synchronization, deletion or oplock mode.
    pub(super) fn decode(
        desired_access: wdk_sys::ACCESS_MASK,
        options: wdk_sys::ULONG,
        share_access: wdk_sys::USHORT,
        ea_length: IrpBufferLength,
        stack_flags: wdk_sys::UCHAR,
    ) -> Result<Self, DriverError> {
        let desired_access = DesiredAccess::from_raw(desired_access);
        let file_mode = if stack_flag(stack_flags, wdk_sys::SL_OPEN_PAGING_FILE) {
            CreateFileMode::PagingFile
        } else {
            CreateFileMode::Ordinary
        };
        let share_access = ShareAccess::from_raw(share_access)?;
        let disposition = CreateDisposition::from_options(options)?;
        let create_options = CreateOptions::decode(options, desired_access, file_mode)?;
        let target_requirement = create_options.target_requirement();
        disposition.validate_target_requirement(target_requirement)?;
        Ok(Self {
            desired_access,
            share_access,
            disposition,
            target_requirement,
            write_commitment: create_options.write_commitment(),
            transfer_buffering: create_options.transfer_buffering(),
            oplock_policy: OplockCreatePolicy::decode(options, desired_access, share_access)?,
            synchronization_mode: create_options.synchronization_mode(),
            reparse_point_mode: create_options.reparse_point_mode(),
            name_interpretation: create_options.name_interpretation(),
            deletion: create_options.deletion(),
            ea_length,
            access_check: CreateAccessCheck::from_stack_flags(stack_flags),
            name_case: if stack_flag(stack_flags, wdk_sys::SL_CASE_SENSITIVE) {
                NameCase::Exact
            } else {
                NameCase::Insensitive
            },
            target_selection: CreateTargetSelection::from_stack_flags(stack_flags),
            unsupported_flags: UnsupportedCreateFlags::from_stack_flags(stack_flags),
            file_mode,
            require_writable_exclusive: options & wdk_sys::FILE_DISALLOW_EXCLUSIVE != 0
                && share_access.as_ulong() & wdk_sys::FILE_SHARE_READ == 0,
            intent: CreateIntent::from_options(options),
            no_ea_knowledge: options & wdk_sys::FILE_NO_EA_KNOWLEDGE != 0,
        })
    }

    /// Only a named path that can allocate a child needs the token's user and primary
    /// group. Capture both at admission even if a later pass finds an existing child.
    /// The request still needs the normal access checks on the resolved target.
    /// # Errors
    /// A missing mapping bars creation but permits an existing open. Native token
    /// query failures for a possible creation abort admission.
    pub(crate) fn capture_creator(
        self,
        query: impl FnOnce() -> DriverResult<ext4_core::Ext4Owner>,
    ) -> DriverResult<crate::identity::CreationIdentity> {
        use crate::identity::CreationIdentity;
        if !self.disposition.allows_creation()
            || self.target_selection == CreateTargetSelection::ParentDirectory
            || self.name_interpretation == CreateNameInterpretation::FileReference
        {
            return Ok(CreationIdentity::ExistingOnly);
        }
        match query() {
            Ok(owner) => Ok(CreationIdentity::Mapped(owner)),
            Err(DriverError::AccessDenied) => Ok(CreationIdentity::Unmapped),
            Err(error) => Err(error),
        }
    }

    /// Allows only existing-object opens that cannot request a media effect.
    /// MAXIMUM_ALLOWED is resolved by the normal access check before the final grant check.
    /// # Errors
    /// Returns write protection for modifying dispositions, protocols or requested rights.
    pub(crate) fn require_read_only_open(self) -> DriverResult<()> {
        let requested = map_file_generic_access(self.desired_access.as_raw());
        if self.disposition != CreateDisposition::Open
            || self.file_mode != CreateFileMode::Ordinary
            || self.deletion != CreateDeletion::Retain
            || self.target_selection != CreateTargetSelection::NamedObject
            || self.require_writable_exclusive
            || requested & !(READ_ONLY_RIGHTS | wdk_sys::MAXIMUM_ALLOWED) != 0
        {
            return Err(ext4_core::Error::ReadOnlyFilesystem.into());
        }
        Ok(())
    }

    /// Allows only an open whose sole purpose can be reading attributes. Such an open never
    /// conflicts with share modes and breaks no oplock, so its answer needs no handle.
    /// # Errors
    /// Returns not-supported when the create could modify, attach, or reserve anything else.
    pub(crate) fn require_attribute_query(self) -> DriverResult<()> {
        let requested = map_file_generic_access(self.desired_access.as_raw());
        if self.disposition != CreateDisposition::Open
            || self.file_mode != CreateFileMode::Ordinary
            || self.deletion != CreateDeletion::Retain
            || self.target_selection != CreateTargetSelection::NamedObject
            || self.oplock_policy != OplockCreatePolicy::Ordinary
            || self.require_writable_exclusive
            || !self.ea_length.is_empty()
            || requested & !(wdk_sys::FILE_READ_ATTRIBUTES | wdk_sys::SYNCHRONIZE) != 0
        {
            return Err(DriverError::NotSupported);
        }
        Ok(())
    }

    /// Returns the privilege protocol sealed with this create request.
    pub(super) const fn intent(self) -> CreateIntent {
        self.intent
    }

    /// `FILE_NO_EA_KNOWLEDGE` precludes opening files with required EAs.
    pub(crate) const fn no_ea_knowledge(self) -> bool {
        self.no_ea_knowledge
    }

    /// `FILE_DISALLOW_EXCLUSIVE` requires write permission when excluding readers.
    pub(crate) const fn require_writable_exclusive(self) -> bool {
        self.require_writable_exclusive
    }

    /// Access requested by the opener, before including any rights needed to reset a file.
    pub(crate) const fn desired_access(self) -> DesiredAccess {
        self.desired_access
    }

    /// Returns virtual access whose sharing must permit this existing-object operation.
    pub(crate) const fn existing_operation_required_access(self) -> wdk_sys::ACCESS_MASK {
        // Kernel paging setup owns its reset and cleanup; those operations do not add ordinary
        // handle DELETE or metadata rights to the Memory Manager's requested share contract.
        if matches!(self.file_mode, CreateFileMode::PagingFile) {
            return 0;
        }
        match self.disposition {
            CreateDisposition::Overwrite | CreateDisposition::OverwriteIf => {
                wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_WRITE_EA | wdk_sys::FILE_WRITE_ATTRIBUTES
            }
            CreateDisposition::Supersede => {
                wdk_sys::DELETE | wdk_sys::FILE_WRITE_EA | wdk_sys::FILE_WRITE_ATTRIBUTES
            }
            CreateDisposition::Open | CreateDisposition::Create | CreateDisposition::OpenIf => 0,
        }
    }

    /// Which operations the opener permits other handles to perform concurrently.
    pub(crate) const fn share_access(self) -> ShareAccess {
        self.share_access
    }

    /// Selects open, creation, truncation or replacement at the target name.
    pub(crate) const fn disposition(self) -> CreateDisposition {
        self.disposition
    }

    /// Kind constraint the resolved target must satisfy before the open can proceed.
    pub(crate) const fn target_requirement(self) -> CreateTargetRequirement {
        self.target_requirement
    }

    /// Unbuffered and write-through opens both require a flush before acknowledgment.
    pub(crate) const fn write_commitment(self) -> WriteCommitment {
        self.write_commitment
    }

    /// Whether transfers may use intermediate buffering on this handle.
    pub(crate) const fn transfer_buffering(self) -> CreateTransferBuffering {
        self.transfer_buffering
    }

    /// Determines how the open interacts with an existing oplock or requests a reservation.
    pub(crate) const fn oplock_policy(self) -> OplockCreatePolicy {
        self.oplock_policy
    }

    /// Selects asynchronous I/O or one of the two synchronous wait modes.
    pub(crate) const fn synchronization_mode(self) -> CreateSynchronizationMode {
        self.synchronization_mode
    }

    /// Determines whether the final reparse point is followed or opened directly.
    pub(crate) const fn reparse_point_mode(self) -> CreateReparsePointMode {
        self.reparse_point_mode
    }

    /// Selects path decoding or binary file-reference lookup for the supplied name.
    pub(crate) const fn name_interpretation(self) -> CreateNameInterpretation {
        self.name_interpretation
    }

    /// Identifies whether cleanup removes the link under handle or paging authority.
    pub(crate) const fn deletion(self) -> CreateDeletion {
        self.deletion
    }

    /// Byte count for the create-time EA list, independent of later EA updates.
    pub(crate) const fn ea_length(self) -> IrpBufferLength {
        self.ea_length
    }

    /// Returns whether kernel requestors may bypass target security evaluation.
    pub(crate) const fn access_check(self) -> CreateAccessCheck {
        self.access_check
    }

    /// Requested name comparison before applying per-directory policy.
    pub(crate) const fn name_case(self) -> NameCase {
        self.name_case
    }

    /// Distinguishes an open of the parent from an open of the named object.
    pub(crate) const fn target_selection(self) -> CreateTargetSelection {
        self.target_selection
    }

    /// Selects ordinary stream or fixed-allocation paging-file semantics.
    pub(crate) const fn file_mode(self) -> CreateFileMode {
        self.file_mode
    }

    /// Rejects valid create flags whose required filesystem protocol is not implemented.
    /// # Errors
    ///
    /// Returns not-supported instead of silently treating a special create as an ordinary open.
    pub(crate) fn validate_supported_flags(self) -> DriverResult<()> {
        self.unsupported_flags.validate()?;
        if matches!(self.file_mode, CreateFileMode::PagingFile)
            && (!matches!(self.target_selection, CreateTargetSelection::NamedObject)
                || matches!(self.target_requirement, CreateTargetRequirement::Directory)
                || !matches!(self.oplock_policy, OplockCreatePolicy::Ordinary))
        {
            return Err(DriverError::NotSupported);
        }
        Ok(())
    }
}

/// Allocation and I/O lifetime selected at the native create boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateFileMode {
    /// Ordinary handles, mapped sections, and Cache Manager writeback.
    Ordinary,
    /// Kernel paging setup owns initialization and a physically fixed prefix across extension.
    PagingFile,
}

/// Access-check policy carried by `IO_STACK_LOCATION::Flags`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateAccessCheck {
    /// Kernel-mode requestors may use their trusted access bypass.
    HonorRequestorMode,
    /// Evaluate access as user mode even for a kernel-mode requestor.
    ForceUserMode,
}

impl CreateAccessCheck {
    /// Decodes `SL_FORCE_ACCESS_CHECK`.
    fn from_stack_flags(flags: wdk_sys::UCHAR) -> Self {
        if stack_flag(flags, wdk_sys::SL_FORCE_ACCESS_CHECK) {
            Self::ForceUserMode
        } else {
            Self::HonorRequestorMode
        }
    }
}

/// Namespace object selected by a create request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateTargetSelection {
    /// Open or create the named object.
    NamedObject,
    /// Open the containing directory for the named final component.
    ParentDirectory,
}

impl CreateTargetSelection {
    /// Decodes `SL_OPEN_TARGET_DIRECTORY`.
    fn from_stack_flags(flags: wdk_sys::UCHAR) -> Self {
        if stack_flag(flags, wdk_sys::SL_OPEN_TARGET_DIRECTORY) {
            Self::ParentDirectory
        } else {
            Self::NamedObject
        }
    }
}

/// Special create modes that require protocols this filesystem does not expose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct UnsupportedCreateFlags {
    /// Name resolution requested the stop-on-symlink contract.
    stop_on_symlink: bool,
    /// Replacement requested read-only-attribute bypass semantics.
    ignore_readonly_attribute: bool,
}

impl UnsupportedCreateFlags {
    /// Captures every currently unsupported create stack flag.
    fn from_stack_flags(flags: wdk_sys::UCHAR) -> Self {
        Self {
            stop_on_symlink: stack_flag(flags, wdk_sys::SL_STOP_ON_SYMLINK),
            ignore_readonly_attribute: stack_flag(flags, wdk_sys::SL_IGNORE_READONLY_ATTRIBUTE),
        }
    }

    /// Requires an ordinary create request.
    /// # Errors
    ///
    /// Returns not-supported when the caller requires a special create protocol not implemented
    /// by this filesystem.
    const fn validate(self) -> DriverResult<()> {
        if self.stop_on_symlink || self.ignore_readonly_attribute {
            Err(DriverError::NotSupported)
        } else {
            Ok(())
        }
    }
}

/// Desired access requested by a create/open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DesiredAccess {
    /// Raw WDK access mask, retained for I/O Manager share-access accounting.
    raw: wdk_sys::ACCESS_MASK,
}

/// Access rights retained by a handle only after create authorization succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GrantedAccess {
    /// Concrete rights other than the separately scoped DELETE grant.
    other_rights: wdk_sys::ACCESS_MASK,
    /// A parent grant is valid only for the link originally opened.
    deletion: DeleteAccess,
    /// Volume-management privilege and positional write access captured at initial open.
    valid_data_length: ValidDataLengthAccess,
    /// Destination deletion authority fixed at the successful source open.
    namespace_replacement: NamespaceReplacementAccess,
}

/// How a source handle can authorize deletion of a destination during rename or hard linking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NamespaceReplacementAccess {
    /// Check target DELETE or parent FILE_DELETE_CHILD using the replacement requestor.
    CheckDescriptor,
    /// The source was opened for backup intent with an enabled restore privilege and a
    /// replacement-capable access right. This authority follows the handle through token changes.
    Restore,
}

impl NamespaceReplacementAccess {
    /// NTFS retains replacement authority when restore access covers data writes, attribute writes
    /// or deletion. Other rights granted by the privilege authorize the source open only.
    const RESTORE_OPEN_RIGHTS: u32 =
        wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_WRITE_ATTRIBUTES | wdk_sys::DELETE;

    /// Projects the privileged portion of a successful source open.
    pub(super) const fn from_restore_grant(granted: u32) -> Self {
        if granted & Self::RESTORE_OPEN_RIGHTS != 0 {
            Self::Restore
        } else {
            Self::CheckDescriptor
        }
    }
}

/// Initial-open authority required by explicit valid-data-length assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ValidDataLengthAccess {
    /// The captured subject lacked the privilege or FILE_WRITE_DATA.
    Denied,
    /// The captured subject held enabled SeManageVolumePrivilege and FILE_WRITE_DATA.
    Granted,
}

/// Owner-bound view of the Security Reference Monitor state for one active create.
#[derive(Debug)]
pub(crate) struct CreateAccessState<'owner> {
    /// I/O Manager-owned state retained by the active create IRP.
    pub(super) access_state: NonNull<wdk_sys::ACCESS_STATE>,
    /// Effective processor mode after `SL_FORCE_ACCESS_CHECK` is applied.
    pub(super) access_mode: wdk_sys::KPROCESSOR_MODE,
    /// Forced checks must not reuse rights cached during a trusted kernel-mode open.
    pub(super) access_check: CreateAccessCheck,
    /// Backup/restore rights are established by the captured native subject, never POSIX mode.
    pub(super) intent: CreateIntent,
    /// Backup read privilege applies only to dispositions that can open an existing file.
    pub(super) disposition: CreateDisposition,
    /// Prevents the state view from escaping its active completion-owner borrow.
    pub(super) owner: core::marker::PhantomData<&'owner mut wdk_sys::ACCESS_STATE>,
}

/// Privilege protocol for one create request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateIntent {
    /// Ordinary descriptor evaluation.
    Ordinary,
    /// Evaluate enabled backup/restore privileges before the remaining descriptor rights.
    BackupRestore,
}

impl CreateIntent {
    /// Decodes the Windows option without granting any privilege.
    const fn from_options(options: u32) -> Self {
        if options & wdk_sys::FILE_OPEN_FOR_BACKUP_INTENT != 0 {
            Self::BackupRestore
        } else {
            Self::Ordinary
        }
    }
}

/// Virtual access used to preflight an existing-object create operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ExistingOperationAccess {
    /// Raw WDK access mask checked without recording it as returned handle authority.
    raw: wdk_sys::ACCESS_MASK,
}

/// Write authority retained for one opened regular-file handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RegularFileWriteAccess {
    /// The handle was not opened for regular-file data writes.
    Denied,
    /// The handle may write only at the current end of file.
    AppendOnly,
    /// The handle may select an absolute, current, or end-of-file starting point.
    Positional,
}

/// Delete authority retained by one opened namespace handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeleteAccess {
    /// The handle was not opened with `DELETE` access.
    Denied,
    /// The right was granted independently of the parent.
    Granted,
    /// Only the originally authorized directory entry may be removed.
    ParentLink,
}

/// `FILE_WRITE_ATTRIBUTES` authority retained for one opened handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileAttributesWriteAccess {
    /// The handle cannot change file attributes or override read-only deletion protection.
    Denied,
    /// The handle was opened with `FILE_WRITE_ATTRIBUTES`.
    Granted,
}

impl DeleteAccess {
    /// Requires delete authority for a namespace mutation.
    /// # Errors
    ///
    /// Returns access denied when the opened handle lacks `DELETE`.
    pub(crate) const fn require(self) -> DriverResult<()> {
        match self {
            Self::Denied => Err(DriverError::AccessDenied),
            Self::Granted | Self::ParentLink => Ok(()),
        }
    }
}

impl DesiredAccess {
    /// Wraps the raw WDK access mask.
    pub(super) const fn from_raw(raw: wdk_sys::ACCESS_MASK) -> Self {
        Self { raw }
    }

    /// Returns the requested WDK access mask for create authorization.
    pub(crate) const fn as_raw(self) -> wdk_sys::ACCESS_MASK {
        self.raw
    }

    /// Returns whether the request includes every selected access bit.
    pub(crate) const fn requests(self, mask: wdk_sys::ACCESS_MASK) -> bool {
        self.raw & mask == mask
    }
}

/// Data, metadata, traverse, execution, standard read and synchronization rights only.
const READ_ONLY_RIGHTS: wdk_sys::ACCESS_MASK =
    wdk_sys::FILE_GENERIC_READ | wdk_sys::FILE_GENERIC_EXECUTE;

impl GrantedAccess {
    /// Checks the complete concrete grant, including previous and privileged rights.
    /// # Errors
    /// Rejects any right outside the read/execute set before share or oplock admission.
    pub(crate) fn require_read_only(self) -> DriverResult<()> {
        if map_file_generic_access(self.as_raw()) & !READ_ONLY_RIGHTS != 0 {
            return Err(ext4_core::Error::ReadOnlyFilesystem.into());
        }
        Ok(())
    }

    /// Removes every right that a read-only mount cannot honor.
    pub(crate) const fn limited_to_read_only(self) -> Self {
        Self::from_authorized(
            self.as_raw() & READ_ONLY_RIGHTS,
            ValidDataLengthAccess::Denied,
            self.namespace_replacement,
        )
    }

    /// Removes the rights that a read-only object withholds from a maximum request
    /// (MS-FSA 2.1.5.1.2.1 step 3.1.2). Other rights and their origin are unchanged.
    pub(crate) const fn without_data_writes(self) -> Self {
        Self {
            other_rights: self.other_rights
                & !(wdk_sys::FILE_WRITE_DATA
                    | wdk_sys::FILE_APPEND_DATA
                    | wdk_sys::FILE_DELETE_CHILD),
            valid_data_length: ValidDataLengthAccess::Denied,
            ..self
        }
    }

    /// Constructs concrete rights after the access-check boundary authorizes them.
    pub(super) const fn from_authorized(
        raw: wdk_sys::ACCESS_MASK,
        valid_data_length: ValidDataLengthAccess,
        namespace_replacement: NamespaceReplacementAccess,
    ) -> Self {
        Self {
            other_rights: raw & !wdk_sys::DELETE,
            deletion: if raw & wdk_sys::DELETE == 0 {
                DeleteAccess::Denied
            } else {
                DeleteAccess::Granted
            },
            valid_data_length,
            namespace_replacement,
        }
    }

    /// Returns the WDK mask used for share-access accounting.
    pub(crate) const fn as_raw(self) -> wdk_sys::ACCESS_MASK {
        self.other_rights
            | match self.deletion {
                DeleteAccess::Denied => 0,
                DeleteAccess::Granted | DeleteAccess::ParentLink => wdk_sys::DELETE,
            }
    }

    /// Returns the initial-open privilege captured for explicit VDL assignment.
    pub(crate) const fn valid_data_length_access(self) -> ValidDataLengthAccess {
        self.valid_data_length
    }

    /// Returns the replacement policy carried by this source handle.
    pub(crate) const fn namespace_replacement(self) -> NamespaceReplacementAccess {
        self.namespace_replacement
    }

    /// Adds rights needed only while preflighting an existing-object operation.
    pub(crate) const fn including_for_operation(
        self,
        required: wdk_sys::ACCESS_MASK,
    ) -> ExistingOperationAccess {
        ExistingOperationAccess {
            raw: self.as_raw() | required,
        }
    }

    /// Projects authorized Windows rights into regular-file write authority.
    pub(crate) const fn regular_file_write_access(self) -> RegularFileWriteAccess {
        if self.contains(wdk_sys::FILE_WRITE_DATA) {
            RegularFileWriteAccess::Positional
        } else if self.contains(wdk_sys::FILE_APPEND_DATA) {
            RegularFileWriteAccess::AppendOnly
        } else {
            RegularFileWriteAccess::Denied
        }
    }

    /// Projects authorized `DELETE` into retained per-handle authority.
    pub(crate) const fn delete_access(self) -> DeleteAccess {
        self.deletion
    }

    /// Projects authorized `FILE_WRITE_ATTRIBUTES` into retained authority.
    pub(crate) const fn file_attributes_write_access(self) -> FileAttributesWriteAccess {
        if self.contains(wdk_sys::FILE_WRITE_ATTRIBUTES) {
            FileAttributesWriteAccess::Granted
        } else {
            FileAttributesWriteAccess::Denied
        }
    }

    /// Returns whether all selected access bits are present.
    const fn contains(self, mask: wdk_sys::ACCESS_MASK) -> bool {
        self.as_raw() & mask == mask
    }
}

impl CreateAccessState<'_> {
    /// The current access state owns the subject until terminal create completion.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "field projection into I/O Manager storage avoids borrowing the mutable privilege list during token checks"
    )]
    fn subject_context(&self) -> *mut wdk_sys::SECURITY_SUBJECT_CONTEXT {
        unsafe {
            // SAFETY: The lifetime of this state view is bounded by the active create IRP.
            core::ptr::addr_of_mut!((*self.access_state.as_ptr()).SubjectSecurityContext)
        }
    }

    /// Maps the effective captured token's user and primary group before preparing a new inode.
    /// # Errors
    /// Preserves token-query failure in `SecurityCheckFailed`. Out-of-range lengths violate
    /// the capture contract; malformed SIDs and unmapped principals fail before inode creation.
    /// The host stub returns `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the native token boundary returns bounded copied SIDs from the retained subject"
        )
    )]
    pub(crate) fn creator_identity(
        &mut self,
        map: &ext4_security::IdentityMap,
    ) -> DriverResult<ext4_core::Ext4Owner> {
        #[cfg(not(test))]
        {
            let subject = self.subject_context();
            let (user, group) = unsafe {
                // SAFETY: This create IRP retains its original unlocked subject throughout the query.
                crate::security_descriptor::subject_sids(subject)?
            };
            Ok(map.creator(user, group)?)
        }
        #[cfg(test)]
        {
            let _map = map;
            Err(DriverError::NotSupported)
        }
    }

    /// Returns whether path traversal must be checked directory by directory.
    #[expect(
        unsafe_code,
        reason = "the active create owner uniquely retains ACCESS_STATE observation for this bounded call"
    )]
    pub(crate) fn requires_traverse_checks(&self) -> bool {
        let state = unsafe {
            // SAFETY: The active create IRP retains the non-null ACCESS_STATE for this view.
            self.access_state.as_ref()
        };
        state.Flags & wdk_sys::TOKEN_HAS_TRAVERSE_PRIVILEGE == 0
    }

    /// Computes the provisional share and handle grant. Only successful create completion may
    /// publish it to ACCESS_STATE, as a retry can resolve a different link or parent.
    /// # Errors
    ///
    /// Rejects an unrepresentable kernel-mode constant. A required descriptor check can fail
    /// while preparing privilege storage, evaluating access or recording privilege use, before
    /// the resulting handle mask is published.
    #[expect(
        unsafe_code,
        reason = "the access-state mutation and Security Reference Monitor call are confined to the active create owner"
    )]
    pub(crate) fn authorize_requested(
        &mut self,
        descriptor: SecurityDescriptorRef<'_>,
        requested: DesiredAccess,
        parent: Option<SecurityDescriptorRef<'_>>,
        operation: u32,
    ) -> DriverResult<GrantedAccess> {
        let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        if self.access_mode == kernel_mode {
            let previous = unsafe {
                // SAFETY: This create IRP retains the original I/O Manager grant across retries.
                self.access_state.as_ref().PreviouslyGrantedAccess
            };
            let granted = trusted_kernel_access(requested.as_raw()) | previous;
            return Ok(GrantedAccess::from_authorized(
                granted,
                self.valid_data_length_access(granted),
                NamespaceReplacementAccess::CheckDescriptor,
            ));
        }

        let (desired, previously_granted) = unsafe {
            // SAFETY: Snapshot fields before the native check; no reference is retained across
            // the call that may update the ACCESS_STATE privilege set.
            let state = self.access_state.as_ref();
            match self.access_check {
                CreateAccessCheck::HonorRequestorMode => (
                    map_file_generic_access(state.RemainingDesiredAccess),
                    map_file_generic_access(state.PreviouslyGrantedAccess),
                ),
                CreateAccessCheck::ForceUserMode => (
                    map_file_generic_access(requested.as_raw() | state.RemainingDesiredAccess),
                    0,
                ),
            }
        };
        // A grant on the selected parent applies only to this attempt. Supersede's
        // operation-only DELETE never expands the returned handle.
        let link_rights = self.link_rights(parent, descriptor, desired | operation)?;
        self.authorize_operation(descriptor, operation & !link_rights)?;
        let selected = if desired & wdk_sys::MAXIMUM_ALLOWED != 0 {
            link_rights
        } else {
            desired & link_rights
        };
        let from_parent = selected & !previously_granted & wdk_sys::DELETE != 0;
        let previously_granted = previously_granted | selected;
        let desired = desired & !selected;
        let (granted, namespace_replacement) = if desired == 0
            && (self.intent == CreateIntent::Ordinary
                || previously_granted & NamespaceReplacementAccess::RESTORE_OPEN_RIGHTS == 0)
        {
            (
                previously_granted,
                NamespaceReplacementAccess::CheckDescriptor,
            )
        } else {
            self.check(descriptor, desired, previously_granted)?
        };
        let mask = previously_granted | granted;
        let mut grant = GrantedAccess::from_authorized(
            mask,
            self.valid_data_length_access(mask),
            namespace_replacement,
        );
        if from_parent && namespace_replacement != NamespaceReplacementAccess::Restore {
            grant.deletion = DeleteAccess::ParentLink;
        }
        Ok(grant)
    }

    /// Grants a new object's first handle everything it asked for once its directory admitted the
    /// name (MS-FSA 2.1.5.1.1 step 17). The new descriptor does not constrain this handle.
    /// # Errors
    ///
    /// Denies system-list access without the security privilege. Native failures propagate.
    #[expect(
        unsafe_code,
        reason = "the access-state observation is confined to the active create owner"
    )]
    pub(crate) fn authorize_new_object(
        &mut self,
        directory: SecurityDescriptorRef<'_>,
    ) -> DriverResult<GrantedAccess> {
        let (desired, previous) = unsafe {
            // SAFETY: This create IRP retains ACCESS_STATE; no reference outlives the snapshot.
            let state = self.access_state.as_ref();
            (
                map_file_generic_access(state.RemainingDesiredAccess),
                map_file_generic_access(state.PreviouslyGrantedAccess),
            )
        };
        let rights = if desired & wdk_sys::MAXIMUM_ALLOWED != 0 {
            (desired & !wdk_sys::MAXIMUM_ALLOWED) | wdk_sys::FILE_ALL_ACCESS
        } else {
            desired
        };
        self.authorize_operation(
            directory,
            rights & !previous & wdk_sys::ACCESS_SYSTEM_SECURITY,
        )?;
        let granted = previous | rights;
        let namespace_replacement = if self.intent == CreateIntent::Ordinary {
            NamespaceReplacementAccess::CheckDescriptor
        } else {
            // A restore operation keeps its privileged authority over later replacement.
            match self.check(directory, rights, previous) {
                Ok((_, replacement)) => replacement,
                Err(DriverError::SecurityCheckFailed(wdk_sys::STATUS_ACCESS_DENIED)) => {
                    NamespaceReplacementAccess::CheckDescriptor
                }
                Err(error) => return Err(error),
            }
        };
        Ok(GrantedAccess::from_authorized(
            granted,
            self.valid_data_length_access(granted),
            namespace_replacement,
        ))
    }

    /// Builds the stored descriptor of a new child from its directory, the descriptor supplied
    /// by the creator and the creator's token.
    /// # Errors
    ///
    /// Preserves the native refusal of an owner or system list that the creator cannot assign.
    /// Host fixtures return `NotSupported`.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the active create retains the captured descriptor and the unlocked subject"
        )
    )]
    pub(crate) fn assign_descriptor(
        &self,
        directory: &ext4_security::NtDescriptor,
        kind: ext4_security::ChildKind,
    ) -> DriverResult<ext4_security::NtDescriptor> {
        #[cfg(not(test))]
        {
            let explicit = unsafe {
                // SAFETY: The active create IRP retains the non-null ACCESS_STATE for this view.
                self.access_state.as_ref()
            }
            .SecurityDescriptor;
            unsafe {
                // SAFETY: The I/O Manager captured any explicit descriptor into ACCESS_STATE,
                // which this create IRP retains together with its unlocked subject.
                crate::kernel::security_object::create(
                    directory,
                    explicit,
                    kind == ext4_security::ChildKind::Directory,
                    self.subject_context(),
                )
            }
        }
        #[cfg(test)]
        {
            core::hint::black_box((directory, kind));
            Err(DriverError::NotSupported)
        }
    }

    /// Grants rights for a named entry only, never `FILE_DELETE_CHILD` on the child.
    /// # Errors
    /// A monitor failure must not be interpreted as an ordinary maximum-rights omission.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the current create retains the unlocked subject while evaluating this resolved link"
        )
    )]
    fn link_rights(
        &self,
        parent: Option<SecurityDescriptorRef<'_>>,
        child: SecurityDescriptorRef<'_>,
        desired: u32,
    ) -> DriverResult<u32> {
        let Some(parent) = parent else {
            return Ok(0);
        };
        #[cfg(not(test))]
        {
            unsafe {
                // SAFETY: The active create owns its captured subject. Both policies were
                // resolved together before taking any token lock.
                parent.link_rights(self.subject_context(), child, desired)
            }
        }
        #[cfg(test)]
        {
            core::hint::black_box((parent, child, desired));
            Err(DriverError::NotSupported)
        }
    }

    /// Captures the original subject's privilege rather than a later actor thread's token.
    #[cfg_attr(
        not(test),
        expect(
            unsafe_code,
            reason = "the create IRP owns its captured subject throughout the locked privilege check"
        )
    )]
    fn valid_data_length_access(&self, granted: wdk_sys::ACCESS_MASK) -> ValidDataLengthAccess {
        if granted & wdk_sys::FILE_WRITE_DATA == 0 {
            return ValidDataLengthAccess::Denied;
        }
        #[cfg(not(test))]
        {
            let subject = unsafe {
                // SAFETY: The pending create owns ACCESS_STATE through this synchronous call.
                core::ptr::addr_of_mut!((*self.access_state.as_ptr()).SubjectSecurityContext)
            };
            let mut required = wdk_sys::PRIVILEGE_SET {
                PrivilegeCount: 1,
                Control: wdk_sys::PRIVILEGE_SET_ALL_NECESSARY,
                Privilege: [wdk_sys::LUID_AND_ATTRIBUTES {
                    Luid: wdk_sys::LUID {
                        LowPart: wdk_sys::SE_MANAGE_VOLUME_PRIVILEGE,
                        HighPart: 0,
                    },
                    Attributes: 0,
                }],
            };
            unsafe {
                // SAFETY: The retained create owns this captured subject until the balanced unlock.
                ffi::SeLockSubjectContext(subject);
            }
            let enabled = unsafe {
                // SAFETY: The same subject is locked, and required is exclusive fixed local storage.
                ffi::SePrivilegeCheck(&mut required, subject, self.access_mode) != 0
            };
            unsafe {
                // SAFETY: All privilege observation has ended; this balances the preceding lock.
                ffi::SeUnlockSubjectContext(subject);
            }
            if enabled {
                return ValidDataLengthAccess::Granted;
            }
        }
        ValidDataLengthAccess::Denied
    }

    /// Checks operation-only rights without turning them into returned handle authority.
    /// # Errors
    ///
    /// Zero rights need no check. For nonzero rights, an invalid kernel-mode constant violates
    /// an invariant. Kernel callers bypass the descriptor; other callers propagate the check
    /// and privilege-recording failures.
    pub(crate) fn authorize_operation(
        &mut self,
        descriptor: SecurityDescriptorRef<'_>,
        required: wdk_sys::ACCESS_MASK,
    ) -> DriverResult<()> {
        if required == 0 {
            return Ok(());
        }
        let kernel_mode = wdk_sys::KPROCESSOR_MODE::try_from(wdk_sys::_MODE::KernelMode)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        if self.access_mode == kernel_mode {
            return Ok(());
        }
        self.check(descriptor, required, 0).map(|_| ())
    }

    /// Checks one descriptor against a single locked subject. The lock spans every probe;
    /// returned privilege sets are released even if publication to `ACCESS_STATE` fails.
    /// # Errors
    ///
    /// Reports privilege storage failure, denial, monitor failure or failed privilege append.
    /// An incomplete successful grant violates an invariant. A refused check with no failing
    /// status maps to `STATUS_INTERNAL_ERROR`.
    #[cfg(not(test))]
    #[expect(
        unsafe_code,
        reason = "the create IRP retains ACCESS_STATE through subject locking, native checks and privilege publication; the owner must free each returned set exactly once"
    )]
    fn check(
        &mut self,
        descriptor: SecurityDescriptorRef<'_>,
        desired: wdk_sys::ACCESS_MASK,
        previously_granted: wdk_sys::ACCESS_MASK,
    ) -> DriverResult<(wdk_sys::ACCESS_MASK, NamespaceReplacementAccess)> {
        let mapping = unsafe {
            // SAFETY: The I/O Manager owns the immutable file-object generic mapping for the
            // running kernel; this actor calls the security monitor at PASSIVE_LEVEL.
            ffi::IoGetFileObjectGenericMapping()
        };
        unsafe {
            // SAFETY: This owner exclusively retains ACCESS_STATE and the WDK mapping remains
            // valid through both this preparation and the access check below.
            ffi::SeSetAccessStateGenericMapping(self.access_state.as_ptr(), mapping);
        }
        // Reserve privilege ownership before locking the subject or evaluating authority.
        let mut privilege_sets = DriverVec::try_with_capacity(
            ext4_security::MAXIMUM_CANDIDATES
                .len()
                .checked_add(1)
                .ok_or(DriverError::InvalidBufferSize)?,
        )?;
        let context = unsafe {
            // SAFETY: The live IRP retains this owner-bound ACCESS_STATE throughout all checks.
            core::ptr::addr_of_mut!((*self.access_state.as_ptr()).SubjectSecurityContext)
        };
        unsafe {
            // SAFETY: Context belongs to the retained ACCESS_STATE; all probes share this lock.
            ffi::SeLockSubjectContext(context);
        }
        let mut backup_privileges = wdk_sys::INITIAL_PRIVILEGE_SET::default();
        let backup_granted = if self.intent == CreateIntent::BackupRestore {
            unsafe {
                // SAFETY: The same captured subject is locked for this create; local fixed
                // privilege storage can hold both backup and restore usage records.
                check_create_privileges(
                    context,
                    self.access_mode,
                    // The I/O Manager can grant a restore right before handing off the create.
                    // Include those rights in the locked check that establishes handle authority.
                    CreatePrivilegeAccess::for_request(
                        self.disposition,
                        desired
                            | (previously_granted
                                & NamespaceReplacementAccess::RESTORE_OPEN_RIGHTS),
                    ),
                    &mut backup_privileges,
                )
            }
        } else {
            0
        };
        let mut probe = |wanted: u32, previous: u32| {
            let prepared = descriptor.prepare(wanted & !previous)?;
            let mut privileges: wdk_sys::PPRIVILEGE_SET = core::ptr::null_mut();
            let mut granted = 0;
            let mut status = wdk_sys::STATUS_ACCESS_DENIED;
            let allowed = unsafe {
                // SAFETY: Every pointer names live storage.
                // The same descriptor, mapping and locked subject are retained for every probe.
                ffi::SeAccessCheck(
                    prepared.as_ptr(),
                    context,
                    1,
                    wanted,
                    previous,
                    core::ptr::addr_of_mut!(privileges),
                    mapping,
                    self.access_mode,
                    core::ptr::addr_of_mut!(granted),
                    core::ptr::addr_of_mut!(status),
                )
            };
            if !privileges.is_null() {
                if allowed != 0 {
                    if let Err(error) = privilege_sets.push_reserved_owned(privileges) {
                        unsafe {
                            // SAFETY: The failed insertion leaves this returned allocation owned here.
                            ffi::SeFreePrivileges(privileges);
                        }
                        return Err(error.into_parts().0);
                    }
                } else {
                    unsafe {
                        // SAFETY: Failed checks cannot transfer privilege ownership to the handle.
                        ffi::SeFreePrivileges(privileges);
                    }
                }
            }
            if allowed != 0 {
                if wanted & !(granted | previous | wdk_sys::MAXIMUM_ALLOWED) != 0 {
                    return Err(DriverError::InternalInvariantViolation);
                }
                return Ok(ext4_security::AccessDecision::Granted(granted));
            }
            if status == wdk_sys::STATUS_ACCESS_DENIED
                || status == wdk_sys::STATUS_PRIVILEGE_NOT_HELD
            {
                Ok(ext4_security::AccessDecision::Denied(status))
            } else {
                // Token, resource and monitor failures are not ordinary missing candidate rights.
                Err(DriverError::SecurityCheckFailed(if status < 0 {
                    status
                } else {
                    wdk_sys::STATUS_INTERNAL_ERROR
                }))
            }
        };
        let previous = previously_granted | backup_granted;
        let result = if descriptor.is_complete_policy() && desired != 0 {
            probe(desired, previous)
        } else {
            ext4_security::evaluate_access(desired, previous, probe)
        };
        unsafe {
            // SAFETY: Balances the single lock after all required and exploratory checks finish.
            ffi::SeUnlockSubjectContext(context);
        }
        let mut append_failure = None;
        if backup_privileges.PrivilegeCount != 0
            && matches!(result, Ok(ext4_security::AccessDecision::Granted(_)))
        {
            let status = unsafe {
                // SAFETY: Native evaluation initialized the bounded privilege prefix, and
                // INITIAL_PRIVILEGE_SET has the required variable PRIVILEGE_SET layout.
                ffi::SeAppendPrivileges(
                    self.access_state.as_ptr(),
                    core::ptr::from_mut(&mut backup_privileges).cast(),
                )
            };
            if status < 0 {
                append_failure = Some(DriverError::PrivilegeRecordingFailed(status));
            }
        }
        for privileges in privilege_sets.iter().copied() {
            if matches!(result, Ok(ext4_security::AccessDecision::Granted(_)))
                && append_failure.is_none()
            {
                let status = unsafe {
                    // SAFETY: This returned privilege set remains owned until the balanced free.
                    ffi::SeAppendPrivileges(self.access_state.as_ptr(), privileges)
                };
                if status < 0 {
                    append_failure = Some(DriverError::PrivilegeRecordingFailed(status));
                }
            }
            unsafe {
                // SAFETY: Every successful insertion transfers one allocation to this cleanup loop.
                ffi::SeFreePrivileges(privileges);
            }
        }
        if let Some(error) = append_failure {
            return Err(error);
        }
        match result? {
            ext4_security::AccessDecision::Granted(mask) => Ok((
                mask,
                NamespaceReplacementAccess::from_restore_grant(backup_granted & mask),
            )),
            ext4_security::AccessDecision::Denied(status) => {
                Err(DriverError::SecurityCheckFailed(status))
            }
        }
    }

    /// Kernel token checks cannot run in the user-mode unit-test process.
    /// # Errors
    ///
    /// Always returns not-supported; a unit-test process cannot grant kernel token authority.
    #[cfg(test)]
    fn check(
        &mut self,
        _descriptor: SecurityDescriptorRef<'_>,
        _desired: wdk_sys::ACCESS_MASK,
        _previously_granted: wdk_sys::ACCESS_MASK,
    ) -> DriverResult<(wdk_sys::ACCESS_MASK, NamespaceReplacementAccess)> {
        Err(DriverError::NotSupported)
    }
}

/// Specific rights requested from each enabled Windows create privilege.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CreatePrivilegeAccess {
    /// Backup can satisfy read/traverse rights only when opening an existing object is possible.
    backup: u32,
    /// Restore can satisfy write, deletion and security rights for every disposition.
    restore: u32,
}

impl CreatePrivilegeAccess {
    /// Selects privilege rights without performing token checks or granting handle authority.
    fn for_request(disposition: CreateDisposition, desired: u32) -> Self {
        const BACKUP: u32 = wdk_sys::READ_CONTROL
            | wdk_sys::ACCESS_SYSTEM_SECURITY
            | wdk_sys::FILE_GENERIC_READ
            | wdk_sys::FILE_TRAVERSE;
        const RESTORE: u32 = wdk_sys::WRITE_DAC
            | wdk_sys::WRITE_OWNER
            | wdk_sys::ACCESS_SYSTEM_SECURITY
            | wdk_sys::FILE_GENERIC_WRITE
            | wdk_sys::DELETE;
        let requested = |rights| {
            if desired & wdk_sys::MAXIMUM_ALLOWED != 0 {
                rights
            } else {
                desired & rights
            }
        };
        Self {
            backup: if matches!(
                disposition,
                CreateDisposition::Open
                    | CreateDisposition::OpenIf
                    | CreateDisposition::OverwriteIf
            ) {
                requested(BACKUP)
            } else {
                0
            },
            restore: requested(RESTORE),
        }
    }
}

/// Checks the locked subject and retains exact privilege-use records for later ACCESS_STATE publication.
/// # Safety
/// The create owner must retain and lock `subject` through both native checks at PASSIVE_LEVEL.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the create owner retains the locked native subject and local privilege records"
)]
unsafe fn check_create_privileges(
    subject: *mut wdk_sys::SECURITY_SUBJECT_CONTEXT,
    mode: wdk_sys::KPROCESSOR_MODE,
    requested: CreatePrivilegeAccess,
    used: &mut wdk_sys::INITIAL_PRIVILEGE_SET,
) -> u32 {
    *used = wdk_sys::INITIAL_PRIVILEGE_SET::default();
    used.Control = wdk_sys::PRIVILEGE_SET_ALL_NECESSARY;
    let mut granted = 0;
    for (privilege, rights) in [
        (wdk_sys::SE_BACKUP_PRIVILEGE, requested.backup),
        (wdk_sys::SE_RESTORE_PRIVILEGE, requested.restore),
    ] {
        if rights == 0 {
            continue;
        }
        let mut required = wdk_sys::PRIVILEGE_SET {
            PrivilegeCount: 1,
            Control: wdk_sys::PRIVILEGE_SET_ALL_NECESSARY,
            Privilege: [wdk_sys::LUID_AND_ATTRIBUTES {
                Luid: wdk_sys::LUID {
                    LowPart: privilege,
                    HighPart: 0,
                },
                Attributes: 0,
            }],
        };
        let enabled = unsafe {
            // SAFETY: The caller retains the locked subject; required is exclusive local storage.
            ffi::SePrivilegeCheck(&mut required, subject, mode)
        };
        if enabled != 0 {
            let index = usize::try_from(used.PrivilegeCount).unwrap_or_else(|_| {
                crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            });
            let output = used.Privilege.get_mut(index).unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            });
            *output = required.Privilege.first().copied().unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            });
            used.PrivilegeCount = used.PrivilegeCount.checked_add(1).unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::file_control_block_ownership_corruption().bugcheck()
            });
            granted |= rights;
        }
    }
    granted
}

/// Expands maximum rights only for a trusted kernel-mode bypass.
const fn trusted_kernel_access(raw: wdk_sys::ACCESS_MASK) -> wdk_sys::ACCESS_MASK {
    let mapped = map_file_generic_access(raw);
    if mapped & wdk_sys::MAXIMUM_ALLOWED != 0 {
        (mapped & !wdk_sys::MAXIMUM_ALLOWED) | wdk_sys::FILE_ALL_ACCESS
    } else {
        mapped
    }
}

/// Maps generic file rights while leaving MAXIMUM_ALLOWED for the descriptor-based access check.
pub(super) const fn map_file_generic_access(raw: wdk_sys::ACCESS_MASK) -> wdk_sys::ACCESS_MASK {
    let mut mapped = raw;
    if mapped & wdk_sys::GENERIC_READ != 0 {
        mapped = (mapped & !wdk_sys::GENERIC_READ) | wdk_sys::FILE_GENERIC_READ;
    }
    if mapped & wdk_sys::GENERIC_WRITE != 0 {
        mapped = (mapped & !wdk_sys::GENERIC_WRITE) | wdk_sys::FILE_GENERIC_WRITE;
    }
    if mapped & wdk_sys::GENERIC_EXECUTE != 0 {
        mapped = (mapped & !wdk_sys::GENERIC_EXECUTE) | wdk_sys::FILE_GENERIC_EXECUTE;
    }
    if mapped & wdk_sys::GENERIC_ALL != 0 {
        mapped = (mapped & !wdk_sys::GENERIC_ALL) | wdk_sys::FILE_ALL_ACCESS;
    }
    mapped
}

impl ExistingOperationAccess {
    /// Returns the WDK access mask for `IoCheckLinkShareAccess`.
    pub(crate) const fn as_raw(self) -> wdk_sys::ACCESS_MASK {
        self.raw
    }
}

/// Share access requested by a create/open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ShareAccess {
    /// Raw WDK share mask widened for I/O Manager share-access accounting.
    raw: wdk_sys::ULONG,
}

impl ShareAccess {
    /// Decodes the raw WDK share mask.
    /// # Errors
    ///
    /// Returns an error when `raw` contains bits outside the Windows file-share mask.
    pub(super) fn from_raw(raw: wdk_sys::USHORT) -> Result<Self, DriverError> {
        if raw & !FILE_SHARE_ACCESS_MASK != 0 {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self {
            raw: wdk_sys::ULONG::from(raw),
        })
    }

    /// Returns the WDK share mask for `IoCheckLinkShareAccess`.
    pub(crate) const fn as_ulong(self) -> wdk_sys::ULONG {
        self.raw
    }
}

/// Requested create disposition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateDisposition {
    /// Open only if the path exists.
    Open,
    /// Create only if the path is absent.
    Create,
    /// Open existing or create absent.
    OpenIf,
    /// Truncate an existing regular file.
    Overwrite,
    /// Truncate an existing regular file or create an absent object.
    OverwriteIf,
    /// Replace an existing regular file's data or create an absent object.
    Supersede,
}

/// Current sharing observation used only to select the create oplock break protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateSharingCheck {
    /// The eventual share claim still requires independent admission.
    Compatible,
    /// A handle-caching oplock must be allowed to release conflicting opens.
    Conflict,
}

impl CreateDisposition {
    /// A missing final component can become a new inode only for these dispositions.
    pub(crate) const fn allows_creation(self) -> bool {
        match self {
            Self::Open | Self::Overwrite => false,
            Self::Create | Self::OpenIf | Self::OverwriteIf | Self::Supersede => true,
        }
    }

    /// Reads the disposition from the high byte of `Create.Options`.
    /// # Errors
    ///
    /// Returns `InvalidParameter` if the high byte is not one of the six dispositions.
    fn from_options(options: wdk_sys::ULONG) -> Result<Self, DriverError> {
        match options >> CREATE_DISPOSITION_SHIFT {
            FILE_OPEN_DISPOSITION => Ok(Self::Open),
            FILE_CREATE_DISPOSITION => Ok(Self::Create),
            FILE_OPEN_IF_DISPOSITION => Ok(Self::OpenIf),
            FILE_SUPERSEDE_DISPOSITION => Ok(Self::Supersede),
            FILE_OVERWRITE_DISPOSITION => Ok(Self::Overwrite),
            FILE_OVERWRITE_IF_DISPOSITION => Ok(Self::OverwriteIf),
            _ => Err(DriverError::InvalidParameter),
        }
    }

    /// Validates create-disposition and target-kind combinations before path lookup.
    /// # Errors
    ///
    /// Returns an error when a destructive file disposition is combined with
    /// `FILE_DIRECTORY_FILE`.
    fn validate_target_requirement(self, requirement: CreateTargetRequirement) -> DriverResult<()> {
        if matches!(requirement, CreateTargetRequirement::Directory)
            && matches!(self, Self::Overwrite | Self::OverwriteIf | Self::Supersede)
        {
            return Err(DriverError::InvalidParameter);
        }
        Ok(())
    }
}

/// File-vs-directory target requirement requested by create options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateTargetRequirement {
    /// Caller accepts a file, symlink, or directory.
    Any,
    /// Caller requires a directory target.
    Directory,
    /// Caller requires a non-directory target.
    NonDirectory,
}

/// Requested file data transfer buffering for a newly opened handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateTransferBuffering {
    /// No direct-transfer constraints were requested.
    IntermediateAllowed,
    /// Caller requested `FILE_NO_INTERMEDIATE_BUFFERING`.
    NoIntermediate,
}

/// Create-time behavior when the named stream has, or will reserve, an oplock relationship.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OplockCreatePolicy {
    /// Use the ordinary oplock break-and-wait protocol.
    Ordinary,
    /// Complete with the Windows alternate success status instead of waiting for a break.
    CompleteIfOplocked,
    /// Refuse the create rather than breaking an existing oplock.
    RequireUnbrokenOplock,
    /// Reserve the atomic filter-oplock acquisition protocol for this exact metadata-only open.
    ReserveFilter,
}

impl OplockCreatePolicy {
    /// Normalizes the mutually exclusive create flags and validates filter-reservation access.
    /// # Errors
    ///
    /// Returns invalid-parameter for ambiguous flags or a reserve-filter request whose exact
    /// desired/share contract cannot be honored.
    pub(super) fn decode(
        options: wdk_sys::ULONG,
        desired_access: DesiredAccess,
        share_access: ShareAccess,
    ) -> DriverResult<Self> {
        let complete = create_option_selected(options, wdk_sys::FILE_COMPLETE_IF_OPLOCKED);
        let require = create_option_selected(options, wdk_sys::FILE_OPEN_REQUIRING_OPLOCK);
        let reserve = create_option_selected(options, wdk_sys::FILE_RESERVE_OPFILTER);
        if [complete, require, reserve]
            .into_iter()
            .filter(|selected| *selected)
            .nth(1)
            .is_some()
        {
            return Err(DriverError::InvalidParameter);
        }
        if reserve {
            if desired_access.as_raw() != wdk_sys::FILE_READ_ATTRIBUTES
                || share_access.as_ulong() != wdk_sys::ULONG::from(FILE_SHARE_ACCESS_MASK)
            {
                return Err(DriverError::InvalidParameter);
            }
            Ok(Self::ReserveFilter)
        } else if require {
            Ok(Self::RequireUnbrokenOplock)
        } else if complete {
            Ok(Self::CompleteIfOplocked)
        } else {
            Ok(Self::Ordinary)
        }
    }
}

/// Requested per-handle synchronous I/O mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateSynchronizationMode {
    /// No synchronous file-position context was requested.
    Asynchronous,
    /// Synchronous I/O with alertable waits.
    SynchronousAlert,
    /// Synchronous I/O with non-alertable waits.
    SynchronousNonAlert,
}

impl CreateSynchronizationMode {
    /// Decodes synchronous I/O create options.
    /// # Errors
    ///
    /// Rejects both synchronous modes together, or either mode without `SYNCHRONIZE` access.
    fn from_options(options: wdk_sys::ULONG, desired_access: DesiredAccess) -> DriverResult<Self> {
        let alert = create_option_selected(options, wdk_sys::FILE_SYNCHRONOUS_IO_ALERT);
        let nonalert = create_option_selected(options, wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT);
        match (alert, nonalert) {
            (true, true) => Err(DriverError::InvalidParameter),
            (true, false) => Self::synchronized(desired_access, Self::SynchronousAlert),
            (false, true) => Self::synchronized(desired_access, Self::SynchronousNonAlert),
            (false, false) => Ok(Self::Asynchronous),
        }
    }

    /// Returns a synchronous mode after validating the access mask.
    /// # Errors
    ///
    /// Returns an error when the caller omitted `SYNCHRONIZE`.
    fn synchronized(desired_access: DesiredAccess, mode: Self) -> DriverResult<Self> {
        if !desired_access.requests(wdk_sys::SYNCHRONIZE) {
            return Err(DriverError::InvalidParameter);
        }
        Ok(mode)
    }
}

/// Requested reparse-point handling for an existing final path component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateReparsePointMode {
    /// Use normal reparse processing for final reparse points.
    ResolveFinalTarget,
    /// Open the final reparse point itself.
    OpenFinalReparsePoint,
}

impl CreateReparsePointMode {
    /// Decodes reparse-point create options.
    const fn from_options(options: wdk_sys::ULONG) -> Self {
        if create_option_selected(options, wdk_sys::FILE_OPEN_REPARSE_POINT) {
            Self::OpenFinalReparsePoint
        } else {
            Self::ResolveFinalTarget
        }
    }
}

/// Requested interpretation for `FILE_OBJECT::FileName`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateNameInterpretation {
    /// Interpret the FILE_OBJECT name as a Windows path.
    Path,
    /// Interpret the FILE_OBJECT name as a binary file reference.
    FileReference,
}

/// Namespace deletion requested as part of create/open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateDeletion {
    /// The returned handle does not implicitly publish delete-pending.
    Retain,
    /// Successful create/open must publish delete-pending for this exact link.
    DeleteOnClose,
    /// Kernel paging setup owns cleanup deletion independently of ordinary handle `DELETE`.
    KernelPagingDeleteOnClose,
}

impl CreateDeletion {
    /// Decodes `FILE_DELETE_ON_CLOSE` and its required handle authority.
    /// # Errors
    ///
    /// Ordinary delete-on-close requires `DELETE`. Paging intent is consumed only after the
    /// create boundary has independently required a kernel requestor.
    fn from_options(
        options: wdk_sys::ULONG,
        desired_access: DesiredAccess,
        mode: CreateFileMode,
    ) -> DriverResult<Self> {
        if create_option_selected(options, wdk_sys::FILE_DELETE_ON_CLOSE) {
            if matches!(mode, CreateFileMode::PagingFile) {
                return Ok(Self::KernelPagingDeleteOnClose);
            }
            if !desired_access.requests(wdk_sys::DELETE) {
                return Err(DriverError::AccessDenied);
            }
            Ok(Self::DeleteOnClose)
        } else {
            Ok(Self::Retain)
        }
    }

    /// Whether cleanup must remove the selected link, regardless of how that authority arose.
    pub(crate) const fn deletes_on_close(self) -> bool {
        !matches!(self, Self::Retain)
    }
}

impl CreateNameInterpretation {
    /// Decodes create-name interpretation options.
    const fn from_options(options: wdk_sys::ULONG) -> Self {
        if create_option_selected(options, wdk_sys::FILE_OPEN_BY_FILE_ID) {
            Self::FileReference
        } else {
            Self::Path
        }
    }
}

impl CreateTargetRequirement {
    /// Decodes file-vs-directory create options.
    /// # Errors
    ///
    /// Returns an error when both directory-only and non-directory-only options are set.
    fn from_options(options: wdk_sys::ULONG) -> Result<Self, DriverError> {
        let directory = create_option_selected(options, wdk_sys::FILE_DIRECTORY_FILE);
        let non_directory = create_option_selected(options, wdk_sys::FILE_NON_DIRECTORY_FILE);
        match (directory, non_directory) {
            (true, true) => Err(DriverError::InvalidParameter),
            (true, false) => Ok(Self::Directory),
            (false, true) => Ok(Self::NonDirectory),
            (false, false) => Ok(Self::Any),
        }
    }
}

/// Create options that survive raw Windows boundary decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CreateOptions {
    /// Kind constraint derived from the two mutually exclusive target flags.
    target_requirement: CreateTargetRequirement,
    /// Flush-through for write-through or unbuffered handles; commit-only otherwise.
    write_commitment: WriteCommitment,
    /// Controls intermediate buffering independently of the durability decision.
    transfer_buffering: CreateTransferBuffering,
    /// Synchronous modes have already passed the `SYNCHRONIZE` access check.
    synchronization_mode: CreateSynchronizationMode,
    /// Applies to the final component, not intermediate path traversal.
    reparse_point_mode: CreateReparsePointMode,
    /// Selects a binary file reference instead of a path for `FILE_OPEN_BY_FILE_ID`.
    name_interpretation: CreateNameInterpretation,
    /// Distinguishes ordinary delete-on-close from cleanup owned by paging setup.
    deletion: CreateDeletion,
}

impl CreateOptions {
    /// Normalizes the low option bits independently of the high-byte disposition.
    /// # Errors
    ///
    /// Rejects unknown bits, conflicting target or synchronization flags, synchronous I/O
    /// without `SYNCHRONIZE`, or ordinary delete-on-close without `DELETE`.
    fn decode(
        options: wdk_sys::ULONG,
        desired_access: DesiredAccess,
        mode: CreateFileMode,
    ) -> DriverResult<Self> {
        let raw_options = options & CREATE_OPTIONS_MASK;
        if raw_options & !ACCEPTED_CREATE_OPTIONS != 0 {
            return Err(DriverError::NotSupported);
        }
        let transfer_buffering =
            if create_option_selected(options, wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING) {
                CreateTransferBuffering::NoIntermediate
            } else {
                CreateTransferBuffering::IntermediateAllowed
            };
        let synchronization_mode =
            CreateSynchronizationMode::from_options(options, desired_access)?;
        let reparse_point_mode = CreateReparsePointMode::from_options(options);
        let name_interpretation = CreateNameInterpretation::from_options(options);
        let deletion = CreateDeletion::from_options(options, desired_access, mode)?;
        let write_commitment = if create_option_selected(options, wdk_sys::FILE_WRITE_THROUGH)
            || matches!(transfer_buffering, CreateTransferBuffering::NoIntermediate)
        {
            WriteCommitment::FlushThrough
        } else {
            WriteCommitment::CommitOnly
        };
        Ok(Self {
            target_requirement: CreateTargetRequirement::from_options(options)?,
            write_commitment,
            transfer_buffering,
            synchronization_mode,
            reparse_point_mode,
            name_interpretation,
            deletion,
        })
    }

    /// Restricts the target kind without deciding whether it exists.
    const fn target_requirement(self) -> CreateTargetRequirement {
        self.target_requirement
    }

    /// Includes the flush requirement implied by unbuffered transfers.
    const fn write_commitment(self) -> WriteCommitment {
        self.write_commitment
    }

    /// Exposes buffering separately because write-through alone need not disable it.
    const fn transfer_buffering(self) -> CreateTransferBuffering {
        self.transfer_buffering
    }

    /// Distinguishes alertable and non-alertable waits from an asynchronous open.
    const fn synchronization_mode(self) -> CreateSynchronizationMode {
        self.synchronization_mode
    }

    /// Selects how to treat a reparse point at the final component.
    const fn reparse_point_mode(self) -> CreateReparsePointMode {
        self.reparse_point_mode
    }

    /// Determines whether the file name carries text or a binary identity.
    const fn name_interpretation(self) -> CreateNameInterpretation {
        self.name_interpretation
    }

    /// Preserves which authority requested deletion, not just the flag value.
    const fn deletion(self) -> CreateDeletion {
        self.deletion
    }
}

/// Returns true when a create option bit is present.
const fn create_option_selected(options: wdk_sys::ULONG, option: wdk_sys::ULONG) -> bool {
    options & option != 0
}

/// `FILE_SUPERSEDE` replaces existing data or creates a missing target.
pub(super) const FILE_SUPERSEDE_DISPOSITION: wdk_sys::ULONG = 0;
/// `FILE_OPEN` requires the named object to exist.
pub(super) const FILE_OPEN_DISPOSITION: wdk_sys::ULONG = 1;
/// `FILE_CREATE` requires the final component to be absent.
const FILE_CREATE_DISPOSITION: wdk_sys::ULONG = 2;
/// `FILE_OPEN_IF` preserves existing data or creates a missing object.
pub(super) const FILE_OPEN_IF_DISPOSITION: wdk_sys::ULONG = 3;
/// `FILE_OVERWRITE` truncates an existing regular file.
pub(super) const FILE_OVERWRITE_DISPOSITION: wdk_sys::ULONG = 4;
/// `FILE_OVERWRITE_IF` also permits creation when there is nothing to truncate.
pub(super) const FILE_OVERWRITE_IF_DISPOSITION: wdk_sys::ULONG = 5;
/// Shift for the create disposition stored in `Options`.
pub(super) const CREATE_DISPOSITION_SHIFT: u32 = 24;
/// Mask for option bits below the create disposition.
const CREATE_OPTIONS_MASK: wdk_sys::ULONG = 0x00FF_FFFF;
/// Create options with an ext4win-internal domain meaning.
const DOMAIN_CREATE_OPTIONS: wdk_sys::ULONG = wdk_sys::FILE_DIRECTORY_FILE
    | wdk_sys::FILE_NON_DIRECTORY_FILE
    | wdk_sys::FILE_DELETE_ON_CLOSE
    | wdk_sys::FILE_WRITE_THROUGH
    | wdk_sys::FILE_NO_INTERMEDIATE_BUFFERING
    | wdk_sys::FILE_SYNCHRONOUS_IO_ALERT
    | wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT
    | wdk_sys::FILE_OPEN_REPARSE_POINT
    | wdk_sys::FILE_OPEN_BY_FILE_ID
    | wdk_sys::FILE_COMPLETE_IF_OPLOCKED
    | wdk_sys::FILE_OPEN_REQUIRING_OPLOCK
    | wdk_sys::FILE_RESERVE_OPFILTER
    | wdk_sys::FILE_DISALLOW_EXCLUSIVE
    | wdk_sys::FILE_OPEN_FOR_BACKUP_INTENT
    | wdk_sys::FILE_NO_EA_KNOWLEDGE;
/// Create options consumed as Windows boundary hints.
const IGNORED_CREATE_HINT_OPTIONS: wdk_sys::ULONG = wdk_sys::FILE_SEQUENTIAL_ONLY
    | wdk_sys::FILE_RANDOM_ACCESS
    | wdk_sys::FILE_NO_COMPRESSION
    | wdk_sys::FILE_OPEN_NO_RECALL
    | wdk_sys::FILE_OPEN_FOR_FREE_SPACE_QUERY;
/// Create options accepted by this FSD boundary.
const ACCEPTED_CREATE_OPTIONS: wdk_sys::ULONG = DOMAIN_CREATE_OPTIONS | IGNORED_CREATE_HINT_OPTIONS;
/// WDK share-access bits accepted by create/open.
pub(super) const FILE_SHARE_ACCESS_MASK: wdk_sys::USHORT = 0x0007;

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod privilege_tests {
    use super::{CreateDisposition, CreatePrivilegeAccess};

    #[test]
    #[expect(
        clippy::missing_errors_doc,
        clippy::panic_in_result_fn,
        reason = "the harness propagates invalid create option fixtures but asserts simulated token query outcomes"
    )]
    fn creator_token_queries_follow_child_creation_eligibility() -> super::DriverResult<()> {
        use super::*;
        use crate::identity::CreationIdentity;

        let decode = |disposition, options, flags| {
            CreateParameters::decode(
                wdk_sys::GENERIC_READ,
                (disposition << CREATE_DISPOSITION_SHIFT) | options,
                FILE_SHARE_ACCESS_MASK,
                IrpBufferLength(0),
                flags,
            )
        };
        let parent = u8::try_from(wdk_sys::SL_OPEN_TARGET_DIRECTORY)
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        let fail = || Err(DriverError::InsufficientResources);
        for parameters in [
            decode(FILE_OPEN_DISPOSITION, 0, 0)?,
            decode(FILE_OVERWRITE_DISPOSITION, 0, 0)?,
            decode(FILE_OPEN_IF_DISPOSITION, 0, parent)?,
            decode(FILE_OPEN_DISPOSITION, wdk_sys::FILE_OPEN_BY_FILE_ID, 0)?,
        ] {
            let identity = parameters.capture_creator(fail)?;
            assert!(matches!(identity, CreationIdentity::ExistingOnly));
            assert_eq!(
                identity.require(),
                Err(DriverError::InternalInvariantViolation)
            );
        }
        for disposition in [
            FILE_CREATE_DISPOSITION,
            FILE_OPEN_IF_DISPOSITION,
            FILE_OVERWRITE_IF_DISPOSITION,
            FILE_SUPERSEDE_DISPOSITION,
        ] {
            let parameters = decode(disposition, 0, 0)?;
            assert!(matches!(
                parameters.capture_creator(fail),
                Err(DriverError::InsufficientResources)
            ));
        }
        let conditional = decode(FILE_OPEN_IF_DISPOSITION, 0, 0)?;
        let unmapped = conditional.capture_creator(|| Err(DriverError::AccessDenied))?;
        assert_eq!(unmapped.require(), Err(DriverError::AccessDenied));
        let directory = ext4_core::Ext4Owner::new(
            ext4_core::Ext4Uid::from_u32(7),
            ext4_core::Ext4Gid::from_u32(8),
        );
        assert_eq!(unmapped.or_directory(directory)?, directory);
        let owner = ext4_core::Ext4Owner::new(
            ext4_core::Ext4Uid::from_u32(1200),
            ext4_core::Ext4Gid::from_u32(310),
        );
        let mapped = conditional.capture_creator(|| Ok(owner))?;
        assert_eq!(mapped.require()?, owner);
        assert_eq!(mapped.or_directory(directory)?, owner);
        Ok(())
    }

    #[test]
    fn maximum_grants_lose_only_the_rights_that_protection_withholds() {
        use super::*;
        let full = GrantedAccess::from_authorized(
            wdk_sys::FILE_ALL_ACCESS,
            ValidDataLengthAccess::Granted,
            NamespaceReplacementAccess::CheckDescriptor,
        );
        let mount = full.limited_to_read_only();
        assert_eq!(mount.require_read_only(), Ok(()));
        assert_eq!(
            mount.as_raw() & (wdk_sys::FILE_READ_DATA | wdk_sys::FILE_EXECUTE),
            wdk_sys::FILE_READ_DATA | wdk_sys::FILE_EXECUTE
        );
        // Attributes, security and deletion stay available, so the protection can be removed.
        assert_eq!(
            full.without_data_writes().as_raw(),
            wdk_sys::FILE_ALL_ACCESS
                & !(wdk_sys::FILE_WRITE_DATA
                    | wdk_sys::FILE_APPEND_DATA
                    | wdk_sys::FILE_DELETE_CHILD)
        );
    }

    #[test]
    fn read_only_open_checks_request_and_effective_grant_not_sharing() {
        use super::*;
        let decode = |access, disposition, options, share, flags| {
            CreateParameters::decode(
                access,
                (disposition << CREATE_DISPOSITION_SHIFT) | options,
                share,
                IrpBufferLength(0),
                flags,
            )
            .and_then(CreateParameters::require_read_only_open)
        };
        let denied = Err(DriverError::from(ext4_core::Error::ReadOnlyFilesystem));
        for access in [
            wdk_sys::GENERIC_READ,
            wdk_sys::GENERIC_EXECUTE,
            wdk_sys::MAXIMUM_ALLOWED,
        ] {
            assert_eq!(
                decode(access, FILE_OPEN_DISPOSITION, 0, FILE_SHARE_ACCESS_MASK, 0),
                Ok(())
            );
        }
        for disposition in [
            FILE_CREATE_DISPOSITION,
            FILE_OPEN_IF_DISPOSITION,
            FILE_OVERWRITE_DISPOSITION,
            FILE_OVERWRITE_IF_DISPOSITION,
            FILE_SUPERSEDE_DISPOSITION,
        ] {
            assert_eq!(decode(wdk_sys::GENERIC_READ, disposition, 0, 0, 0), denied);
        }
        assert_eq!(
            decode(
                wdk_sys::DELETE,
                FILE_OPEN_DISPOSITION,
                wdk_sys::FILE_DELETE_ON_CLOSE,
                0,
                0
            ),
            denied
        );
        assert_eq!(
            decode(
                wdk_sys::GENERIC_READ,
                FILE_OPEN_DISPOSITION,
                wdk_sys::FILE_DISALLOW_EXCLUSIVE,
                0,
                0
            ),
            denied
        );
        for flag in [
            wdk_sys::SL_OPEN_PAGING_FILE,
            wdk_sys::SL_OPEN_TARGET_DIRECTORY,
        ] {
            assert_eq!(
                decode(
                    wdk_sys::GENERIC_READ,
                    FILE_OPEN_DISPOSITION,
                    0,
                    0,
                    u8::try_from(flag).unwrap_or_default()
                ),
                denied
            );
        }
        let grant = |mask| {
            GrantedAccess::from_authorized(
                mask,
                ValidDataLengthAccess::Denied,
                NamespaceReplacementAccess::CheckDescriptor,
            )
            .require_read_only()
        };
        assert_eq!(
            grant(wdk_sys::FILE_GENERIC_READ | wdk_sys::FILE_EXECUTE),
            Ok(())
        );
        assert_eq!(
            grant(trusted_kernel_access(wdk_sys::MAXIMUM_ALLOWED)),
            denied
        );
        for right in [
            wdk_sys::GENERIC_ALL,
            wdk_sys::GENERIC_WRITE,
            wdk_sys::FILE_WRITE_DATA,
            wdk_sys::FILE_APPEND_DATA,
            wdk_sys::FILE_WRITE_EA,
            wdk_sys::FILE_WRITE_ATTRIBUTES,
            wdk_sys::DELETE,
            wdk_sys::FILE_DELETE_CHILD,
            wdk_sys::WRITE_DAC,
            wdk_sys::WRITE_OWNER,
        ] {
            assert_eq!(
                decode(right, FILE_OPEN_DISPOSITION, 0, FILE_SHARE_ACCESS_MASK, 0),
                denied
            );
            assert_eq!(grant(wdk_sys::FILE_GENERIC_READ | right), denied);
        }
    }

    #[test]
    fn privilege_rights_follow_disposition_and_explicit_requests() {
        for disposition in [
            CreateDisposition::Supersede,
            CreateDisposition::Create,
            CreateDisposition::Overwrite,
        ] {
            assert_eq!(
                CreatePrivilegeAccess::for_request(disposition, 1),
                CreatePrivilegeAccess {
                    backup: 0,
                    restore: 0
                }
            );
        }
        for disposition in [
            CreateDisposition::Open,
            CreateDisposition::OpenIf,
            CreateDisposition::OverwriteIf,
        ] {
            assert_eq!(
                CreatePrivilegeAccess::for_request(disposition, 1),
                CreatePrivilegeAccess {
                    backup: 1,
                    restore: 0
                }
            );
        }
        assert_eq!(
            CreatePrivilegeAccess::for_request(CreateDisposition::Create, 0x90000),
            CreatePrivilegeAccess {
                backup: 0,
                restore: 0x90000
            }
        );
        let maximum =
            CreatePrivilegeAccess::for_request(CreateDisposition::Open, wdk_sys::MAXIMUM_ALLOWED);
        assert_eq!(maximum.backup, 0x11200A9);
        assert_eq!(maximum.restore, 0x11F0116);
        assert_eq!(maximum.backup | maximum.restore, 0x11F01BF);
    }
}
