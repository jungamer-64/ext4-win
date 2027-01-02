//! File-information mutation planning, decoding, and publication.

use super::*;
use crate::access_authority::AccessAuthority;
use crate::kernel::name_expression::NameCase;
use crate::metadata::AttributeSource;

/// Captures paging EOF extension before ordinary set-information mutation admission.
/// # Errors
/// Rejects user-origin setup, missing positional-write authority or an invalid whole-block bound.
pub(crate) fn prepare_paging_extension(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
) -> DriverResult<Option<crate::request::paging_file::PagingInitialization>> {
    let selected = request.with_active(|active| {
        let current = active.current_stack()?;
        let stack = current.set_file()?;
        let opened_object = OpenedObject::decode(current.file_object()?)?;
        if !opened_object.file_control_block().is_paging_file()
            || stack.operation() != SetFileOperation::Resize
        {
            return Ok(None);
        }
        let opened = OpenedRegularFile::decode(current.file_object()?)?;
        active.require_kernel_requestor()?;
        if opened.write_access() != RegularFileWriteAccess::Positional {
            return Err(DriverError::AccessDenied);
        }
        let target = file_size_from_large_integer(read_end_of_file_input(active, stack.length())?)?;
        let acknowledged = opened.file_control_block().paging_file_length();
        if target.bytes() <= acknowledged {
            return Ok(None);
        }
        let current = FileSize::from_bytes(acknowledged);
        Ok(Some((
            NonNull::from(opened.file_control_block()),
            opened.file_object(),
            target,
            current,
        )))
    })?;
    let Some((fcb, file, target, current)) = selected else {
        return Ok(None);
    };
    let lease = operations.acquire_paging_file_setup(fcb, file, true)?;
    let physical = crate::request::paging_file::allocation_bound(
        target,
        operations.volume_geometry().block_size(),
    )?;
    crate::request::paging_file::PagingInitialization::new(
        lease,
        physical,
        current,
        target,
        operations.volume_geometry().block_size(),
    )
    .map(Some)
}

/// Captured set-information input dispatched before entering a filesystem edit.
enum SetFilePlan {
    /// Classes handled by the ordinary set-information executor.
    Ordinary(OrdinarySetFilePlan),
    /// Commit one fully owned namespace rename.
    Rename {
        /// Caller-independent rename domain values.
        mutation: RenameMutation,
        /// Stable CCB receiving the new location only after acceptance.
        file_object: crate::state::KernelFileObject,
    },
}

/// Captured inputs for ordinary set-information operations.
enum OrdinarySetFilePlan {
    /// The request completed entirely while decoding its synchronous control-plane mutation.
    Complete,
    /// Apply timestamps and overlay attributes to one node.
    Basic {
        /// Validated timestamp assignments and handle-local update selections.
        times: BasicTimeUpdates,
        /// Automatic change-time policy retained by the originating handle.
        policy: HandleTimestampPolicy,
        /// Caller attribute selection.
        attributes: u32,
        /// Target ext4 node.
        node: NodeId,
    },
    /// Set the exact logical end of file.
    EndOfFile {
        /// Target regular file.
        file: FileNodeId,
        /// Requested logical size.
        size: FileSize,
    },
    /// Extends EOF for a Memory Manager section. Its requester may own section synchronization,
    /// under which no purge or truncation check can run, so the size cannot decrease.
    SectionEndOfFile {
        /// Target regular file.
        file: FileNodeId,
        /// Requested logical size, at least the current size.
        size: FileSize,
    },
    /// Updates visible EOF while retaining the active fixed map's initialized physical interval.
    PagingEndOfFile {
        /// Exact regular-file inode owned by the Memory Manager's file object.
        file: FileNodeId,
        /// Requested visible EOF within the initialized prefix.
        size: FileSize,
        /// Native acknowledged physical bound, revalidated against staged extents.
        initialized: ext4_core::ContiguousFileStorage,
    },
    /// Set physical allocation independently of EOF, truncating EOF when required.
    Allocation {
        /// Target regular file.
        file: FileNodeId,
        /// Requested physical allocation bound.
        size: FileAllocationSize,
    },
    /// Validate and publish one identity-bound delete-pending target.
    Disposition(PendingDispositionDeletion),
    /// Commit one fully owned hard-link creation.
    Link {
        /// Caller-independent hard-link domain values.
        mutation: HardLinkMutation,
    },
    /// Exact link and validated replacement selected by the DELETE-capable open.
    ShortName {
        /// Parent of the opened link.
        parent: DirectoryNodeId,
        /// Actual ext4 component.
        name: Ext4Name,
        /// Expected live target.
        node: NodeId,
        /// Absence removes this projection.
        alias: Option<crate::short_name::ShortName>,
    },
    /// Set the classification on this directory only.
    KnownFolder {
        /// Directory selected by the writable attributes handle.
        directory: DirectoryNodeId,
        /// Validated classification.
        folder: crate::metadata::KnownFolder,
    },
    /// Mark or unmark one empty directory as case-sensitive for Windows lookups.
    CaseSensitivity {
        /// Directory selected by the handle.
        directory: DirectoryNodeId,
        /// Requested marker; absence restores caller-selected comparison.
        marker: Option<crate::metadata::WindowsCaseSensitiveDirectory>,
    },
}

#[cfg(test)]
#[path = "tests/set_decoders.rs"]
mod set_decoder_tests;

#[cfg(test)]
#[path = "tests/set_attributes.rs"]
mod set_attribute_tests;

#[cfg(test)]
#[path = "tests/set_disposition.rs"]
mod set_disposition_tests;

#[cfg(test)]
#[path = "tests/set_namespace.rs"]
mod set_namespace_tests;

#[cfg(test)]
#[path = "tests/set_paths.rs"]
mod set_path_tests;

/// Result of one restartable set-information resolve pass.
#[derive(Debug)]
pub(crate) enum SetFileResolution {
    /// No ext4 mutation was staged; all requested control-plane work is complete.
    Complete(IrpCompletion),
    /// A regular-file disposition must flush image/data sections outside the actor.
    PrepareDeletion {
        /// Native checks selected by the disposition flags.
        check: crate::kernel::section::DeletionCheck,
        /// Stable FCB whose stream gate must be acquired.
        fcb: NonNull<FileControlBlock>,
        /// Exact regular-file inode bound to that FCB.
        node: NodeId,
    },
    /// A fully resolved namespace mutation must establish parent-directory oplock authority before
    /// it can stage any ext4 write.
    CheckNamespaceOplocks(NamespaceOplockPlan),
    /// A directory rename must break oplocks of these inodes, each opened through a link inside
    /// the renamed subtree, before it can decide whether any handle still blocks the rename.
    CheckDescendantOplocks(DriverVec<NodeId>),
    /// An affected inode's handle is being released by its cleanup; the namespace decision is
    /// repeated once a releasing handle removes its share claim after this generation.
    AwaitHandleRelease(HandleReleaseGeneration),
    /// Ext4 mutation requires commit and the driver publication is fully prepared.
    Mutation(SetFilePublication),
}

/// Allocation-free driver publication paired with a set-information mutation.
#[derive(Debug)]
pub(crate) enum SetFilePublication {
    /// No driver-visible state changes after acceptance.
    None,
    /// Reservation lifetime owned by the originating stream after this commit.
    ReserveAllocation,
    /// Handle-local automatic timestamp policy paired with committed basic metadata.
    Timestamps(HandleTimestampPolicy),
    /// The opened link before and after its alias change.
    ShortName([LinkChange; 2]),
    /// Ordered namespace notifications for a committed hard-link mutation.
    HardLink {
        /// Old stream and name, pinned until the namespace update publishes.
        displaced: Option<crate::state::PreparedFileReplacement>,
        /// Existing destination identity retained through a case-preserving replacement.
        location: Option<PreparedLinkRename>,
        /// Names replaced and added by this link.
        names: DriverVec<LinkChange>,
        /// Ordered namespace notifications allocated before acceptance.
        notifications: alloc::boxed::Box<HardLinkDirectoryChanges>,
    },
    /// Shared-link location and notification moves for a committed rename.
    Rename {
        /// Old stream and name, pinned until the namespace update publishes.
        displaced: Option<crate::state::PreparedFileReplacement>,
        /// Exact shared-link update prepared before the first write.
        location: PreparedLinkRename,
        /// Names removed, replaced and added by this move.
        names: DriverVec<LinkChange>,
        /// Fully allocated notification sequence.
        notifications: alloc::boxed::Box<RenameDirectoryNameChanges>,
    },
}

/// Originating open, retained by the live set-information request across resolve retries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DispositionOpen {
    /// Exact FILE_OBJECT; other opens can share its FCB and ext4 inode.
    object: crate::state::KernelFileObject,
    /// Stream shared by opens of the same inode.
    fcb: NonNull<FileControlBlock>,
    /// Typed inode selected at request decode.
    node: NodeId,
}

impl DispositionOpen {
    /// Captures identity without retaining another FILE_OBJECT or performing a new lookup.
    fn capture(opened: &OpenedObject<'_>) -> Self {
        Self {
            object: opened.file_object(),
            fcb: opened.file_control_block_address(),
            node: opened.node(),
        }
    }

    /// Requires the initiating object, not just the shared stream.
    /// # Errors
    /// Returns an invariant error if the active request has different open authority.
    fn require_same(self, current: Self) -> DriverResult<()> {
        if self == current {
            Ok(())
        } else {
            Err(DriverError::InternalInvariantViolation)
        }
    }
}

/// Whether the already prepared location still names the link selected by this open.
fn disposition_location_matches(target: &FileDeleteTarget, location: &OpenedLocation) -> bool {
    matches!(
        location,
        OpenedLocation::DirectoryEntry { parent, name }
            if *parent == target.parent() && name == target.name()
    )
}

/// Fully allocated disposition retained while the regular-file Cc/MM preflight runs.
#[derive(Debug)]
pub(crate) struct PendingDispositionDeletion {
    /// Request-originated open and stable inode stream.
    open: DispositionOpen,
    /// Prepared exact parent/name identity allocated before Cc/MM.
    pending: PendingFileDeletion,
    /// A forced image check never truncates the surviving stream.
    check: Option<crate::kernel::section::DeletionCheck>,
    /// Read-only validation policy retained across the external preflight.
    readonly: DeleteReadonlyPolicy,
}

impl PendingDispositionDeletion {
    /// Returns the exact native stream gate target.
    pub(crate) const fn stream_target(&self) -> (NonNull<FileControlBlock>, NodeId) {
        (self.open.fcb, self.open.node)
    }

    /// Validates the originating open before observing its immediate or resumed disposition.
    /// # Errors
    /// Rejects a different request, changed named link, or expired delete authority.
    fn with_origin<R>(
        &self,
        request: &mut PendingIrpLease<'_>,
        operation: impl FnOnce(&OpenedObject<'_>) -> R,
    ) -> DriverResult<R> {
        request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.set_file()?;
            if !matches!(
                stack.operation(),
                SetFileOperation::Disposition | SetFileOperation::DispositionEx
            ) {
                return Err(DriverError::InternalInvariantViolation);
            }
            let opened = OpenedObject::decode(file_object)?;
            self.open.require_same(DispositionOpen::capture(&opened))?;
            opened.require_delete_access()?;
            opened.require_disposition_authority()?;
            if !disposition_location_matches(self.pending.target_ref(), &opened.location()) {
                return Err(DriverError::CannotDelete);
            }
            Ok(operation(&opened))
        })
    }

    /// Publishes the validated deletion state without allocation.
    /// # Errors
    /// The private early unlink can be refused if another share or stream work became active.
    fn publish(
        self,
        operations: &mut MountedVolumeAccess<'_>,
        exclusion: Option<&crate::state::OplockMutationLease>,
    ) -> DriverResult<()> {
        if self.pending.target_ref().retained_origin().is_some() {
            let exclusion = exclusion.ok_or(DriverError::InternalInvariantViolation)?;
            return operations.arm_retained_delete(self.open.fcb, self.pending, exclusion);
        }
        operations.set_file_delete_pending(self.open.fcb, self.pending);
        Ok(())
    }
}

impl SetFilePublication {
    /// Names and aliases that this commit removes or adds.
    pub(crate) fn link_changes(&self) -> &[LinkChange] {
        match self {
            Self::None | Self::ReserveAllocation | Self::Timestamps(_) => &[],
            Self::ShortName(names) => names,
            Self::HardLink { names, .. } | Self::Rename { names, .. } => names.as_slice(),
        }
    }

    /// Publishes prepared driver state while borrowing the still-owned originating request.
    /// Timestamp state carries only the policy; its CCB is borrowed from this request at publication.
    pub(crate) fn publish(
        self,
        mut request: PendingIrpLease<'_>,
        operations: &MountedVolumeAccess<'_>,
    ) {
        match self {
            Self::None | Self::ShortName(_) => {}
            Self::ReserveAllocation => publish_allocation_reservation(&mut request),
            Self::Timestamps(policy) => publish_timestamp_policy(&mut request, policy),
            Self::HardLink {
                location,
                notifications,
                displaced,
                names: _,
            } => {
                if let Some(old) = displaced {
                    old.publish();
                }
                if let Some(location) = location {
                    location.publish();
                }
                notifications.report(operations);
            }
            Self::Rename {
                location,
                notifications,
                displaced,
                names: _,
            } => {
                if let Some(old) = displaced {
                    old.publish();
                }
                location.publish();
                notifications.report(operations);
            }
        }
    }
}

/// Resolves the retained FILE_OBJECT only at publication, after allocation has committed.
pub(crate) fn publish_allocation_reservation(request: &mut PendingIrpLease<'_>) {
    request
        .with_active(|active| {
            let file = active.current_stack()?.file_object()?;
            OpenedObject::decode(file)?
                .file_control_block()
                .publish_allocation_reservation(true);
            Ok::<_, DriverError>(())
        })
        .unwrap_or_else(|_| {
            crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption()
                .bugcheck()
        });
}

/// Publishes to the retained request's CCB without creating an independently usable pointer.
/// The set-information plan validated this context before acceptance; losing it while the request
/// is retained is an ownership inconsistency, not an ordinary post-acceptance failure.
fn publish_timestamp_policy(request: &mut PendingIrpLease<'_>, policy: HandleTimestampPolicy) {
    request
        .with_active(|active| {
            let file = active.current_stack()?.file_object()?;
            OpenedObject::decode(file)?.publish_timestamp_policy(policy);
            Ok::<_, DriverError>(())
        })
        .unwrap_or_else(|_| {
            crate::kernel::fatal::KernelWideInconsistency::file_object_context_corruption()
                .bugcheck()
        });
}

/// Captures the caller's selected operation before filesystem staging begins.
/// # Errors
/// Rejects invalid request layout, input, access, or paging-file operation.
#[inline(never)]
fn decode_set_file_plan(
    request: &mut PendingIrpLease<'_>,
    read: &mut impl CommittedReadPass,
) -> DriverResult<SetFilePlan> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let file_object = current.file_object()?;
        let stack = current.set_file()?;
        let mut opened_file = OpenedObject::decode(file_object)?;
        if opened_file.file_control_block().is_paging_file() {
            match stack.operation() {
                SetFileOperation::Resize | SetFileOperation::Allocation => {
                    let requested = if stack.operation() == SetFileOperation::Resize {
                        read_end_of_file_input(active, stack.length())?
                    } else {
                        read_allocation_size_input(active, stack.length())?
                    };
                    let requested = file_size_from_large_integer(requested)?;
                    let initialized =
                        FileSize::from_bytes(opened_file.file_control_block().paging_file_length());
                    if stack.operation() == SetFileOperation::Resize {
                        active.require_kernel_requestor()?;
                        let regular = OpenedRegularFile::decode(file_object)?;
                        if regular.write_access() != RegularFileWriteAccess::Positional {
                            return Err(DriverError::AccessDenied);
                        }
                        if requested > initialized {
                            return Err(DriverError::NotSupported);
                        }
                        let storage = opened_file
                            .file_control_block()
                            .paging_storage()
                            .ok_or(DriverError::InternalInvariantViolation)?;
                        if storage.initialized_length() != initialized {
                            return Err(DriverError::InternalInvariantViolation);
                        }
                        return Ok(SetFilePlan::Ordinary(
                            OrdinarySetFilePlan::PagingEndOfFile {
                                file: regular.id(),
                                size: requested,
                                initialized: storage,
                            },
                        ));
                    }
                    if requested != initialized {
                        return Err(DriverError::NotSupported);
                    }
                    return Ok(SetFilePlan::Ordinary(OrdinarySetFilePlan::Complete));
                }
                SetFileOperation::Basic
                | SetFileOperation::Position
                | SetFileOperation::Disposition
                | SetFileOperation::DispositionEx => {}
                _ => return Err(DriverError::NotSupported),
            }
        }
        // These edit the inode through its namespace identity. Paging extension reaches a
        // stream independently of the handle's lifetime.
        if active.data_io_kind() == DataIoKind::Handle
            && matches!(
                stack.operation(),
                SetFileOperation::Basic
                    | SetFileOperation::KnownFolder
                    | SetFileOperation::CaseSensitive
                    | SetFileOperation::Resize
                    | SetFileOperation::Allocation
            )
        {
            opened_file.require_linked()?;
        }
        let plan = match stack.operation() {
            SetFileOperation::Basic => {
                if opened_file.file_attributes_write_access() != FileAttributesWriteAccess::Granted
                {
                    return Err(DriverError::AccessDenied);
                }
                let info = read_basic_information_input(active, stack.length())?;
                let times = BasicTimeUpdates::decode(info)?;
                OrdinarySetFilePlan::Basic {
                    times,
                    policy: opened_file.timestamp_policy(),
                    attributes: info.FileAttributes,
                    node: opened_file.node(),
                }
            }
            SetFileOperation::Position => {
                set_position_information(active, stack, &mut opened_file)?;
                OrdinarySetFilePlan::Complete
            }
            SetFileOperation::ShortName => {
                opened_file.require_delete_access()?;
                require_live_source_link(&opened_file)?;
                let location = opened_file.location();
                let OpenedLocation::DirectoryEntry { parent, name } = &*location else {
                    return Err(DriverError::InvalidParameter);
                };
                OrdinarySetFilePlan::ShortName {
                    parent: *parent,
                    name: name.try_to_owned_name()?,
                    node: opened_file.node(),
                    alias: decode_file_information_input(
                        active,
                        stack.length(),
                        decode_short_name,
                    )?,
                }
            }
            SetFileOperation::KnownFolder => {
                if opened_file.file_attributes_write_access() != FileAttributesWriteAccess::Granted
                {
                    return Err(DriverError::AccessDenied);
                }
                let NodeId::Directory(directory) = opened_file.node() else {
                    return Err(DriverError::InvalidParameter);
                };
                let folder = decode_file_information_input(active, stack.length(), |bytes| {
                    decode_fixed_file_information(bytes, 4, |input| {
                        input.read_u32(WireOffset::new(0))
                    })
                })?;
                OrdinarySetFilePlan::KnownFolder {
                    directory,
                    folder: crate::metadata::KnownFolder::decode(folder)?,
                }
            }
            SetFileOperation::CaseSensitive => {
                if opened_file.file_attributes_write_access() != FileAttributesWriteAccess::Granted
                {
                    return Err(DriverError::AccessDenied);
                }
                OrdinarySetFilePlan::CaseSensitivity {
                    directory: OpenedDirectory::decode(file_object)?.id(),
                    marker: decode_case_sensitive_flags(read_case_sensitive_input(
                        active,
                        stack.length(),
                    )?)?,
                }
            }
            SetFileOperation::Resize => {
                let end_of_file = read_end_of_file_input(active, stack.length())?;
                let regular_file = OpenedRegularFile::decode(file_object)?;
                let file = regular_file.id();
                let size = file_size_from_large_integer(end_of_file)?;
                if active.data_io_kind() == DataIoKind::Paging {
                    OrdinarySetFilePlan::SectionEndOfFile { file, size }
                } else {
                    OrdinarySetFilePlan::EndOfFile { file, size }
                }
            }
            SetFileOperation::AdvanceValidDataLength | SetFileOperation::ValidDataLength => {
                return Err(DriverError::InvalidDeviceRequest);
            }
            SetFileOperation::Allocation => {
                let allocation_size = read_allocation_size_input(active, stack.length())?;
                let regular_file = OpenedRegularFile::decode(file_object)?;
                OrdinarySetFilePlan::Allocation {
                    file: regular_file.id(),
                    size: FileAllocationSize::from_bytes(
                        file_size_from_large_integer(allocation_size)?.bytes(),
                    ),
                }
            }
            SetFileOperation::Disposition => disposition_plan(
                active,
                stack,
                &opened_file,
                read,
                DispositionInputFormat::Legacy,
            )?,
            SetFileOperation::DispositionEx => disposition_plan(
                active,
                stack,
                &opened_file,
                read,
                DispositionInputFormat::Extended,
            )?,
            SetFileOperation::Link(parent) => OrdinarySetFilePlan::Link {
                mutation: HardLinkMutation::decode(
                    active,
                    stack,
                    &opened_file,
                    NamespaceInformationFormat::ReplaceIfExistsByte,
                    parent,
                )?,
            },
            SetFileOperation::LinkEx(parent) => OrdinarySetFilePlan::Link {
                mutation: HardLinkMutation::decode(
                    active,
                    stack,
                    &opened_file,
                    NamespaceInformationFormat::Flags,
                    parent,
                )?,
            },
            SetFileOperation::Rename(parent) => {
                return Ok(SetFilePlan::Rename {
                    mutation: RenameMutation::decode(
                        active,
                        stack,
                        &opened_file,
                        NamespaceInformationFormat::ReplaceIfExistsByte,
                        parent,
                    )?,
                    file_object: opened_file.file_object(),
                });
            }
            SetFileOperation::RenameEx(parent) => {
                return Ok(SetFilePlan::Rename {
                    mutation: RenameMutation::decode(
                        active,
                        stack,
                        &opened_file,
                        NamespaceInformationFormat::Flags,
                        parent,
                    )?,
                    file_object: opened_file.file_object(),
                });
            }
        };
        Ok(SetFilePlan::Ordinary(plan))
    })
}

/// Resolves a set-information request, which can still need an oplock check or handle release.
///
/// Rename resolution releases its scratch before any namespace edits are staged.
/// # Errors
///
/// Rejects invalid input or a resumed disposition that no longer matches the request and
/// prepared stream. Propagates access, namespace, handle-gate and staging failures; returning
/// publication state does not commit the mutation.
#[inline(never)]
pub(super) fn set_file_information(
    mut request: PendingIrpLease<'_>,
    operations: &mut MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    continuation: SetFileContinuation<'_>,
    authority: AccessAuthority<'_>,
) -> DriverResult<SetFileResolution> {
    if let Some(pending) = continuation.pending_disposition.as_ref() {
        pending.with_origin(&mut request, |_| ())?;
        let (fcb, node) = pending.stream_target();
        if !continuation
            .prepared_deletion
            .is_some_and(|prepared| prepared.authorizes(fcb, node))
        {
            return Err(DriverError::InternalInvariantViolation);
        }
        validate_pending_deletion(
            mutation,
            node,
            pending.pending.target_ref(),
            pending.readonly,
            operations.attribute_source(),
        )?;
        let Some(pending) = continuation.pending_disposition.take() else {
            return Err(DriverError::InternalInvariantViolation);
        };
        pending.publish(operations, continuation.oplock_mutation)?;
        return Ok(SetFileResolution::Complete(IrpCompletion::EMPTY));
    }
    match decode_set_file_plan(&mut request, mutation)? {
        SetFilePlan::Ordinary(plan) => apply_set_file_plan(
            plan,
            &mut request,
            operations,
            mutation,
            continuation,
            authority,
        ),
        SetFilePlan::Rename {
            mutation: rename,
            file_object,
        } => {
            if let NodeId::Directory(directory) = rename.source_node {
                let open = open_descendants(operations, mutation, directory)?;
                if !open.is_empty() {
                    return match continuation.descendant_oplocks {
                        DescendantOplockProgress::Unchecked => {
                            Ok(SetFileResolution::CheckDescendantOplocks(open))
                        }
                        DescendantOplockProgress::Broken => {
                            releasing_descendant(operations, open.as_slice())
                                .map(SetFileResolution::AwaitHandleRelease)
                        }
                    };
                }
            }
            let Some(prepared) =
                PreparedRenameMutation::prepare(rename, operations, mutation, &request, authority)?
            else {
                return Ok(SetFileResolution::Mutation(SetFilePublication::None));
            };
            if continuation.namespace_oplocks != Some(prepared.oplocks) {
                return Ok(SetFileResolution::CheckNamespaceOplocks(prepared.oplocks));
            }
            if let RenameNamespaceAction::Move(destination) = &prepared.destination
                && let HandleGate::Await(releases) =
                    destination.replacement_gate(mutation, operations, prepared.target_parent)?
            {
                return Ok(SetFileResolution::AwaitHandleRelease(releases));
            }
            Ok(SetFileResolution::Mutation(prepared.apply(
                mutation,
                operations,
                &mut request,
                file_object,
            )?))
        }
    }
}

/// Request state that one set-information operation carries across its resolve restarts.
pub(crate) struct SetFileContinuation<'state> {
    /// The handle mutation's own grant exclusion survives its successful native break check.
    pub(crate) oplock_mutation: Option<&'state crate::state::OplockMutationLease>,
    /// Disposition deletion retained across its native preflight.
    pub(crate) pending_disposition: &'state mut Option<PendingDispositionDeletion>,
    /// Exact successful deletion gate, when the preflight completed.
    pub(crate) prepared_deletion: Option<&'state PreparedStreamDeletion>,
    /// Namespace oplock plan whose checks completed.
    pub(crate) namespace_oplocks: Option<NamespaceOplockPlan>,
    /// Oplock-break progress for a directory rename with open descendants.
    pub(crate) descendant_oplocks: DescendantOplockProgress,
}

/// Progress of the oplock breaks that precede a directory rename with open descendants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DescendantOplockProgress {
    /// No descendant oplock has been checked for this request.
    Unchecked,
    /// Every descendant observed before the breaks was checked, and new grants stay excluded.
    Broken,
}

/// Whether the handles that hold a replaced directory entry permit its replacement now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HandleGate {
    /// No handle prevents the replacement.
    Proceed,
    /// A handle's cleanup is releasing it, possibly after resuming this request through the
    /// handle's oplock release; the decision is repeated after a release removes a share claim.
    Await(HandleReleaseGeneration),
}

/// Selects the release a directory rename must await after its descendants' oplock breaks.
///
/// Every node was observed with a handle through a link inside the renamed subtree. Waiting for
/// any releasing handle is followed by a fresh observation of the subtree.
/// # Errors
/// Returns access-denied when no observed descendant is releasing a handle.
fn releasing_descendant(
    operations: &MountedVolumeAccess<'_>,
    nodes: &[NodeId],
) -> DriverResult<HandleReleaseGeneration> {
    nodes
        .iter()
        .find_map(|node| match operations.node_handle_occupancy(*node) {
            NodeHandleOccupancy::Releasing(releases) => Some(releases),
            NodeHandleOccupancy::Vacant | NodeHandleOccupancy::Open => None,
        })
        .ok_or(DriverError::AccessDenied)
}

/// Collects inodes opened through a link inside `directory`'s subtree.
///
/// Opens by file reference occupy no namespace position and are not attributed to a directory.
/// # Errors
/// Returns malformed ancestry, storage, or allocation failure.
fn open_descendants(
    operations: &MountedVolumeAccess<'_>,
    read: &mut impl CommittedReadPass,
    directory: DirectoryNodeId,
) -> DriverResult<DriverVec<NodeId>> {
    let mut open = DriverVec::new();
    for link in operations.open_namespace_links()? {
        if open.as_slice().contains(&link.node) {
            continue;
        }
        if crate::namespace::directory_is_within(read, directory, link.parent)? {
            open.try_push(link.node)?;
        }
    }
    Ok(open)
}

/// Applies the set-information classes that share the ordinary mutation frame.
/// # Errors
/// Returns metadata validation, namespace admission or staging failure.
#[inline(never)]
fn apply_set_file_plan(
    plan: OrdinarySetFilePlan,
    request: &mut PendingIrpLease<'_>,
    operations: &mut MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    continuation: SetFileContinuation<'_>,
    authority: AccessAuthority<'_>,
) -> DriverResult<SetFileResolution> {
    let resolution = match plan {
        OrdinarySetFilePlan::Complete => SetFileResolution::Complete(IrpCompletion::EMPTY),
        OrdinarySetFilePlan::ShortName {
            parent,
            name,
            node,
            alias,
        } => {
            let names = crate::short_name::assign(mutation, parent, &name, node, alias)?;
            SetFileResolution::Mutation(SetFilePublication::ShortName(names))
        }
        OrdinarySetFilePlan::KnownFolder { directory, folder } => {
            folder.store(mutation, directory)?;
            SetFileResolution::Mutation(SetFilePublication::None)
        }
        OrdinarySetFilePlan::CaseSensitivity { directory, marker } => {
            set_directory_case_sensitivity(mutation, directory, marker)?
        }
        OrdinarySetFilePlan::Basic {
            times,
            policy,
            attributes,
            node,
        } => match apply_basic_information(
            times,
            policy,
            attributes,
            node,
            mutation,
            operations.attribute_source(),
        )? {
            BasicMetadataEffect::Unchanged => {
                publish_timestamp_policy(request, times.policy(policy));
                SetFileResolution::Complete(IrpCompletion::EMPTY)
            }
            BasicMetadataEffect::Staged => {
                SetFileResolution::Mutation(SetFilePublication::Timestamps(times.policy(policy)))
            }
        },
        OrdinarySetFilePlan::EndOfFile { file, size } => {
            set_regular_file_size(mutation, file, size)?;
            SetFileResolution::Mutation(SetFilePublication::None)
        }
        OrdinarySetFilePlan::SectionEndOfFile { file, size } => {
            if size < regular_file_size(mutation, file)? {
                return Err(DriverError::InvalidParameter);
            }
            set_regular_file_size(mutation, file, size)?;
            SetFileResolution::Mutation(SetFilePublication::None)
        }
        OrdinarySetFilePlan::PagingEndOfFile {
            file,
            size,
            initialized,
        } => {
            let file = mutation.file(file)?;
            mutation.set_contiguous_file_eof(file, size, initialized)?;
            SetFileResolution::Mutation(SetFilePublication::None)
        }
        OrdinarySetFilePlan::Allocation { file, size } => {
            let current = regular_file_size(mutation, file)?;
            let change =
                AllocationChange::new(size, current, operations.volume_geometry().cluster_size())?;
            if change.eof < current {
                set_regular_file_size(mutation, file, change.eof)?;
            }
            let file = mutation.file(file)?;
            mutation.set_file_allocation(file, change.allocation)?;
            SetFileResolution::Mutation(SetFilePublication::ReserveAllocation)
        }
        OrdinarySetFilePlan::Disposition(pending) => {
            let (fcb, node) = pending.stream_target();
            validate_pending_deletion(
                mutation,
                node,
                pending.pending.target_ref(),
                pending.readonly,
                operations.attribute_source(),
            )?;
            if let Some(check) = pending.check {
                *continuation.pending_disposition = Some(pending);
                SetFileResolution::PrepareDeletion { fcb, node, check }
            } else {
                pending.with_origin(request, |_opened| ())?;
                // An early unlink can still be refused here, which must not end any watch.
                pending.publish(operations, continuation.oplock_mutation)?;
                if let NodeId::Directory(directory) = node {
                    request.with_active(|active| {
                        OpenedObject::decode(active.current_stack()?.file_object()?)?
                            .mark_directory_watch_deleted();
                        Ok::<_, DriverError>(())
                    })?;
                    operations.directory_disposition_accepted(directory);
                }
                SetFileResolution::Complete(IrpCompletion::EMPTY)
            }
        }
        OrdinarySetFilePlan::Link { mutation: link } => {
            let prepared =
                PreparedHardLinkMutation::prepare(link, operations, mutation, request, authority)?;
            let oplocks = prepared.oplock_plan();
            if continuation.namespace_oplocks != Some(oplocks) {
                SetFileResolution::CheckNamespaceOplocks(oplocks)
            } else if let HandleGate::Await(releases) = prepared.destination.replacement_gate(
                mutation,
                operations,
                prepared.target_parent,
            )? {
                SetFileResolution::AwaitHandleRelease(releases)
            } else {
                SetFileResolution::Mutation(prepared.apply(mutation, operations)?)
            }
        }
    };
    Ok(resolution)
}

/// Windows allocation requests select a cluster-rounded reservation and may shrink EOF only to
/// that rounded boundary. The signed byte domain is checked before either change is staged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AllocationChange {
    /// Physical allocation bound in mounted allocation-cluster units.
    allocation: FileAllocationSize,
    /// EOF preserved unless the rounded allocation cannot contain it.
    eof: FileSize,
}

impl AllocationChange {
    /// Resolves the Windows allocation and EOF effects together before mutation.
    /// # Errors
    /// Rejects a rounded bound outside Windows' signed file-offset domain.
    fn new(
        requested: FileAllocationSize,
        current: FileSize,
        cluster: ext4_core::ClusterSize,
    ) -> DriverResult<Self> {
        let rounded = requested
            .bytes()
            .checked_next_multiple_of(u64::from(cluster.bytes()))
            .filter(|bound| i64::try_from(*bound).is_ok())
            .ok_or(DriverError::InvalidParameter)?;
        Ok(Self {
            allocation: FileAllocationSize::from_bytes(rounded),
            eof: FileSize::from_bytes(current.bytes().min(rounded)),
        })
    }
}

/// Binds a preallocated rename successor to the selected link retained by the pending request.
/// # Errors
///
/// Returns an error when the active IRP stack or opened FILE_OBJECT identity is invalid.
fn request_location_publication(
    request: &mut PendingIrpLease<'_>,
    expected: crate::state::KernelFileObject,
    location: RenameLinkPublication,
) -> DriverResult<PreparedLinkRename> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let file_object = current.file_object()?;
        let _stack = current.set_file()?;
        let opened = OpenedObject::decode(file_object)?;
        if opened.file_object() != expected {
            return Err(DriverError::InternalInvariantViolation);
        }
        match location {
            RenameLinkPublication::Move(destination) => opened.prepare_link_rename(destination),
            RenameLinkPublication::Coalesce {
                existing,
                destination,
            } => opened.prepare_link_merge(&existing, destination),
        }
    })
}

/// Applies FILE_POSITION_INFORMATION independently of automatic I/O position updates.
/// # Errors
///
/// Returns an error when the input is truncated, negative, or misaligned for a
/// no-intermediate-buffering handle.
fn set_position_information(
    active: &ActiveIrp<'_>,
    stack: SetFileStack,
    opened_file: &mut OpenedObject<'_>,
) -> DriverResult<()> {
    let current_byte_offset = read_position_input(active, stack.length())?;
    let position = file_offset_from_large_integer(current_byte_offset)?;
    opened_file
        .data_transfer_mode()
        .validate_position(position.bytes())?;
    opened_file.set_current_file_position(position)
}

/// Source of the attributes stored by a create request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreationAttributeOrigin {
    /// A new link takes its content-indexing exclusion from the parent directory, whatever the
    /// caller requested (MS-FSA 2.1.5.1.1).
    NewChild {
        /// Overlay attributes of the parent directory observed in the creating mutation.
        parent: WindowsAttributes,
    },
    /// An overwritten or superseded stream receives the caller's merged attributes only.
    ExistingReset,
}

/// Applies Windows creation attributes to the exact staged node. Bits an application cannot
/// assign directly are ignored; node-kind preconditions are checked before staging.
/// # Errors
/// Returns ext4 metadata mutation failure.
pub(crate) fn set_creation_attributes(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    attributes: u32,
    origin: CreationAttributeOrigin,
    source: AttributeSource,
) -> DriverResult<()> {
    let metadata = FileMetadata::from(crate::metadata::staged_node_metadata(
        mutation, node, source,
    )?);
    let update = assigned_attributes(
        metadata,
        creation_attribute_bits(metadata.kind, attributes, origin),
    )?;
    let node = mutation.node(node)?;
    if let Some(security) = update.security() {
        mutation.set_posix_security(node, security)?;
    }
    if let Some(overlay) = update.overlay() {
        overlay.store(mutation, node)?;
    }
    Ok(())
}

/// One validated Windows automatic timestamp update, independent of explicit assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BasicTimeUpdate {
    /// Keep the current value and automatic-update policy.
    Keep,
    /// Keep the value and suppress subsequent I/O updates on this handle.
    Suppress,
    /// Keep the value and resume subsequent automatic updates.
    Resume,
    /// Assign an explicit timestamp and suppress subsequent automatic updates on this handle.
    Set(Ext4Timestamp),
}

impl BasicTimeUpdate {
    /// Interprets the Windows sentinel domain before metadata staging.
    /// # Errors
    /// Returns invalid parameter for other negative values or an unrepresentable time.
    fn decode(value: LARGE_INTEGER) -> DriverResult<Self> {
        match large_integer_quad(value) {
            0 => Ok(Self::Keep),
            -1 => Ok(Self::Suppress),
            -2 => Ok(Self::Resume),
            value if value < 0 => Err(DriverError::InvalidParameter),
            _ => Ok(Self::Set(windows_timestamp(value)?)),
        }
    }

    /// Selects the metadata value independently of automatic-update policy.
    const fn value(self, current: Ext4Timestamp) -> Ext4Timestamp {
        match self {
            Self::Set(time) => time,
            Self::Keep | Self::Suppress | Self::Resume => current,
        }
    }

    /// Selects the successor policy independently of explicit metadata assignment.
    const fn automatic(self, current: AutomaticTimeUpdate) -> AutomaticTimeUpdate {
        match self {
            Self::Suppress => AutomaticTimeUpdate::Suppressed,
            Self::Resume => AutomaticTimeUpdate::Enabled,
            Self::Set(_) => AutomaticTimeUpdate::Suppressed,
            Self::Keep => current,
        }
    }
}

/// Timestamp assignments and automatic-update selections validated together before staging.
#[derive(Clone, Copy, Debug)]
struct BasicTimeUpdates {
    /// Creation is explicitly assigned or kept; it has no automatic I/O update policy.
    created: Option<Ext4Timestamp>,
    /// Last-access value and policy.
    accessed: BasicTimeUpdate,
    /// Last-write value and policy.
    modified: BasicTimeUpdate,
    /// Change-time value and policy.
    changed: BasicTimeUpdate,
}

impl BasicTimeUpdates {
    /// Decodes every field before any core mutation.
    /// # Errors
    /// Returns invalid parameter for unsupported timestamp values.
    fn decode(info: wdk_sys::FILE_BASIC_INFORMATION) -> DriverResult<Self> {
        let created = match large_integer_quad(info.CreationTime) {
            -2..=0 => None,
            value if value < 0 => return Err(DriverError::InvalidParameter),
            _ => Some(windows_timestamp(info.CreationTime)?),
        };
        Ok(Self {
            created,
            accessed: BasicTimeUpdate::decode(info.LastAccessTime)?,
            modified: BasicTimeUpdate::decode(info.LastWriteTime)?,
            changed: BasicTimeUpdate::decode(info.ChangeTime)?,
        })
    }

    /// Explicit assignments override metadata side effects; only the selected handle's
    /// change-time suppression can discard the change caused by an attribute mutation.
    /// An explicit creation, access or write assignment is itself a status change; that
    /// transaction-time record is selected by [`Self::touches_change_time`].
    fn times(
        self,
        before: Ext4Times,
        after: Ext4Times,
        policy: HandleTimestampPolicy,
    ) -> Ext4Times {
        let changed = match self.changed {
            BasicTimeUpdate::Keep | BasicTimeUpdate::Resume if self.records_change_time(policy) => {
                after.changed()
            }
            _ => self.changed.value(before.changed()),
        };
        Ext4Times::new(
            self.accessed.value(before.accessed()),
            self.modified.value(before.modified()),
            changed,
            self.created.or(before.created()),
        )
    }

    /// Whether this request leaves the handle's change time automatic: an explicit or -1
    /// change time, or a retained suppression, keeps the request from recording status changes.
    fn records_change_time(self, policy: HandleTimestampPolicy) -> bool {
        self.changed.automatic(policy.changed) == AutomaticTimeUpdate::Enabled
    }

    /// Whether an explicit creation, access or write assignment must also stamp the change time
    /// with the transaction time (MS-FSA 2.1.5.15.2 steps 8.5, 10.1.2.5 and 12.1.2.5).
    fn touches_change_time(self, policy: HandleTimestampPolicy) -> bool {
        let assigns_other_time = self.created.is_some()
            || matches!(self.accessed, BasicTimeUpdate::Set(_))
            || matches!(self.modified, BasicTimeUpdate::Set(_));
        assigns_other_time && self.records_change_time(policy)
    }

    /// Explicit assignments and -1 suppress updates; -2 resumes them and zero retains policy.
    const fn policy(self, current: HandleTimestampPolicy) -> HandleTimestampPolicy {
        HandleTimestampPolicy {
            accessed: self.accessed.automatic(current.accessed),
            modified: self.modified.automatic(current.modified),
            changed: self.changed.automatic(current.changed),
        }
    }
}

/// Converts a validated positive Windows absolute timestamp to the ext4 time domain.
/// # Errors
/// Returns invalid parameter when Windows cannot represent this timestamp as Unix seconds.
#[expect(
    unsafe_code,
    reason = "the decoder receives an initialized Windows LARGE_INTEGER"
)]
fn windows_timestamp(value: LARGE_INTEGER) -> DriverResult<Ext4Timestamp> {
    let ticks = unsafe {
        // SAFETY: The basic-information decoder supplied an initialized LARGE_INTEGER.
        value.QuadPart
    };
    crate::kernel::time::ext4_timestamp(ticks)
}

/// Whether basic-information processing produced metadata that a mutation must publish.
enum BasicMetadataEffect {
    /// Only the originating handle's automatic-update policy can change.
    Unchanged,
    /// At least one inode or overlay update has been staged.
    Staged,
}

/// Applies attributes before final explicit timestamps so attribute setters cannot overwrite them.
/// A handle-policy change without a metadata difference has no journal publication to await.
/// # Errors
/// Returns invalid attributes or ext4 metadata staging failures.
fn apply_basic_information(
    update: BasicTimeUpdates,
    policy: HandleTimestampPolicy,
    attributes: u32,
    node_id: NodeId,
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    source: AttributeSource,
) -> DriverResult<BasicMetadataEffect> {
    let metadata = metadata_from_node(transaction, node_id, source)?;
    let attributes = set_basic_attributes(metadata, BasicAttributeTarget::of(node_id), attributes)?;
    let node = transaction.node(node_id)?;
    if let Some(security) = attributes.security() {
        transaction.set_posix_security(node, security)?;
    }
    if let Some(overlay) = attributes.overlay() {
        overlay.store(transaction, node)?;
    }
    let staged_times = crate::metadata::staged_node_metadata(transaction, node_id, source)?.times();
    let times = update.times(metadata.times, staged_times, policy);
    let touches_change_time = update.touches_change_time(policy);
    if times != staged_times {
        transaction.set_times(node, times)?;
    }
    if touches_change_time {
        transaction.touch_change_time(node)?;
    }
    Ok(if times != staged_times || touches_change_time {
        BasicMetadataEffect::Staged
    } else if attributes == BasicAttributeUpdate::empty() {
        BasicMetadataEffect::Unchanged
    } else {
        BasicMetadataEffect::Staged
    })
}

/// Restart-local timestamp preservation for one ordinary handle mutation.
#[derive(Debug)]
pub(crate) struct PreservedHandleTimes {
    /// Exact opened inode whose automatic changes may be suppressed.
    node: NodeId,
    /// Values in the epoch being mutated, before this request stages any changes.
    before: Ext4Times,
    /// Policy of the originating CCB; unrelated handles and paging I/O have independent authority.
    policy: HandleTimestampPolicy,
}

impl PreservedHandleTimes {
    /// Captures suppression only for ordinary I/O; basic-information assignments own their values.
    /// Times that this pass already gave earlier cached appends count as the original ones.
    /// # Errors
    /// Returns request/context decoding or metadata observation failures.
    pub(crate) fn capture(
        mut request: PendingIrpLease<'_>,
        is_set_information: bool,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<Option<Self>> {
        let target = request.with_active(|active| {
            let current = active.current_stack()?;
            if is_set_information && current.set_file()?.operation() == SetFileOperation::Basic {
                return Ok(None);
            }
            let opened = OpenedObject::decode(current.file_object()?)?;
            let policy = opened.timestamp_policy();
            Ok::<_, DriverError>(
                policy
                    .requires_journaled_write()
                    .then_some((opened.node(), policy)),
            )
        })?;
        let Some((node, policy)) = target else {
            return Ok(None);
        };
        Ok(Some(Self {
            node,
            before: mutation.staged_node_metadata(node)?.times(),
            policy,
        }))
    }

    /// Restores suppressed fields after automatic updates, before resolving the commit.
    /// # Errors
    /// Returns staged inode observation or timestamp staging failures.
    pub(crate) fn restore(self, mutation: &mut DriverMutationPass<'_, '_, '_>) -> DriverResult<()> {
        let after = mutation.staged_node_metadata(self.node)?.times();
        let retained = self.policy.preserve(self.before, after);
        if retained != after {
            let node = mutation.node(self.node)?;
            mutation.set_times(node, retained)?;
        }
        Ok(())
    }
}

/// Raw Windows disposition layout selected by the information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DispositionInputFormat {
    /// `FILE_DISPOSITION_INFORMATION`.
    Legacy,
    /// `FILE_DISPOSITION_INFORMATION_EX`.
    Extended,
}

/// Fully decoded effect and target state for one disposition request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileDispositionRequest {
    /// Requested deletion-state transition.
    action: FileDispositionAction,
    /// State selected by ordinary disposition or create-time delete-on-close.
    target: FileDispositionTarget,
}

impl FileDispositionRequest {
    /// Creates a request that retains the namespace link.
    const fn keep(target: FileDispositionTarget) -> Self {
        Self {
            action: FileDispositionAction::Keep,
            target,
        }
    }

    /// Creates a request that validates deletion under one read-only policy.
    const fn delete(target: FileDispositionTarget, readonly: DeleteReadonlyRequest) -> Self {
        Self {
            action: FileDispositionAction::Delete(readonly),
            target,
        }
    }
}

/// Deletion-state transition requested by a disposition input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileDispositionAction {
    /// Retain the link, cancelling only an ordinary mutable disposition state.
    Keep,
    /// Validate deletion, then publish or reaffirm the selected target state.
    Delete(DeleteReadonlyRequest),
    /// Remove the named link on the issuing FILE_OBJECT's Cleanup.
    Posix {
        /// Read-only override awaiting the issuing handle grant.
        readonly: DeleteReadonlyRequest,
        /// Whether MM must consent to image removal before publication.
        force_image: bool,
    },
}

/// Deletion state selected by extended `FILE_DISPOSITION_ON_CLOSE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileDispositionTarget {
    /// Operate on the ordinary cancellable disposition state.
    Mutable,
    /// Reaffirm the mandatory state created by `FILE_DELETE_ON_CLOSE`.
    CreateDeleteOnClose,
}

impl FileDispositionTarget {
    /// Validates that ON_CLOSE refers to a handle opened with `FILE_DELETE_ON_CLOSE`.
    /// # Errors
    ///
    /// Returns not-supported when an ON_CLOSE request targets an ordinary retained handle.
    const fn validate(self, create_deletion: CreateDeletion) -> DriverResult<()> {
        match (self, create_deletion) {
            (Self::CreateDeleteOnClose, CreateDeletion::Retain) => Err(DriverError::NotSupported),
            (Self::Mutable, _)
            | (
                Self::CreateDeleteOnClose,
                CreateDeletion::DeleteOnClose | CreateDeletion::KernelPagingDeleteOnClose,
            ) => Ok(()),
        }
    }
}

/// Raw read-only behavior selected before binding handle authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeleteReadonlyRequest {
    /// A Windows read-only attribute prevents deletion.
    Enforce,
    /// The request asks to bypass read-only protection when its handle has authority.
    Ignore,
}

impl DeleteReadonlyRequest {
    /// Binds requested behavior to retained `FILE_WRITE_ATTRIBUTES` authority.
    const fn bind(self, access: FileAttributesWriteAccess) -> DeleteReadonlyPolicy {
        match self {
            Self::Enforce => DeleteReadonlyPolicy::Enforce,
            Self::Ignore => DeleteReadonlyPolicy::Ignore(access),
        }
    }
}

/// Builds a disposition plan from one fully decoded handle and buffered input.
/// # Errors
///
/// Returns an error when the input is malformed, the handle lacks `DELETE`, unsupported extended
/// semantics are requested, or the handle has no deletable directory-entry identity.
fn disposition_plan(
    active: &ActiveIrp<'_>,
    stack: SetFileStack,
    opened: &OpenedObject<'_>,
    read: &mut impl CommittedReadPass,
    format: DispositionInputFormat,
) -> DriverResult<OrdinarySetFilePlan> {
    opened.require_delete_access()?;
    let request = match format {
        DispositionInputFormat::Legacy => {
            if !read_legacy_disposition_input(active, stack.length())? {
                FileDispositionRequest::keep(FileDispositionTarget::Mutable)
            } else {
                FileDispositionRequest::delete(
                    FileDispositionTarget::Mutable,
                    DeleteReadonlyRequest::Enforce,
                )
            }
        }
        DispositionInputFormat::Extended => {
            decode_extended_disposition(read_extended_disposition_input(active, stack.length())?)?
        }
    };
    request.target.validate(opened.create_deletion())?;
    opened.require_disposition_authority()?;
    match request.action {
        FileDispositionAction::Keep => {
            if request.target == FileDispositionTarget::CreateDeleteOnClose
                || opened.create_deletion() == CreateDeletion::Retain
            {
                opened.clear_delete_pending();
            }
            Ok(OrdinarySetFilePlan::Complete)
        }
        FileDispositionAction::Delete(readonly) | FileDispositionAction::Posix { readonly, .. } => {
            use crate::kernel::section::DeletionCheck;
            if opened.file_control_block().is_paging_file() {
                return Err(DriverError::NotSupported);
            }
            let readonly = readonly.bind(opened.file_attributes_write_access());
            let is_file = matches!(opened.node(), NodeId::File(_));
            let (pending, check) = match request.action {
                FileDispositionAction::Posix { force_image, .. } => {
                    let location = opened.location();
                    let OpenedLocation::DirectoryEntry { parent, name } = &*location else {
                        return Err(DriverError::CannotDelete);
                    };
                    let origin = read.open_retained_link_identity(*parent, name)?;
                    let pending = opened.prepare_posix_deletion(origin, readonly)?;
                    let check = (force_image && is_file).then_some(DeletionCheck::Image);
                    (pending, check)
                }
                FileDispositionAction::Keep | FileDispositionAction::Delete(_) => {
                    let pending = match request.target {
                        FileDispositionTarget::Mutable => {
                            PendingFileDeletion::try_from_disposition(&opened.location())?
                        }
                        FileDispositionTarget::CreateDeleteOnClose => {
                            PendingFileDeletion::try_from_delete_on_close(&opened.location())?
                        }
                    };
                    (pending, is_file.then_some(DeletionCheck::Full))
                }
            };
            Ok(OrdinarySetFilePlan::Disposition(
                PendingDispositionDeletion {
                    open: DispositionOpen::capture(opened),
                    pending,
                    check,
                    readonly,
                },
            ))
        }
    }
}

/// Selects the link-removal trigger independently of the requested attribute policy.
/// # Errors
/// Rejects unknown bits before any disposition change.
fn decode_extended_disposition(flags: wdk_sys::ULONG) -> DriverResult<FileDispositionRequest> {
    const KNOWN_FLAGS: wdk_sys::ULONG = wdk_sys::FILE_DISPOSITION_DELETE
        | wdk_sys::FILE_DISPOSITION_POSIX_SEMANTICS
        | wdk_sys::FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK
        | wdk_sys::FILE_DISPOSITION_ON_CLOSE
        | wdk_sys::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(DriverError::NotSupported);
    }
    let delete = flags & wdk_sys::FILE_DISPOSITION_DELETE != 0;
    let posix = flags & wdk_sys::FILE_DISPOSITION_POSIX_SEMANTICS != 0;
    let on_close = flags & wdk_sys::FILE_DISPOSITION_ON_CLOSE != 0;
    let ignore_readonly = flags & wdk_sys::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE != 0;
    let target = if on_close {
        FileDispositionTarget::CreateDeleteOnClose
    } else {
        FileDispositionTarget::Mutable
    };
    if !delete {
        return Ok(FileDispositionRequest::keep(target));
    }
    let readonly = if ignore_readonly {
        DeleteReadonlyRequest::Ignore
    } else {
        DeleteReadonlyRequest::Enforce
    };
    if posix {
        return Ok(FileDispositionRequest {
            action: FileDispositionAction::Posix {
                readonly,
                force_image: flags & wdk_sys::FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK != 0,
            },
            target,
        });
    }
    Ok(FileDispositionRequest::delete(target, readonly))
}

/// Validates the exact parent/name/inode identity before publishing delete-pending.
/// # Errors
///
/// Returns `CannotDelete` if the link no longer names the opened inode, if a read-only target
/// lacks an authorized override, or if ext4 inode flags forbid removing the name. Nonempty
/// directories are rejected. Lookup and metadata read failures propagate.
pub(crate) fn validate_pending_deletion(
    read: &mut impl CommittedReadPass,
    node: NodeId,
    target: &FileDeleteTarget,
    readonly: DeleteReadonlyPolicy,
    source: AttributeSource,
) -> DriverResult<()> {
    match read.lookup_child(target.parent(), target.name())? {
        ChildLookup::Found(child) if *child.node() == node => {}
        ChildLookup::Found(_) | ChildLookup::Special(_) | ChildLookup::NotFound => {
            return Err(DriverError::CannotDelete);
        }
    }
    // The removal itself runs after the handle closes, when no caller can see its failure.
    for inode in [node, NodeId::Directory(target.parent())] {
        if !read.load_node_metadata(inode)?.permits_namespace_change() {
            return Err(DriverError::CannotDelete);
        }
    }
    let metadata = metadata_from_node(read, node, source)?;
    readonly.validate_attributes(metadata.file_attributes)?;
    if let NodeId::Directory(directory_id) = node {
        require_empty_directory(read, directory_id)?;
    }
    Ok(())
}

/// Requires a directory to hold no entry other than its dot entries.
/// # Errors
/// Returns directory-not-empty or the underlying read error.
fn require_empty_directory(
    read: &mut impl CommittedReadPass,
    directory: DirectoryNodeId,
) -> DriverResult<()> {
    let mut reader = ext4_core::DirectoryReader::new(directory, DirectoryCursor::start());
    while let Some(entry) = read.next_directory_entry(&mut reader)? {
        if !matches!(entry.entry().name().bytes(), b"." | b"..") {
            return Err(DriverError::from(ext4_core::Error::DirectoryNotEmpty));
        }
    }
    Ok(())
}

/// Changes one directory's Windows case-sensitivity marker inside the mutation pass.
///
/// A request for the current state completes without staging. A change requires an empty
/// directory, as Windows does, and a casefold directory cannot become case-sensitive because ext4
/// casefold defines its comparison.
/// # Errors
/// Returns not-supported for a casefold directory, directory-not-empty, malformed marker, read or
/// staging failure.
fn set_directory_case_sensitivity(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    directory: DirectoryNodeId,
    marker: Option<crate::metadata::WindowsCaseSensitiveDirectory>,
) -> DriverResult<SetFileResolution> {
    use crate::metadata::DirectoryNameComparison;
    match (DirectoryNameComparison::load(mutation, directory)?, marker) {
        (DirectoryNameComparison::CaseSensitive, Some(_))
        | (DirectoryNameComparison::Casefold | DirectoryNameComparison::CallerSelected, None) => {
            return Ok(SetFileResolution::Complete(IrpCompletion::EMPTY));
        }
        (DirectoryNameComparison::Casefold, Some(_)) => return Err(DriverError::NotSupported),
        (DirectoryNameComparison::CallerSelected, Some(_))
        | (DirectoryNameComparison::CaseSensitive, None) => {}
    }
    require_empty_directory(mutation, directory)?;
    let node = mutation.node(NodeId::Directory(directory))?;
    match marker {
        Some(marker) => marker.store(mutation, node)?,
        None => crate::metadata::WindowsCaseSensitiveDirectory::remove(mutation, node)?,
    }
    Ok(SetFileResolution::Mutation(SetFilePublication::None))
}

/// Owned hard-link mutation decoded completely before the first suspension.
#[derive(Debug)]
struct HardLinkMutation {
    /// Existing inode that receives the additional name.
    source: HardLinkNodeId,
    /// Destination path with its explicit resolution base.
    target: NamespaceTargetPath,
    /// Existing-target behavior decoded from the link information class.
    target_collision: NamespaceTargetPolicy,
    /// Whether the source open established destination deletion authority.
    namespace_replacement: NamespaceReplacementAccess,
    /// Directory through which the handle reached the source.
    source_parent: Option<DirectoryNodeId>,
}

impl HardLinkMutation {
    /// Copies every caller and handle-dependent hard-link field into owned domain values.
    /// # Errors
    ///
    /// Returns an error when the source is a directory or deleted link, the handle has no parent
    /// identity, or the input path/flags are invalid.
    fn decode(
        active: &ActiveIrp<'_>,
        stack: SetFileStack,
        opened_file: &OpenedObject<'_>,
        format: NamespaceInformationFormat,
        parent: NamespaceParent<'_>,
    ) -> DriverResult<Self> {
        require_live_source_link(opened_file)?;
        let source = HardLinkNodeId::try_from(opened_file.node())
            .map_err(|_| DriverError::FileIsDirectory)?;
        let source_parent = match &*opened_file.location() {
            OpenedLocation::DirectoryEntry { parent, .. } => *parent,
            OpenedLocation::Root => return Err(DriverError::FileIsDirectory),
            OpenedLocation::FileReference(_) => return Err(DriverError::NotSupported),
        };
        let input = active.buffered_input(stack.length())?;
        let target_collision = format.target_collision(input)?;
        let target = NamespaceTargetPath::decode(
            input,
            source_parent,
            namespace_target_parent(parent, opened_file)?,
        )?;
        Ok(Self {
            source,
            target,
            target_collision,
            namespace_replacement: opened_file.namespace_replacement(),
            source_parent: Some(source_parent),
        })
    }
}

/// Rejects rename or hard-link creation through a link whose deletion is already pending.
/// # Errors
/// Returns access-denied, the Windows status for a namespace operation on a deleted link.
fn require_live_source_link(opened_file: &OpenedObject<'_>) -> DriverResult<()> {
    if opened_file.delete_pending() {
        Err(DriverError::AccessDenied)
    } else {
        Ok(())
    }
}

/// Inode named by an existing destination entry selected for replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplacedInode {
    /// The destination already names the source inode.
    Source,
    /// The destination names another inode, which loses this link.
    Other(HardLinkNodeId, OpenTargetPolicy),
}

/// Whether the replaced inode still has a name after losing the selected entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplacedInodeLinks {
    /// Another hard link still names the inode.
    Remaining,
    /// The entry was the final link; only unclosed handles can keep the inode.
    Exhausted,
}

impl ReplacedInodeLinks {
    /// Classifies the inode by its link count before the replacement.
    fn after_removal(links: Ext4LinkCount) -> Self {
        if links == Ext4LinkCount::ONE {
            Self::Exhausted
        } else {
            Self::Remaining
        }
    }
}

/// Decides whether the unclosed handles of an inode permit replacing one of its entries.
///
/// Windows judges the entry rather than the inode: handles opened through another hard link or
/// by file reference matter only when no link remains to keep the inode.
/// # Errors
/// An ordinary replacement is denied access while a handle would lose its entry or its inode. A
/// POSIX replacement conflicts only with a handle that withholds delete sharing from the entry.
const fn permit_replacement(
    policy: OpenTargetPolicy,
    links: ReplacedInodeLinks,
    handles: LinkHandleUse,
) -> DriverResult<()> {
    match (policy, links, handles) {
        (OpenTargetPolicy::PreserveStream, _, LinkHandleUse::DeletionRestricted) => {
            Err(DriverError::ShareAccessConflict)
        }
        (OpenTargetPolicy::PreserveStream, _, _)
        | (
            OpenTargetPolicy::RequireClosed,
            ReplacedInodeLinks::Remaining,
            LinkHandleUse::Unopened,
        ) => Ok(()),
        (OpenTargetPolicy::RequireClosed, _, _) => Err(DriverError::AccessDenied),
    }
}

/// Prepared namespace destination with the exact ext4 name selected for replacement.
#[derive(Debug)]
enum PreparedNamespaceDestination {
    /// No Windows-visible target exists.
    Vacant,
    /// The caller authorized replacement of this exact existing entry.
    Replace {
        /// Existing case-preserving ext4 name.
        existing_name: Ext4Name,
        /// Inode that currently owns the replaced entry.
        replaced: ReplacedInode,
    },
}

impl PreparedNamespaceDestination {
    /// Describes the committed entry that this destination takes over.
    /// # Errors
    /// Returns failures reading the parent or the replaced inode's xattrs.
    fn removed_link(
        &self,
        read: &mut impl CommittedReadPass,
        parent: DirectoryNodeId,
        source: NodeId,
    ) -> DriverResult<Option<LinkChange>> {
        let Self::Replace {
            existing_name,
            replaced,
        } = self
        else {
            return Ok(None);
        };
        let node = match replaced {
            ReplacedInode::Source => source,
            ReplacedInode::Other(node, _) => NodeId::from(*node),
        };
        crate::short_name::removed_link(read, parent, existing_name, node).map(Some)
    }

    /// Parent-directory effect required by this exact destination state.
    const fn oplock_effect(&self) -> NamespaceParentOplockEffect {
        match self {
            Self::Vacant => NamespaceParentOplockEffect::Change,
            Self::Replace { .. } => NamespaceParentOplockEffect::Removal,
        }
    }

    /// Another inode whose stream oplocks must break before its link is replaced.
    const fn superseded(&self) -> Option<HardLinkNodeId> {
        match self {
            Self::Replace {
                replaced: ReplacedInode::Other(node, _),
                ..
            } => Some(*node),
            Self::Vacant
            | Self::Replace {
                replaced: ReplacedInode::Source,
                ..
            } => None,
        }
    }

    /// Checks the handles of the replaced inode after its oplocks broke.
    ///
    /// While a handle is in cleanup, a refusal may still resolve, a handle of this entry may
    /// still own its deletion, and a stream cannot be handed to its remaining handles. Each of
    /// these waits for the release; handles of other links in cleanup do not matter.
    /// # Errors
    /// Returns the refusal of the handles that remain open, or a failure loading the inode.
    fn replacement_gate(
        &self,
        read: &mut impl CommittedReadPass,
        operations: &MountedVolumeAccess<'_>,
        parent: DirectoryNodeId,
    ) -> DriverResult<HandleGate> {
        let Self::Replace {
            existing_name,
            replaced: ReplacedInode::Other(target, policy),
        } = self
        else {
            return Ok(HandleGate::Proceed);
        };
        let node = NodeId::from(*target);
        let occupancy = operations.node_handle_occupancy(node);
        if occupancy == NodeHandleOccupancy::Vacant {
            return Ok(HandleGate::Proceed);
        }
        let location = OpenedLocation::try_directory_entry(parent, existing_name)?;
        let links = ReplacedInodeLinks::after_removal(read.load_node_metadata(node)?.links_count());
        let handles = operations.link_handle_use(node, &location);
        let independent =
            links == ReplacedInodeLinks::Remaining && handles == LinkHandleUse::Unopened;
        match occupancy {
            NodeHandleOccupancy::Releasing(releases) if !independent => {
                Ok(HandleGate::Await(releases))
            }
            NodeHandleOccupancy::Releasing(_)
            | NodeHandleOccupancy::Open
            | NodeHandleOccupancy::Vacant => {
                permit_replacement(*policy, links, handles).map(|()| HandleGate::Proceed)
            }
        }
    }

    /// Binds the installed spelling to the inode it displaces after namespace oplock checks.
    /// Only a final link needs an orphan, and only while a stream of the inode remains: after the
    /// last handle closes, the cache can still hold accepted data whose writeback needs the inode.
    /// Other links keep the inode in normal operation, but handles that selected the replaced
    /// entry must not follow a later file of that name.
    /// # Errors
    /// Rejects stale links, incompatible opens and failed victim or short-name preparation.
    fn bind<'a>(
        &'a self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        operations: &MountedVolumeAccess<'_>,
        parent: DirectoryNodeId,
    ) -> DriverResult<(
        NamespaceDestination<'a>,
        Option<crate::state::PreparedFileReplacement>,
    )> {
        let Self::Replace {
            existing_name,
            replaced,
        } = self
        else {
            return Ok((NamespaceDestination::Vacant, None));
        };
        let ordinary = NamespaceDestination::Replace { existing_name };
        let ReplacedInode::Other(target, _) = replaced else {
            return Ok((ordinary, None));
        };
        let node = NodeId::from(*target);
        let metadata =
            crate::metadata::staged_node_metadata(mutation, node, operations.attribute_source())?;
        let location = OpenedLocation::try_directory_entry(parent, existing_name)?;
        match ReplacedInodeLinks::after_removal(metadata.links_count()) {
            ReplacedInodeLinks::Remaining => {
                let publication = operations.prepare_link_replacement(node, &location)?;
                if crate::short_name::has_stored_linkset(&mutation.staged_xattrs(node)?) {
                    crate::short_name::forget(mutation, parent, existing_name, node)?;
                }
                Ok((ordinary, publication))
            }
            ReplacedInodeLinks::Exhausted => {
                let origin = mutation.open_retained_link_identity(parent, existing_name)?;
                if !origin.matches_allocation(node, metadata.allocation_generation()) {
                    return Err(DriverError::CannotDelete);
                }
                let Some(publication) = operations.prepare_file_replacement(&origin, &location)?
                else {
                    return Ok((ordinary, None));
                };
                if let NodeId::File(file) = node {
                    // An inode without a name accepts no later size change.
                    let appended = operations.stop_cached_appends(node)?;
                    super::data::stage_appended_data(mutation, file, appended)?;
                }
                // Only a file has data whose later writes set the archive attribute.
                let write_attribute = match target {
                    HardLinkNodeId::File(_) => Some(WindowsOverlay::retained_archive_attribute(
                        metadata.windows_attributes(),
                    )?),
                    HardLinkNodeId::Symlink(_) => None,
                };
                Ok((
                    NamespaceDestination::Retain {
                        existing_name,
                        origin,
                        write_attribute,
                    },
                    Some(publication),
                ))
            }
        }
    }

    /// Adds the superseded-inode requirement, if any, to a parent-only plan.
    fn complete_oplock_plan(&self, parents: NamespaceOplockPlan) -> NamespaceOplockPlan {
        match self.superseded() {
            Some(node) => parents.superseding(node),
            None => parents,
        }
    }

    /// Source link-count transition when this destination receives a hard link.
    const fn hard_link_count_effect(&self) -> HardLinkCountEffect {
        match self {
            Self::Replace {
                replaced: ReplacedInode::Source,
                ..
            } => HardLinkCountEffect::Preserve,
            Self::Vacant
            | Self::Replace {
                replaced: ReplacedInode::Other(_, _),
                ..
            } => HardLinkCountEffect::Increase,
        }
    }
}

/// Source link-count transition implied by the prepared destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HardLinkCountEffect {
    /// Replacing another name for the same inode preserves the count.
    Preserve,
    /// Creating a new name or replacing a different inode increments the count.
    Increase,
}

impl HardLinkCountEffect {
    /// Enforces the Windows hard-link count boundary only when the count will increase.
    /// # Errors
    ///
    /// Returns `TooManyLinks` once the source already has 1024 links.
    fn validate(self, links: Ext4LinkCount) -> DriverResult<()> {
        const WINDOWS_HARD_LINK_LIMIT: u16 = 1024;
        match self {
            Self::Preserve => Ok(()),
            Self::Increase
                if links
                    .known_count()
                    .is_some_and(|count| count < WINDOWS_HARD_LINK_LIMIT) =>
            {
                Ok(())
            }
            Self::Increase => Err(DriverError::from(ext4_core::Error::TooManyLinks)),
        }
    }
}

/// Ordered post-acceptance directory notifications for one hard-link mutation.
#[derive(Debug)]
pub(crate) struct HardLinkDirectoryChanges {
    /// First and always-present notification.
    first: DirectoryChange,
    /// Second notification required only for a case-preserving spelling change.
    second: Option<DirectoryChange>,
}

impl HardLinkDirectoryChanges {
    /// Reports the committed notification sequence.
    fn report(self, operations: &MountedVolumeAccess<'_>) {
        operations.report_directory_change(self.first);
        if let Some(second) = self.second {
            operations.report_directory_change(second);
        }
    }
}

/// Fully resolved hard-link write staged only after its exact parent oplock plan is authorized.
#[derive(Debug)]
struct PreparedHardLinkMutation {
    /// Existing inode that receives the additional name.
    source: HardLinkNodeId,
    /// Source identity used for metadata and notification publication.
    source_node: NodeId,
    /// Exact resolved destination directory.
    target_parent: DirectoryNodeId,
    /// Exact ext4 target spelling used by the transaction.
    target_name: Ext4Name,
    /// Validated target state and replacement spelling.
    destination: PreparedNamespaceDestination,
    /// Optional archive-bit projection prepared before writes begin.
    archive_overlay: Option<WindowsOverlay>,
    /// Fully allocated post-acceptance notification sequence.
    changes: HardLinkDirectoryChanges,
    /// Shared location update needed only when an existing same-inode link changes spelling.
    location: Option<PreparedLinkRename>,
    /// Inherited policy that the inode must own once two directories name it.
    policy: Option<ext4_security::NtDescriptor>,
}

impl PreparedHardLinkMutation {
    /// Resolves and validates every fallible hard-link input without staging an ext4 write.
    /// # Errors
    ///
    /// Returns a target-resolution, replacement-policy, link-limit, metadata, or allocation error.
    fn prepare(
        request: HardLinkMutation,
        operations: &mut MountedVolumeAccess<'_>,
        read: &mut impl CommittedReadPass,
        owned: &PendingIrpLease<'_>,
        authority: AccessAuthority<'_>,
    ) -> DriverResult<Self> {
        let HardLinkMutation {
            source,
            target,
            target_collision,
            namespace_replacement,
            source_parent,
        } = request;
        let source_node = NodeId::from(source);
        let (target_parent, lookup) = resolve_namespace_target(read, &target, operations.names())?;
        operations.ensure_directory_openable(target_parent)?;
        require_namespace_insertion(
            namespace_replacement,
            read,
            owned,
            target_parent,
            source_node,
            authority,
        )?;
        let source_metadata = metadata_from_node(read, source_node, operations.attribute_source())?;
        let (destination, changes) = prepare_hard_link_destination(
            operations,
            read,
            source_node,
            target_parent,
            &lookup,
            target_collision,
            namespace_replacement,
            owned,
            authority,
        )?;
        let target_name = lookup.into_requested();
        destination
            .hard_link_count_effect()
            .validate(source_metadata.links_count)?;
        let location = match &destination {
            PreparedNamespaceDestination::Replace {
                existing_name,
                replaced: ReplacedInode::Source,
            } if existing_name != &target_name => operations.prepare_link_rename(
                source_node,
                &OpenedLocation::try_directory_entry(target_parent, existing_name)?,
                OpenedLocation::try_directory_entry(target_parent, &target_name)?,
            )?,
            _ => None,
        };
        let archive_overlay = archive_overlay(source_metadata.overlay_attributes)?;
        let policy = crate::access_authority::detached_policy(
            read,
            source_node,
            source_parent,
            target_parent,
            authority,
        )?;
        Ok(Self {
            source,
            source_node,
            policy,
            target_parent,
            target_name,
            destination,
            archive_overlay,
            changes,
            location,
        })
    }

    /// Exact oplock authority required before this prepared write can be staged.
    fn oplock_plan(&self) -> NamespaceOplockPlan {
        self.destination
            .complete_oplock_plan(NamespaceOplockPlan::single(
                self.target_parent,
                self.destination.oplock_effect(),
            ))
    }

    /// Stages the already authorized hard-link mutation.
    /// # Errors
    ///
    /// Propagates errors resolving either end of the link, staging the archive overlay, creating
    /// or replacing the link, or preparing and storing its short name.
    fn apply(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        operations: &MountedVolumeAccess<'_>,
    ) -> DriverResult<SetFilePublication> {
        let alias = crate::short_name::prepare(
            mutation,
            self.target_parent,
            &self.target_name,
            None,
            operations.names(),
        )?;
        let mut names = DriverVec::try_with_capacity(2)?;
        if let Some(replaced) =
            self.destination
                .removed_link(mutation, self.target_parent, self.source_node)?
        {
            names.try_push(replaced)?;
        }
        if let Some(policy) = &self.policy {
            store_detached_policy(operations, mutation, self.source_node, policy)?;
        }
        let source = mutation.hard_link_source(self.source)?;
        let target_parent = mutation.directory(self.target_parent)?;
        if let Some(overlay) = self.archive_overlay {
            let node = mutation.node(self.source_node)?;
            overlay.store(mutation, node)?;
        }
        let (destination, displaced) =
            self.destination
                .bind(mutation, operations, self.target_parent)?;
        mutation.create_hard_link(source, target_parent, &self.target_name, destination)?;
        let stored = crate::short_name::store(
            mutation,
            self.target_parent,
            &self.target_name,
            self.source_node,
            alias,
        )?;
        names.try_push(LinkChange::added(
            self.target_parent,
            &self.target_name,
            stored,
        ))?;
        Ok(SetFilePublication::HardLink {
            location: self.location,
            names,
            notifications: crate::memory::boxed_try_with(|| Ok(self.changes))?,
            displaced,
        })
    }
}

/// Stores the policy that an inode keeps when its name leads to another directory. A full volume
/// must still let files be moved, for example to a recycle bin, so this may use reserved space.
/// # Errors
/// Returns value, allocation or ext4 attribute staging failure.
fn store_detached_policy(
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    policy: &ext4_security::NtDescriptor,
) -> DriverResult<()> {
    operations
        .security()
        .store(policy, mutation, node, ext4_core::AttributeSpace::Reserved)
}

/// Checks the installed link, then returns its exact spelling for the replacement plan.
/// # Errors
/// Propagates the location check failure before any replacement is prepared.
fn checked_destination_name(
    parent: DirectoryNodeId,
    name: Ext4Name,
    check: impl FnOnce(&OpenedLocation) -> DriverResult<()>,
) -> DriverResult<Ext4Name> {
    let location = OpenedLocation::DirectoryEntry { parent, name };
    check(&location)?;
    let OpenedLocation::DirectoryEntry { name, .. } = location else {
        return Err(DriverError::InternalInvariantViolation);
    };
    Ok(name)
}

/// Resolves collision policy into one exact hard-link destination and notification plan.
/// # Errors
///
/// Returns an error when a rejected collision exists or the target is a directory, read-only,
/// delete-pending, or not deletable by the requestor. Remaining handles are checked only after
/// the superseded inode's oplock break.
#[expect(
    clippy::too_many_arguments,
    reason = "collision resolution needs both lookup spellings and combines source-open authority with the requestor and identity projection for the resolved target"
)]
fn prepare_hard_link_destination(
    operations: &mut MountedVolumeAccess<'_>,
    read: &mut impl CommittedReadPass,
    source_node: NodeId,
    target_parent: DirectoryNodeId,
    lookup: &crate::namespace::ComponentLookup<'_>,
    target_collision: NamespaceTargetPolicy,
    namespace_replacement: NamespaceReplacementAccess,
    owned: &PendingIrpLease<'_>,
    authority: AccessAuthority<'_>,
) -> DriverResult<(PreparedNamespaceDestination, HardLinkDirectoryChanges)> {
    let target = crate::namespace::lookup_child(read, target_parent, lookup, operations.names())?;
    let target_name = lookup.requested();
    let target = match target {
        ChildLookup::NotFound => {
            return Ok((
                PreparedNamespaceDestination::Vacant,
                HardLinkDirectoryChanges {
                    first: DirectoryChange::new(
                        read,
                        authority,
                        target_parent,
                        target_name,
                        source_node,
                        DirectoryChangeAction::Added,
                    )?,
                    second: None,
                },
            ));
        }
        ChildLookup::Found(_) | ChildLookup::Special(_)
            if target_collision == NamespaceTargetPolicy::Reject =>
        {
            return Err(DriverError::ObjectNameCollision);
        }
        // A FIFO, socket or device link cannot be removed, like a directory link.
        ChildLookup::Special(_) => return Err(DriverError::CannotDelete),
        ChildLookup::Found(target) => target,
    };
    let (_, installed_name, target_node) = target.into_parts();
    if matches!(target_node, NodeId::Directory(_)) {
        return Err(DriverError::CannotDelete);
    }
    let existing_name = checked_destination_name(target_parent, installed_name, |location| {
        operations.ensure_location_openable(target_node, location)
    })?;
    let replaced = if target_node == source_node {
        ReplacedInode::Source
    } else {
        require_namespace_replacement(
            namespace_replacement,
            read,
            owned,
            target_node,
            target_parent,
            authority,
        )?;
        let NamespaceTargetPolicy::Replace { open, .. } = target_collision else {
            return Err(DriverError::ObjectNameCollision);
        };
        ReplacedInode::Other(
            HardLinkNodeId::try_from(target_node).map_err(|_| DriverError::CannotDelete)?,
            open,
        )
    };
    let target_metadata = metadata_from_node(read, target_node, operations.attribute_source())?;
    if replacement_requires_attribute_access(
        target_metadata.kind,
        target_metadata.file_attributes,
        target_collision,
    )
    .map_err(|_| DriverError::CannotDelete)?
    {
        let descriptor = crate::request::security::CreateSecurityDescriptor::for_node(
            read,
            target_node,
            Some(target_parent),
            authority,
        )?;
        owned
            .namespace_subject()?
            .require_write_attributes(descriptor.as_native())?;
    }

    let changes = if &existing_name == target_name {
        HardLinkDirectoryChanges {
            first: DirectoryChange::hard_link_replaced(
                read,
                authority,
                target_parent,
                target_name,
            )?
            .with_tunnel(
                read,
                target_parent,
                &existing_name,
                target_node,
                operations.names(),
            )?,
            second: None,
        }
    } else {
        HardLinkDirectoryChanges {
            first: DirectoryChange::new(
                read,
                authority,
                target_parent,
                &existing_name,
                target_node,
                DirectoryChangeAction::Removed,
            )?
            .with_tunnel(
                read,
                target_parent,
                &existing_name,
                target_node,
                operations.names(),
            )?,
            second: Some(DirectoryChange::new(
                read,
                authority,
                target_parent,
                target_name,
                source_node,
                DirectoryChangeAction::Added,
            )?),
        }
    };
    Ok((
        PreparedNamespaceDestination::Replace {
            existing_name,
            replaced,
        },
        changes,
    ))
}

/// A root-relative destination can be resolved without an I/O Manager parent open.
/// # Errors
/// Returns failure loading the actual directory or checking its insertion rights.
fn require_namespace_insertion(
    access: NamespaceReplacementAccess,
    read: &mut impl CommittedReadPass,
    owned: &PendingIrpLease<'_>,
    parent: DirectoryNodeId,
    source: NodeId,
    authority: AccessAuthority<'_>,
) -> DriverResult<()> {
    if access == NamespaceReplacementAccess::Restore {
        return Ok(());
    }
    let directory =
        crate::request::security::CreateSecurityDescriptor::for_directory(read, parent, authority)?;
    owned.namespace_subject()?.require_insertion(
        directory.as_native(),
        matches!(source, NodeId::Directory(_)),
    )
}

/// Authorizes replacement against the exact target and parent resolved in this epoch.
/// A restore open retains destination deletion authority. Other opens use the original
/// set-information requestor's access to the resolved target or parent.
/// # Errors
/// Returns descriptor, captured-subject or native access-check failures before any write is staged.
fn require_namespace_replacement(
    access: NamespaceReplacementAccess,
    read: &mut impl CommittedReadPass,
    owned: &PendingIrpLease<'_>,
    target: NodeId,
    parent: DirectoryNodeId,
    authority: AccessAuthority<'_>,
) -> DriverResult<()> {
    if access == NamespaceReplacementAccess::Restore {
        return Ok(());
    }
    let target = crate::request::security::CreateSecurityDescriptor::for_node(
        read,
        target,
        Some(parent),
        authority,
    )?;
    let parent =
        crate::request::security::CreateSecurityDescriptor::for_directory(read, parent, authority)?;
    owned
        .namespace_subject()?
        .require_replacement(target.as_native(), parent.as_native())
}

/// Returns the archive transition required by a successful file modification.
/// # Errors
///
/// Returns an error when the combined overlay cannot inhabit the ext4 Windows-attribute domain.
pub(super) fn archive_overlay(
    current_attributes: wdk_sys::ULONG,
) -> DriverResult<Option<WindowsOverlay>> {
    if current_attributes & WindowsAttributes::ARCHIVE != 0 {
        return Ok(None);
    }
    Ok(Some(WindowsOverlay::new(WindowsAttributes::new(
        current_attributes | WindowsAttributes::ARCHIVE,
    )?)))
}

/// Verifies the opened namespace link against committed state before any rename or no-op.
/// # Errors
/// Returns name-not-found if the saved link was removed or now names another inode.
fn validate_rename_source(
    read: &mut impl CommittedReadPass,
    parent: DirectoryNodeId,
    name: &Ext4Name,
    node: NodeId,
) -> DriverResult<()> {
    match read.lookup_child(parent, name)? {
        ChildLookup::Found(child) if *child.node() == node => Ok(()),
        ChildLookup::Found(_) | ChildLookup::Special(_) | ChildLookup::NotFound => {
            Err(DriverError::ObjectNameNotFound)
        }
    }
}

/// Replacement authority applies to one destination after lookup and access checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NamespaceTargetPolicy {
    /// An occupied destination is a collision.
    Reject,
    /// Both flags remain independent until the target's attributes and users are known.
    Replace {
        /// Treatment of other opens on an existing destination.
        open: OpenTargetPolicy,
        /// Explicit override still requires target attribute access.
        readonly: DeleteReadonlyRequest,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpenTargetPolicy {
    /// Ordinary replacement cannot displace a live handle.
    RequireClosed,
    /// POSIX replacement preserves the exact old stream and detaches its name.
    PreserveStream,
}

/// Determines whether an occupied rename destination needs a target attribute access check.
/// # Errors
/// Rejects directory replacement and read-only replacement without the explicit override.
fn replacement_requires_attribute_access(
    kind: FileMetadataKind,
    attributes: u32,
    policy: NamespaceTargetPolicy,
) -> DriverResult<bool> {
    if kind == FileMetadataKind::Directory {
        return Err(DriverError::AccessDenied);
    }
    if attributes & wdk_sys::FILE_ATTRIBUTE_READONLY == 0 {
        return Ok(false);
    }
    if matches!(
        policy,
        NamespaceTargetPolicy::Replace {
            readonly: DeleteReadonlyRequest::Ignore,
            ..
        }
    ) {
        Ok(true)
    } else {
        Err(DriverError::AccessDenied)
    }
}

/// Owned rename mutation decoded completely before the first suspension.
#[derive(Debug)]
struct RenameMutation {
    /// Current parent identity.
    source_parent: DirectoryNodeId,
    /// Current exact ext4 name.
    source_name: Ext4Name,
    /// Node being moved.
    source_node: NodeId,
    /// Destination path with its explicit resolution base.
    target: NamespaceTargetPath,
    /// Existing-target behavior decoded from the rename information class.
    target_collision: NamespaceTargetPolicy,
    /// Whether the source open established destination deletion authority.
    namespace_replacement: NamespaceReplacementAccess,
}

impl RenameMutation {
    /// Copies every caller and handle-dependent rename field into owned domain values.
    /// # Errors
    ///
    /// Returns an error when the input layout, source location, or destination path is invalid.
    fn decode(
        active: &ActiveIrp<'_>,
        stack: SetFileStack,
        opened_file: &OpenedObject<'_>,
        format: NamespaceInformationFormat,
        parent: NamespaceParent<'_>,
    ) -> DriverResult<Self> {
        opened_file.require_delete_access()?;
        require_live_source_link(opened_file)?;
        let (source_parent, source_name) = match &*opened_file.location() {
            OpenedLocation::DirectoryEntry { parent, name } => (*parent, name.try_to_owned_name()?),
            OpenedLocation::Root => {
                return Err(DriverError::from(ext4_core::Error::CannotRemoveRoot));
            }
            OpenedLocation::FileReference(_) => return Err(DriverError::NotSupported),
        };
        let input = active.buffered_input(stack.length())?;
        let target_collision = format.target_collision(input)?;
        let target = NamespaceTargetPath::decode(
            input,
            source_parent,
            namespace_target_parent(parent, opened_file)?,
        )?;
        Ok(Self {
            source_parent,
            source_name,
            source_node: opened_file.node(),
            target,
            target_collision,
            namespace_replacement: opened_file.namespace_replacement(),
        })
    }
}

/// Namespace effect of a Windows rename, independent of the core's POSIX rename contract.
enum RenameNamespaceAction {
    /// Move a link into a vacant location or replace a different inode.
    Move(PreparedNamespaceDestination),
    /// Remove the source link while retaining an existing link to the same inode.
    Coalesce {
        /// Committed spelling of the surviving destination entry.
        existing_name: Ext4Name,
    },
}
/// Shared-link publication selected by the committed namespace effect.
enum RenameLinkPublication {
    /// Every source handle follows the moved link.
    Move(OpenedLocation),
    /// Source handles join the destination's existing shared identity.
    Coalesce {
        /// Existing identity retained by destination handles before this commit.
        existing: OpenedLocation,
        /// Committed spelling shared by source and destination handles after publication.
        destination: OpenedLocation,
    },
}

/// Resolved operands for a rename that changes the namespace.
struct PreparedRenameMutation {
    /// Source directory before the rename.
    source_parent: DirectoryNodeId,
    /// Exact source spelling retained by the opened handle.
    source_name: Ext4Name,
    /// Exact inode whose source link is moved or removed.
    source_node: NodeId,
    /// Destination directory resolved in the current epoch.
    target_parent: DirectoryNodeId,
    /// Exact destination spelling.
    target_name: Ext4Name,
    /// Exact occupied entry selected for replacement, or a verified vacant destination.
    destination: RenameNamespaceAction,
    /// Parent-directory oplock effects derived from the resolved target state.
    oplocks: NamespaceOplockPlan,
    /// New handle location published only after acceptance.
    location: OpenedLocation,
    /// Fully allocated post-acceptance notification sequence.
    notifications: RenameDirectoryNameChanges,
    /// Advisory destination metadata retained until the same mutation can apply it.
    tunneled: Option<crate::kernel::name_tunnel::TunneledName>,
    /// Inherited policy that the inode must own in a different directory.
    policy: Option<ext4_security::NtDescriptor>,
}

impl PreparedRenameMutation {
    /// Resolves and allocates a rename transcript without staging an ext4 write.
    /// Path traversal and notification construction release their scratch before namespace edits.
    /// # Errors
    ///
    /// Returns a namespace-resolution, replacement-policy, notification, or allocation error.
    #[inline(never)]
    fn prepare(
        request: RenameMutation,
        operations: &mut MountedVolumeAccess<'_>,
        read: &mut impl CommittedReadPass,
        owned: &PendingIrpLease<'_>,
        authority: AccessAuthority<'_>,
    ) -> DriverResult<Option<Self>> {
        let RenameMutation {
            source_parent,
            source_name,
            source_node,
            target,
            target_collision,
            namespace_replacement,
        } = request;
        validate_rename_source(read, source_parent, &source_name, source_node)?;
        let (target_parent, lookup) = resolve_namespace_target(read, &target, operations.names())?;
        operations.ensure_directory_openable(source_parent)?;
        operations.ensure_directory_openable(target_parent)?;
        if source_parent == target_parent && &source_name == lookup.requested() {
            return Ok(None);
        }
        require_namespace_insertion(
            namespace_replacement,
            read,
            owned,
            target_parent,
            source_node,
            authority,
        )?;
        let child =
            crate::namespace::lookup_child(read, target_parent, &lookup, operations.names())?;
        let target_name = lookup.into_requested();
        let (destination, replaced_target) = match child {
            ChildLookup::NotFound => (
                RenameNamespaceAction::Move(PreparedNamespaceDestination::Vacant),
                None,
            ),
            ChildLookup::Found(child) if *child.node() == source_node => {
                let (_, installed_name, _) = child.into_parts();
                let existing_name =
                    checked_destination_name(target_parent, installed_name, |location| {
                        operations.ensure_location_openable(source_node, location)
                    })?;
                if source_parent != target_parent || existing_name != source_name {
                    let removed = if existing_name != target_name {
                        Some(
                            DirectoryChange::new(
                                read,
                                authority,
                                target_parent,
                                &existing_name,
                                source_node,
                                DirectoryChangeAction::Removed,
                            )?
                            .with_tunnel(
                                read,
                                target_parent,
                                &existing_name,
                                source_node,
                                operations.names(),
                            )?,
                        )
                    } else {
                        None
                    };
                    (RenameNamespaceAction::Coalesce { existing_name }, removed)
                } else {
                    (
                        RenameNamespaceAction::Move(PreparedNamespaceDestination::Vacant),
                        None,
                    )
                }
            }
            ChildLookup::Special(_) if target_collision == NamespaceTargetPolicy::Reject => {
                return Err(DriverError::ObjectNameCollision);
            }
            // A FIFO, socket or device link cannot be removed, like a directory target.
            ChildLookup::Special(_) => return Err(DriverError::AccessDenied),
            ChildLookup::Found(child) => {
                let NamespaceTargetPolicy::Replace { open, .. } = target_collision else {
                    return Err(DriverError::ObjectNameCollision);
                };
                require_namespace_replacement(
                    namespace_replacement,
                    read,
                    owned,
                    *child.node(),
                    target_parent,
                    authority,
                )?;
                let metadata =
                    metadata_from_node(read, *child.node(), operations.attribute_source())?;
                if replacement_requires_attribute_access(
                    metadata.kind,
                    metadata.file_attributes,
                    target_collision,
                )? {
                    let descriptor = crate::request::security::CreateSecurityDescriptor::for_node(
                        read,
                        *child.node(),
                        Some(target_parent),
                        authority,
                    )?;
                    owned
                        .namespace_subject()?
                        .require_write_attributes(descriptor.as_native())?;
                }
                let (_, installed_name, target_node) = child.into_parts();
                let existing_name =
                    checked_destination_name(target_parent, installed_name, |location| {
                        operations.ensure_location_openable(target_node, location)
                    })?;
                let replaced =
                    HardLinkNodeId::try_from(target_node).map_err(|_| DriverError::AccessDenied)?;
                let removed = DirectoryChange::new(
                    read,
                    authority,
                    target_parent,
                    &existing_name,
                    target_node,
                    DirectoryChangeAction::Removed,
                )?
                .with_tunnel(
                    read,
                    target_parent,
                    &existing_name,
                    target_node,
                    operations.names(),
                )?;
                (
                    RenameNamespaceAction::Move(PreparedNamespaceDestination::Replace {
                        existing_name,
                        replaced: ReplacedInode::Other(replaced, open),
                    }),
                    Some(removed),
                )
            }
        };
        let notifications = RenameDirectoryNameChanges {
            replaced_target,
            old_source_name: DirectoryChange::new(
                read,
                authority,
                source_parent,
                &source_name,
                source_node,
                if matches!(destination, RenameNamespaceAction::Coalesce { .. }) {
                    DirectoryChangeAction::Removed
                } else {
                    DirectoryChangeAction::RenamedOldName
                },
            )?
            .with_tunnel(
                read,
                source_parent,
                &source_name,
                source_node,
                operations.names(),
            )?,
            new_source_name: match &destination {
                RenameNamespaceAction::Coalesce { existing_name }
                    if existing_name == &target_name =>
                {
                    None
                }
                RenameNamespaceAction::Coalesce { .. } => Some(DirectoryChange::new(
                    read,
                    authority,
                    target_parent,
                    &target_name,
                    source_node,
                    DirectoryChangeAction::Added,
                )?),
                RenameNamespaceAction::Move(_) => Some(DirectoryChange::new(
                    read,
                    authority,
                    target_parent,
                    &target_name,
                    source_node,
                    DirectoryChangeAction::RenamedNewName,
                )?),
            },
        };
        let target_effect = if notifications.replaced_target.is_some() {
            NamespaceParentOplockEffect::Removal
        } else {
            NamespaceParentOplockEffect::Change
        };
        let parents = NamespaceOplockPlan::rename(source_parent, target_parent, target_effect);
        let oplocks = match &destination {
            RenameNamespaceAction::Move(destination) => destination.complete_oplock_plan(parents),
            RenameNamespaceAction::Coalesce { .. } => parents,
        };
        let parent_metadata = read.load_node_metadata(NodeId::Directory(target_parent))?;
        let tunneled = if matches!(source_node, NodeId::File(_)) && !parent_metadata.is_encrypted()
        {
            operations.name_tunnel().find(
                crate::kernel::name_tunnel::directory_key(parent_metadata),
                target.target_name(),
            )?
        } else {
            None
        };
        let policy = crate::access_authority::detached_policy(
            read,
            source_node,
            Some(source_parent),
            target_parent,
            authority,
        )?;
        Ok(Some(Self {
            policy,
            source_parent,
            source_name,
            source_node,
            target_parent,
            target_name: target_name.try_to_owned_name()?,
            destination,
            oplocks,
            location: OpenedLocation::DirectoryEntry {
                parent: target_parent,
                name: target_name,
            },
            notifications,
            tunneled,
        }))
    }

    /// Stages the authorized rename and returns its allocation-free publication state.
    /// # Errors
    ///
    /// Propagates errors updating aliases, resolving parents, staging the move or coalescing links,
    /// restoring a tunneled creation time, or preparing the handle's new location. A directory
    /// cannot be coalesced.
    #[inline(never)]
    fn apply(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        operations: &MountedVolumeAccess<'_>,
        request: &mut PendingIrpLease<'_>,
        file_object: crate::state::KernelFileObject,
    ) -> DriverResult<SetFilePublication> {
        let Self {
            source_parent,
            source_name,
            source_node,
            target_parent,
            target_name,
            destination,
            location,
            notifications,
            tunneled,
            policy,
            ..
        } = self;
        if let Some(policy) = &policy {
            store_detached_policy(operations, mutation, source_node, policy)?;
        }
        let target_parent_id = target_parent;
        let alias = crate::short_name::prepare(
            mutation,
            target_parent,
            &target_name,
            tunneled.as_ref().and_then(|cached| cached.alias),
            operations.names(),
        )?;
        let mut names = DriverVec::try_with_capacity(3)?;
        names.try_push(crate::short_name::removed_link(
            mutation,
            source_parent,
            &source_name,
            source_node,
        )?)?;
        let taken_over = match &destination {
            RenameNamespaceAction::Move(destination) => {
                destination.removed_link(mutation, target_parent, source_node)?
            }
            RenameNamespaceAction::Coalesce { existing_name } => {
                Some(crate::short_name::removed_link(
                    mutation,
                    target_parent,
                    existing_name,
                    source_node,
                )?)
            }
        };
        if let Some(link) = taken_over {
            names.try_push(link)?;
        }
        crate::short_name::forget(mutation, source_parent, &source_name, source_node)?;
        let source_parent = mutation.directory(source_parent)?;
        let target_parent = mutation.directory(target_parent)?;
        let mut displaced = None;
        let location = match destination {
            RenameNamespaceAction::Move(destination) => {
                let (bound, victim) = destination.bind(mutation, operations, target_parent_id)?;
                displaced = victim;
                mutation.rename_child(
                    source_parent,
                    &source_name,
                    target_parent,
                    &target_name,
                    bound,
                )?;
                RenameLinkPublication::Move(location)
            }
            RenameNamespaceAction::Coalesce { existing_name } => {
                match source_node {
                    NodeId::File(_) => mutation.unlink_file(source_parent, &source_name)?,
                    NodeId::Symlink(_) => mutation.remove_symlink(source_parent, &source_name)?,
                    NodeId::Directory(_) => return Err(DriverError::InternalInvariantViolation),
                }
                if existing_name != target_name {
                    mutation.rename_child(
                        target_parent,
                        &existing_name,
                        target_parent,
                        &target_name,
                        NamespaceDestination::Vacant,
                    )?;
                }
                RenameLinkPublication::Coalesce {
                    existing: OpenedLocation::DirectoryEntry {
                        parent: target_parent_id,
                        name: existing_name,
                    },
                    destination: location,
                }
            }
        };
        let stored =
            crate::short_name::store(mutation, target_parent_id, &target_name, source_node, alias)?;
        names.try_push(LinkChange::added(target_parent_id, &target_name, stored))?;
        if let Some(tunneled) = tunneled {
            let times = mutation.staged_node_metadata(source_node)?.times();
            let selected = mutation.node(source_node)?;
            mutation.set_times(
                selected,
                Ext4Times::new(
                    times.accessed(),
                    times.modified(),
                    times.changed(),
                    Some(tunneled.created),
                ),
            )?;
        }
        Ok(SetFilePublication::Rename {
            displaced,
            names,
            location: request_location_publication(request, file_object, location)?,
            notifications: crate::memory::boxed_try_with(|| Ok(notifications))?,
        })
    }
}

/// Committed directory-name changes caused by one non-no-op rename operation.
#[derive(Debug)]
pub(crate) struct RenameDirectoryNameChanges {
    /// Existing target entry removed by a replace-capable rename.
    replaced_target: Option<DirectoryChange>,
    /// Source entry under its former name.
    old_source_name: DirectoryChange,
    /// Source entry under its new name.
    new_source_name: Option<DirectoryChange>,
}

impl RenameDirectoryNameChanges {
    /// Reports every name transition after the corresponding ext4 transaction commits.
    fn report(self, operations: &MountedVolumeAccess<'_>) {
        if let Some(replaced_target) = self.replaced_target {
            operations.report_directory_change(replaced_target);
        }
        operations.report_directory_change(self.old_source_name);
        if let Some(change) = self.new_source_name {
            operations.report_directory_change(change);
        }
    }
}

/// Sets a regular file size by extending sparse or truncating allocated ranges.
/// # Errors
///
/// Returns an error when the current file size cannot be loaded or the ext4 resize transaction
/// fails.
fn set_regular_file_size(
    transaction: &mut DriverMutationPass<'_, '_, '_>,
    file_id: FileNodeId,
    new_size: FileSize,
) -> DriverResult<()> {
    let current = regular_file_size(transaction, file_id)?;
    if new_size == current {
        return Ok(());
    }

    let file = transaction.file(file_id)?;
    if new_size > current {
        transaction.extend_file(file, new_size)?;
    } else {
        transaction.truncate_file(file, new_size)?;
    }
    Ok(())
}
/// # Errors
/// A failed IRP capture skips decoding. Otherwise the record decoder supplies the error.
fn decode_file_information_input<T>(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
    decode: impl FnOnce(&[u8]) -> DriverResult<T>,
) -> DriverResult<T> {
    let input = active.buffered_input(length)?;
    decode(input)
}

/// Only the fixed native prefix reaches the decoder. Trailing bytes are ignored.
/// # Errors
/// A short prefix yields `BufferTooSmall`. Otherwise the decoder owns any field-read error.
fn decode_fixed_file_information<T>(
    bytes: &[u8],
    record_length: usize,
    decode: impl FnOnce(LittleEndianInput<'_>) -> DriverResult<T>,
) -> DriverResult<T> {
    let record = bytes
        .get(..record_length)
        .ok_or(DriverError::BufferTooSmall)?;
    decode(LittleEndianInput::new(record))
}

/// # Errors
/// Capture and [basic record](decode_basic_information_record) errors precede time updates.
fn read_basic_information_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<wdk_sys::FILE_BASIC_INFORMATION> {
    decode_file_information_input(active, length, decode_basic_information_record)
}

/// # Errors
/// [Record bounds](decode_fixed_file_information) include native padding after `FileAttributes`.
/// Signed timestamps pass through to [sentinel validation](BasicTimeUpdates::decode).
fn decode_basic_information_record(bytes: &[u8]) -> DriverResult<wdk_sys::FILE_BASIC_INFORMATION> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_BASIC_INFORMATION>(),
        |input| {
            Ok(wdk_sys::FILE_BASIC_INFORMATION {
                CreationTime: LARGE_INTEGER {
                    QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                        wdk_sys::FILE_BASIC_INFORMATION,
                        CreationTime
                    )))?,
                },
                LastAccessTime: LARGE_INTEGER {
                    QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                        wdk_sys::FILE_BASIC_INFORMATION,
                        LastAccessTime
                    )))?,
                },
                LastWriteTime: LARGE_INTEGER {
                    QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                        wdk_sys::FILE_BASIC_INFORMATION,
                        LastWriteTime
                    )))?,
                },
                ChangeTime: LARGE_INTEGER {
                    QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                        wdk_sys::FILE_BASIC_INFORMATION,
                        ChangeTime
                    )))?,
                },
                FileAttributes: input.read_u32(WireOffset::new(core::mem::offset_of!(
                    wdk_sys::FILE_BASIC_INFORMATION,
                    FileAttributes
                )))?,
            })
        },
    )
}

/// EOF and valid-data-length requests share this signed input layout.
/// # Errors
/// Propagates capture and [EOF record](decode_end_of_file_record) errors.
fn read_end_of_file_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<LARGE_INTEGER> {
    decode_file_information_input(active, length, decode_end_of_file_record)
}

/// # Errors
/// Only [record bounds](decode_fixed_file_information) apply here.
/// [Size conversion](file_size_from_large_integer) rejects negative EOF.
fn decode_end_of_file_record(bytes: &[u8]) -> DriverResult<LARGE_INTEGER> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_END_OF_FILE_INFORMATION>(),
        |input| {
            Ok(LARGE_INTEGER {
                QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                    wdk_sys::FILE_END_OF_FILE_INFORMATION,
                    EndOfFile
                )))?,
            })
        },
    )
}

/// # Errors
/// Rejects unavailable input or a malformed [allocation record](decode_allocation_size_record).
fn read_allocation_size_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<LARGE_INTEGER> {
    decode_file_information_input(active, length, decode_allocation_size_record)
}

/// # Errors
/// Only [layout errors](decode_fixed_file_information) propagate. Allocation size remains signed.
fn decode_allocation_size_record(bytes: &[u8]) -> DriverResult<LARGE_INTEGER> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_ALLOCATION_INFORMATION>(),
        |input| {
            Ok(LARGE_INTEGER {
                QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                    wdk_sys::FILE_ALLOCATION_INFORMATION,
                    AllocationSize
                )))?,
            })
        },
    )
}

/// # Errors
/// Rejects a missing system buffer or [incomplete cursor](decode_position_record).
fn read_position_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<LARGE_INTEGER> {
    decode_file_information_input(active, length, decode_position_record)
}

/// # Errors
/// Propagates [field access errors](decode_fixed_file_information).
/// [Position assignment](set_position_information) checks sign and alignment.
fn decode_position_record(bytes: &[u8]) -> DriverResult<LARGE_INTEGER> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_POSITION_INFORMATION>(),
        |input| {
            Ok(LARGE_INTEGER {
                QuadPart: input.read_i64(WireOffset::new(core::mem::offset_of!(
                    wdk_sys::FILE_POSITION_INFORMATION,
                    CurrentByteOffset
                )))?,
            })
        },
    )
}

/// # Errors
/// Propagates capture failure or a missing [delete byte](decode_legacy_disposition_record).
fn read_legacy_disposition_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<bool> {
    decode_file_information_input(active, length, decode_legacy_disposition_record)
}

/// # Errors
/// Only the [prefix check](decode_fixed_file_information) can fail. Any nonzero byte means delete.
fn decode_legacy_disposition_record(bytes: &[u8]) -> DriverResult<bool> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_DISPOSITION_INFORMATION>(),
        |input| {
            Ok(input.read_u8(WireOffset::new(core::mem::offset_of!(
                wdk_sys::FILE_DISPOSITION_INFORMATION,
                DeleteFile
            )))? != 0)
        },
    )
}

/// # Errors
/// Rejects unreadable input or [incomplete disposition flags](decode_extended_disposition_record).
fn read_extended_disposition_input(
    active: &ActiveIrp<'_>,
    length: IrpBufferLength,
) -> DriverResult<u32> {
    decode_file_information_input(active, length, decode_extended_disposition_record)
}

/// # Errors
/// Reports [wire errors](decode_fixed_file_information) before
/// [disposition policy](decode_extended_disposition) checks flag combinations.
fn decode_extended_disposition_record(bytes: &[u8]) -> DriverResult<u32> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_DISPOSITION_INFORMATION_EX>(),
        |input| {
            input.read_u32(WireOffset::new(core::mem::offset_of!(
                wdk_sys::FILE_DISPOSITION_INFORMATION_EX,
                Flags
            )))
        },
    )
}

/// # Errors
/// Propagates capture failure or a missing [directory flag word](decode_case_sensitive_record).
fn read_case_sensitive_input(active: &ActiveIrp<'_>, length: IrpBufferLength) -> DriverResult<u32> {
    decode_file_information_input(active, length, decode_case_sensitive_record)
}

/// Decodes an explicitly sized 8.3 component. A zero byte count deletes the alias.
/// # Errors
/// Returns invalid parameter for incomplete UTF-16, invalid DOS syntax and names outside the
/// supported OEM subset, as MS-FSA 2.1.5.15.14 step 3.4 requires for a name that is not 8.3.
fn decode_short_name(bytes: &[u8]) -> DriverResult<Option<crate::short_name::ShortName>> {
    let count =
        decode_fixed_file_information(bytes, 4, |input| input.read_u32(WireOffset::new(0)))?;
    if count == 0 {
        return Ok(None);
    }
    if count > 24 || count % 2 != 0 {
        return Err(DriverError::InvalidParameter);
    }
    let size = usize::try_from(count).map_err(|_| DriverError::InvalidParameter)?;
    let encoded = bytes
        .get(4..)
        .and_then(|tail| tail.get(..size))
        .ok_or(DriverError::InfoLengthMismatch)?;
    let mut units = [0_u16; 12];
    for (unit, pair) in units.iter_mut().zip(encoded.as_chunks::<2>().0) {
        *unit = u16::from_le_bytes(*pair);
    }
    units
        .get(..size / 2)
        .and_then(crate::short_name::ShortName::from_any_case)
        .map(Some)
        .ok_or(DriverError::InvalidParameter)
}

/// # Errors
/// A [record error](decode_fixed_file_information) prevents reading the flag word.
/// Unknown bits reach [marker validation](decode_case_sensitive_flags).
fn decode_case_sensitive_record(bytes: &[u8]) -> DriverResult<u32> {
    decode_fixed_file_information(
        bytes,
        core::mem::size_of::<wdk_sys::FILE_CASE_SENSITIVE_INFORMATION>(),
        |input| {
            input.read_u32(WireOffset::new(core::mem::offset_of!(
                wdk_sys::FILE_CASE_SENSITIVE_INFORMATION,
                Flags
            )))
        },
    )
}

/// Maps the defined case-sensitivity flags to the requested marker.
/// # Errors
///
/// Returns invalid parameter for undefined flags.
fn decode_case_sensitive_flags(
    flags: u32,
) -> DriverResult<Option<crate::metadata::WindowsCaseSensitiveDirectory>> {
    match flags {
        0 => Ok(None),
        wdk_sys::FILE_CS_FLAG_CASE_SENSITIVE_DIR => {
            Ok(Some(crate::metadata::WindowsCaseSensitiveDirectory))
        }
        _ => Err(DriverError::InvalidParameter),
    }
}

/// Decoded variable-length namespace destination shared by rename and hard-link information.
#[derive(Debug, Eq, PartialEq)]
struct NamespaceTargetPath {
    /// Directory from which the path starts.
    parent: DirectoryNodeId,
    /// Non-empty path below the selected parent.
    path: NonEmptyWindowsPath,
}

/// Converts Windows-resolved parent authority before a mutation can suspend.
/// # Errors
/// Rejects non-directory destinations and cross-volume operations.
fn namespace_target_parent(
    parent: NamespaceParent<'_>,
    source: &OpenedObject<'_>,
) -> DriverResult<Option<DirectoryNodeId>> {
    match parent {
        NamespaceParent::SourceDirectory => Ok(None),
        NamespaceParent::TargetDirectory(file_object) => {
            if !file_object.address().shares_volume(source.file_object()) {
                return Err(DriverError::NotSameDevice);
            }
            let target = OpenedDirectory::decode(file_object)?;
            if target.volume() != source.volume() {
                return Err(DriverError::NotSameDevice);
            }
            OpenedObject::decode(file_object)?.require_linked()?;
            Ok(Some(target.id()))
        }
    }
}

/// Consumes a Cache Manager VDL notification without mutating the logical file or journal.
/// Sparse holes are initialized zeroes, so committed VDL equals EOF. This notification remains
/// legal after CLEANUP and enters no handle lane or main resource that its Cc caller could hold.
/// # Errors
/// Rejects a malformed notification, a non-file target, or an announced bound beyond EOF.
pub(crate) fn advance_valid_data_length(
    mut request: PendingIrpLease<'_>,
) -> DriverResult<IrpCompletion> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let stack = current.set_file()?;
        if stack.operation() != SetFileOperation::AdvanceValidDataLength {
            return Err(DriverError::InvalidDeviceRequest);
        }
        let opened = OpenedRegularFile::decode(current.file_object()?)?;
        let announced =
            file_size_from_large_integer(read_end_of_file_input(active, stack.length())?)?;
        let sizes = opened.file_control_block().stream_sizes()?;
        let eof = u64::try_from(sizes.file_size())
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        valid_data_notification(announced, FileSize::from_bytes(eof))
    })
}

/// A fully initialized stream accepts only VDL notifications within its committed EOF.
/// # Errors
/// Rejects an announcement that would claim initialization beyond the logical file.
fn valid_data_notification(announced: FileSize, eof: FileSize) -> DriverResult<IrpCompletion> {
    if announced > eof {
        return Err(DriverError::InvalidParameter);
    }
    Ok(IrpCompletion::EMPTY)
}

/// Acknowledges explicit VDL assignment for an already initialized ext4 stream.
///
/// Holes and unwritten extents read as zero, so ext4's initialized logical bound is EOF.
/// Only a positive assignment equal to that bound is admissible: a smaller value would
/// reduce VDL, and a larger value would exceed EOF. This operation never converts unwritten
/// extents into readable stale media data or changes allocation.
/// # Errors
/// Rejects absent initial-open privilege, malformed input, or a bound different from EOF.
pub(crate) fn set_valid_data_length(
    mut request: PendingIrpLease<'_>,
) -> DriverResult<IrpCompletion> {
    request.with_active(|active| {
        let current = active.current_stack()?;
        let stack = current.set_file()?;
        if stack.operation() != SetFileOperation::ValidDataLength {
            return Err(DriverError::InvalidDeviceRequest);
        }
        let opened = OpenedRegularFile::decode(current.file_object()?)?;
        let announced =
            file_size_from_large_integer(read_end_of_file_input(active, stack.length())?)?;
        let eof = u64::try_from(opened.file_control_block().stream_sizes()?.file_size())
            .map_err(|_| DriverError::InternalInvariantViolation)?;
        explicit_valid_data_length(
            opened.valid_data_length_access(),
            announced,
            FileSize::from_bytes(eof),
        )
    })
}

/// Applies the initial-open authority and initialized-bound contract without media effects.
/// # Errors
/// Returns privilege-not-held for an unprivileged initial open and invalid parameter for a reduction.
fn explicit_valid_data_length(
    access: crate::irp::ValidDataLengthAccess,
    announced: FileSize,
    eof: FileSize,
) -> DriverResult<IrpCompletion> {
    if access != crate::irp::ValidDataLengthAccess::Granted {
        return Err(DriverError::SecurityCheckFailed(
            wdk_sys::STATUS_PRIVILEGE_NOT_HELD,
        ));
    }
    if announced.bytes() == 0 || announced != eof {
        return Err(DriverError::InvalidParameter);
    }
    Ok(IrpCompletion::EMPTY)
}

impl NamespaceTargetPath {
    /// Decodes the common FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION path layout.
    /// # Errors
    ///
    /// Returns an error for a truncated input, a root handle without its I/O Manager parent,
    /// an invalid leaf, or a relative multi-component path without a resolved destination.
    fn decode(
        bytes: &[u8],
        opened_parent: DirectoryNodeId,
        target_parent: Option<DirectoryNodeId>,
    ) -> DriverResult<Self> {
        if bytes.len() < core::mem::size_of::<wdk_sys::FILE_LINK_INFORMATION>() {
            return Err(DriverError::InfoLengthMismatch);
        }
        if target_parent.is_none() && has_root_directory(bytes)? {
            return Err(DriverError::InvalidParameter);
        }
        let name_length = usize::try_from(
            LittleEndianInput::new(bytes)
                .read_u32(wire_offset(FILE_NAMESPACE_NAME_LENGTH_OFFSET))?,
        )
        .map_err(|_| DriverError::InvalidParameter)?;
        if name_length == 0 || name_length & 1 != 0 {
            return Err(DriverError::InvalidParameter);
        }
        let name_bytes = input_range(bytes, FILE_NAMESPACE_NAME_OFFSET, name_length)?;
        let (units, remainder) = name_bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(DriverError::InvalidParameter);
        }
        // The I/O Manager already resolved the destination parent. Ignore the captured
        // DOS/NT prefix and own only the final component, splitting on whole UTF-16 units.
        // Like the open that resolved the parent, this accepts one trailing separator.
        if let Some(parent) = target_parent {
            let leaf = units
                .strip_suffix(&[UTF16_BACKSLASH_LE])
                .unwrap_or(units)
                .rsplit(|unit| *unit == UTF16_BACKSLASH_LE)
                .next()
                .filter(|leaf| !leaf.is_empty())
                .ok_or(DriverError::InvalidName)?;
            return Ok(Self {
                parent,
                path: NonEmptyWindowsPath {
                    parents: DriverVec::new(),
                    target_name: WindowsName::from_utf16_le(leaf)?,
                },
            });
        }
        let (parent, path_units) = match units.split_first() {
            Some((first, rest)) if *first == UTF16_BACKSLASH_LE => (DirectoryNodeId::ROOT, rest),
            // Without a root the name is one leaf beside the opened link. MS-FSA 2.1.5.15.7
            // step 10.1 fixes this status for links, and NTFS returns it for renames too.
            Some(_) if units.contains(&UTF16_BACKSLASH_LE) => {
                return Err(DriverError::InvalidName);
            }
            Some(_) => (opened_parent, units),
            None => return Err(DriverError::InvalidParameter),
        };
        Ok(Self {
            parent,
            path: NonEmptyWindowsPath::from_utf16_le_path(path_units)?,
        })
    }

    /// Returns the directory from which resolution starts.
    const fn parent(&self) -> DirectoryNodeId {
        self.parent
    }

    /// Returns parent components before the target name.
    fn parents(&self) -> &[WindowsName] {
        self.path.parents()
    }

    /// Returns the final target name.
    fn target_name(&self) -> &WindowsName {
        self.path.target_name()
    }
}

/// Both information classes use the same discriminator and bits for these operations.
const _: () = {
    assert!(wdk_sys::FILE_LINK_REPLACE_IF_EXISTS == wdk_sys::FILE_RENAME_REPLACE_IF_EXISTS);
    assert!(wdk_sys::FILE_LINK_POSIX_SEMANTICS == wdk_sys::FILE_RENAME_POSIX_SEMANTICS);
    assert!(
        wdk_sys::FILE_LINK_IGNORE_READONLY_ATTRIBUTE
            == wdk_sys::FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
    );
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NamespaceInformationFormat {
    /// The byte form treats padding as unspecified.
    ReplaceIfExistsByte,
    /// Extended forms carry the complete ULONG.
    Flags,
}

impl NamespaceInformationFormat {
    /// # Errors
    /// Rejects a short union or flags outside the supported replacement operations.
    fn target_collision(self, bytes: &[u8]) -> DriverResult<NamespaceTargetPolicy> {
        let flags = match self {
            Self::ReplaceIfExistsByte => match bytes
                .get(FILE_NAMESPACE_REPLACE_IF_EXISTS_OFFSET)
                .ok_or(DriverError::BufferTooSmall)?
            {
                0 => 0,
                _ => wdk_sys::FILE_LINK_REPLACE_IF_EXISTS,
            },
            Self::Flags => {
                LittleEndianInput::new(bytes).read_u32(wire_offset(FILE_NAMESPACE_FLAGS_OFFSET))?
            }
        };
        if flags
            & !(wdk_sys::FILE_LINK_REPLACE_IF_EXISTS
                | wdk_sys::FILE_LINK_POSIX_SEMANTICS
                | wdk_sys::FILE_LINK_IGNORE_READONLY_ATTRIBUTE)
            != 0
        {
            return Err(DriverError::NotSupported);
        }
        if flags & wdk_sys::FILE_LINK_REPLACE_IF_EXISTS == 0 {
            return Ok(NamespaceTargetPolicy::Reject);
        }
        Ok(NamespaceTargetPolicy::Replace {
            open: if flags & wdk_sys::FILE_LINK_POSIX_SEMANTICS != 0 {
                OpenTargetPolicy::PreserveStream
            } else {
                OpenTargetPolicy::RequireClosed
            },
            readonly: if flags & wdk_sys::FILE_LINK_IGNORE_READONLY_ATTRIBUTE != 0 {
                DeleteReadonlyRequest::Ignore
            } else {
                DeleteReadonlyRequest::Enforce
            },
        })
    }
}

/// Nonempty rename or hard-link path relative to the selected resolution base.
#[derive(Debug, Eq, PartialEq)]
struct NonEmptyWindowsPath {
    /// Intermediate directories between the selected base and the final name.
    parents: DriverVec<WindowsName>,
    /// Leaf name to create or replace.
    target_name: WindowsName,
}

impl NonEmptyWindowsPath {
    /// Splits borrowed little-endian units after the caller has selected the starting directory.
    /// The last component names the target; preceding components select its parent.
    /// # Errors
    ///
    /// Rejects empty input and leading, repeated or trailing separators. Windows name
    /// validation and allocation of the components or parent list can also fail.
    fn from_utf16_le_path(units: &[[u8; 2]]) -> DriverResult<Self> {
        let mut components = units.split(|unit| *unit == UTF16_BACKSLASH_LE);
        let leaf = components
            .next_back()
            .filter(|name| !name.is_empty())
            .ok_or(DriverError::InvalidParameter)?;
        // Framing takes precedence over name syntax, even in a later parent.
        let parent_count = components.clone().try_fold(0_usize, |count, parent| {
            if parent.is_empty() {
                return Err(DriverError::InvalidParameter);
            }
            count.checked_add(1).ok_or(DriverError::InvalidBufferSize)
        })?;
        let mut parents = DriverVec::try_with_capacity(parent_count)?;
        for component in components {
            parents
                .push_reserved_owned(WindowsName::from_utf16_le(component)?)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self {
            parents,
            target_name: WindowsName::from_utf16_le(leaf)?,
        })
    }

    /// Returns the components to traverse before resolving the leaf.
    fn parents(&self) -> &[WindowsName] {
        self.parents.as_slice()
    }

    /// Final path component.
    const fn target_name(&self) -> &WindowsName {
        &self.target_name
    }
}

/// Offset of the legacy namespace-information ReplaceIfExists field.
const FILE_NAMESPACE_REPLACE_IF_EXISTS_OFFSET: usize = 0;
/// Offset of the extended namespace-information Flags field.
const FILE_NAMESPACE_FLAGS_OFFSET: usize = 0;
/// Offset of the namespace-information RootDirectory field.
const FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET: usize = 8;
/// Offset of the namespace-information FileNameLength field.
const FILE_NAMESPACE_NAME_LENGTH_OFFSET: usize = 16;
/// Offset of the namespace-information FileName field.
const FILE_NAMESPACE_NAME_OFFSET: usize = 20;
/// UTF-16 backslash separator.
pub(super) const UTF16_BACKSLASH: u16 = 0x005C;
/// The same separator in the counted little-endian namespace input.
const UTF16_BACKSLASH_LE: [u8; 2] = UTF16_BACKSLASH.to_le_bytes();

/// Observes whether Windows supplied a root handle requiring a resolved target parent.
/// # Errors
///
/// Returns an error when the root-directory handle field is truncated.
fn has_root_directory(bytes: &[u8]) -> DriverResult<bool> {
    Ok(input_range(
        bytes,
        FILE_NAMESPACE_ROOT_DIRECTORY_OFFSET,
        core::mem::size_of::<wdk_sys::HANDLE>(),
    )?
    .iter()
    .any(|byte| *byte != 0))
}

/// Resolves the target parent directory and final ext4 name for a namespace mutation.
/// # Errors
///
/// Returns an error when any parent component is absent or not a directory, or the target Windows
/// name cannot be converted to an ext4 name.
fn resolve_namespace_target<'name>(
    read: &mut impl CommittedReadPass,
    target: &'name NamespaceTargetPath,
    names: &crate::namespace::NameIndex,
) -> DriverResult<(DirectoryNodeId, crate::namespace::ComponentLookup<'name>)> {
    let mut parent_id = target.parent();
    for component in target.parents() {
        let parent = read
            .load_directory(parent_id)
            .map_err(namespace_parent_load_error)?;
        let child = crate::namespace::lookup_child(
            read,
            parent.id(),
            &NameCase::Insensitive.lookup(component).encode()?,
            names,
        )?;
        match child {
            ChildLookup::Found(child) => {
                let NodeId::Directory(directory_id) = *child.node() else {
                    return Err(DriverError::ObjectPathNotFound);
                };
                if crate::metadata::read_symlink(read, NodeId::Directory(directory_id))?.is_some() {
                    return Err(DriverError::NotSupported);
                }
                parent_id = directory_id;
            }
            ChildLookup::Special(_) | ChildLookup::NotFound => {
                return Err(DriverError::ObjectPathNotFound);
            }
        };
    }
    Ok((
        parent_id,
        NameCase::Insensitive
            .lookup(target.target_name())
            .encode()?,
    ))
}

/// Distinguishes an invalid directory identity from failures of the parent read itself.
fn namespace_parent_load_error(error: ext4_core::Error) -> DriverError {
    match error {
        ext4_core::Error::InvalidInode | ext4_core::Error::WrongInodeKind => {
            DriverError::ObjectPathNotFound
        }
        // The mutation resolver must still see a suspended core read to submit it to storage.
        error => DriverError::Core(error),
    }
}

/// Returns an immutable checked input byte range.
/// # Errors
///
/// Returns an error when `offset..offset + length` overflows or is outside `bytes`.
fn input_range(bytes: &[u8], offset: usize, length: usize) -> DriverResult<&[u8]> {
    wire_range(offset, length)?.read_from(bytes)
}

/// POSIX write bits that make Windows READONLY false.
const POSIX_WRITE_BITS: u16 = 0o222;
/// Owner write bit restored when Windows READONLY is cleared.
const POSIX_OWNER_WRITE_BIT: u16 = 0o200;

/// Domain updates derived from FILE_BASIC_INFORMATION attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BasicAttributeUpdate {
    /// POSIX security update needed to reflect FILE_ATTRIBUTE_READONLY.
    security: Option<Ext4Security>,
    /// Windows overlay xattr update for attributes not owned by POSIX mode or node kind.
    overlay: Option<WindowsOverlay>,
}

impl BasicAttributeUpdate {
    /// Creates an empty attribute update.
    const fn empty() -> Self {
        Self {
            security: None,
            overlay: None,
        }
    }

    /// Creates an attribute update from independent domain mutations.
    const fn new(security: Option<Ext4Security>, overlay: Option<WindowsOverlay>) -> Self {
        Self { security, overlay }
    }

    /// POSIX security update.
    const fn security(self) -> Option<Ext4Security> {
        self.security
    }

    /// Windows overlay update.
    const fn overlay(self) -> Option<WindowsOverlay> {
        self.overlay
    }
}

/// Bits eligible for assignment. Basic-information requests also check the node kind and
/// preserve protected root attributes.
const ASSIGNABLE_ATTRIBUTES: u32 = WindowsAttributes::SUPPORTED_MASK;

/// The root directory keeps its hidden and system state against basic-information requests.
const ROOT_PROTECTED_ATTRIBUTES: u32 = WindowsAttributes::HIDDEN | WindowsAttributes::SYSTEM;

/// Basic-information attribute scope: the volume root has a narrower assignable set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BasicAttributeTarget {
    /// The volume root directory.
    Root,
    /// Any other node.
    NonRoot,
}

impl BasicAttributeTarget {
    /// Classifies the opened node.
    fn of(node: NodeId) -> Self {
        if node == NodeId::Directory(DirectoryNodeId::ROOT) {
            Self::Root
        } else {
            Self::NonRoot
        }
    }
}

/// Derives POSIX permission and Windows overlay updates from `FILE_BASIC_INFORMATION`.
/// Zero requests no change. Otherwise select assignable bits, retaining the root's current
/// hidden and system bits even when the request specifies different values.
/// # Errors
///
/// Rejects a directory bit on a non-directory or a temporary bit on a directory. Propagates
/// failures to encode the adjusted permissions or overlay.
fn set_basic_attributes(
    metadata: FileMetadata,
    target: BasicAttributeTarget,
    attributes: wdk_sys::ULONG,
) -> DriverResult<BasicAttributeUpdate> {
    if attributes == 0 {
        return Ok(BasicAttributeUpdate::empty());
    }
    validate_kind_attribute(metadata, attributes)?;
    let mut assigned = attributes & ASSIGNABLE_ATTRIBUTES;
    if target == BasicAttributeTarget::Root {
        assigned = (assigned & !ROOT_PROTECTED_ATTRIBUTES)
            | (metadata.overlay_attributes & ROOT_PROTECTED_ATTRIBUTES);
    }
    assigned_attributes(metadata, assigned)
}

/// Selects the attribute word stored by a create request: assignable request bits, the parent's
/// content-indexing exclusion for a new link, and the archive bit every data file receives.
fn creation_attribute_bits(
    kind: FileMetadataKind,
    requested: u32,
    origin: CreationAttributeOrigin,
) -> u32 {
    let mut assigned = requested & ASSIGNABLE_ATTRIBUTES;
    if let CreationAttributeOrigin::NewChild { parent } = origin {
        assigned = (assigned & !WindowsAttributes::NOT_CONTENT_INDEXED)
            | (parent.bits() & WindowsAttributes::NOT_CONTENT_INDEXED);
    }
    if kind == FileMetadataKind::File {
        assigned |= WindowsAttributes::ARCHIVE;
    }
    assigned
}

/// Builds the POSIX-mode and overlay updates that make `assigned` the node's complete set of
/// assignable attributes.
/// # Errors
///
/// Returns an error when the adjusted permissions or overlay cannot be represented.
fn assigned_attributes(
    metadata: FileMetadata,
    assigned: u32,
) -> DriverResult<BasicAttributeUpdate> {
    let (security, overlay_bits) = match metadata.attribute_source {
        AttributeSource::Overlay => (None, assigned & WindowsAttributes::SUPPORTED_MASK),
        // A read-only bit stored under the Windows model stays dormant instead of being lost.
        AttributeSource::Mode => (
            readonly_security_update(metadata.security, assigned)?,
            (assigned & WindowsAttributes::SUPPORTED_MASK & !WindowsAttributes::READONLY)
                | (metadata.overlay_attributes & WindowsAttributes::READONLY),
        ),
    };
    let overlay = if overlay_bits == metadata.overlay_attributes {
        None
    } else {
        Some(WindowsOverlay::new(WindowsAttributes::new(overlay_bits)?))
    };
    Ok(BasicAttributeUpdate::new(security, overlay))
}

/// Builds a POSIX security update for FILE_ATTRIBUTE_READONLY.
/// # Errors
///
/// Returns an error when the adjusted permissions cannot be represented.
fn readonly_security_update(
    security: Ext4Security,
    attributes: wdk_sys::ULONG,
) -> DriverResult<Option<Ext4Security>> {
    let current_permissions = security.permissions().as_u16();
    let requested_permissions = if attributes & wdk_sys::FILE_ATTRIBUTE_READONLY != 0 {
        current_permissions & !POSIX_WRITE_BITS
    } else {
        current_permissions | POSIX_OWNER_WRITE_BIT
    };
    if requested_permissions == current_permissions {
        return Ok(None);
    }
    Ok(Some(Ext4Security::new(
        security.owner(),
        Ext4Permissions::new(requested_permissions)?,
    )))
}

/// Rejects basic-information attributes that contradict the opened node kind
/// (MS-FSA 2.1.5.15.2 steps 2.5 and 2.6).
/// # Errors
///
/// Returns invalid parameter for a directory bit on a non-directory or a temporary bit on a
/// directory.
fn validate_kind_attribute(metadata: FileMetadata, attributes: wdk_sys::ULONG) -> DriverResult<()> {
    let is_directory = metadata.kind == FileMetadataKind::Directory;
    if attributes & wdk_sys::FILE_ATTRIBUTE_DIRECTORY != 0 && !is_directory {
        return Err(DriverError::InvalidParameter);
    }
    if attributes & WindowsAttributes::TEMPORARY != 0 && is_directory {
        return Err(DriverError::InvalidParameter);
    }
    Ok(())
}

/// Returns a non-negative file size from a Windows LARGE_INTEGER.
/// # Errors
///
/// Returns an error when the LARGE_INTEGER contains a negative size.
pub(super) fn file_size_from_large_integer(value: LARGE_INTEGER) -> DriverResult<FileSize> {
    let value = large_integer_quad(value);
    if value < 0 {
        return Err(DriverError::InvalidParameter);
    }
    Ok(FileSize::from_bytes(
        u64::try_from(value).map_err(|_| DriverError::InvalidParameter)?,
    ))
}

/// Returns a non-negative file offset from a Windows LARGE_INTEGER.
/// # Errors
///
/// Returns an error when the LARGE_INTEGER contains a negative offset.
fn file_offset_from_large_integer(value: LARGE_INTEGER) -> DriverResult<FileOffset> {
    let value = large_integer_quad(value);
    Ok(FileOffset::from_bytes(
        u64::try_from(value).map_err(|_| DriverError::InvalidParameter)?,
    ))
}

/// Returns the size of a regular file inode, including what this pass already staged.
/// # Errors
///
/// Returns an error when `file_id` cannot be observed as a live inode.
pub(super) fn regular_file_size(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    file_id: FileNodeId,
) -> DriverResult<FileSize> {
    Ok(mutation.staged_node_metadata(NodeId::File(file_id))?.size())
}

/// Returns the signed payload of a LARGE_INTEGER.
#[expect(
    unsafe_code,
    reason = "LARGE_INTEGER exposes its signed payload through the generated WDK union field"
)]
fn large_integer_quad(value: LARGE_INTEGER) -> i64 {
    unsafe {
        // SAFETY: `QuadPart` is the LARGE_INTEGER representation used by this
        // driver for Windows time and file-size values.
        value.QuadPart
    }
}
