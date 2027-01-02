//! Child authorization, transaction staging, and first-open publication.

use core::{num::NonZeroU32, ptr::NonNull};

use ext4_core::{CommittedReadPass, DirectoryNodeId, Ext4Name, Ext4Security, NodeId};
use ext4_security::{ChildKind, NtDescriptor};

use crate::{
    access_authority::AccessAuthority,
    irp::{
        AtomicOplockReservation, CreateAction, CreateCompletion, CreateDeletion,
        CreateTargetRequirement, GrantedAccess, NamespaceOplockPlan, NamespaceParentOplockEffect,
    },
    kernel::{
        name_expression::NameCase,
        status::{DriverError, DriverResult},
    },
    namespace::{LinkChange, WindowsName},
    request::{ea::CreateEa, paging_file, security::CreateSecurityDescriptor},
    state::{
        ChildCreationTarget, DirectoryChange, DirectoryChangeAction, FileControlBlock,
        KernelFileObject, MountedVolumeAccess, OpenedAliases, OpenedLocation, OpenedNodeMode,
        PendingChildCreation, PendingFileDeletion, ShareClaim, StagedNodeStreamMetadata,
    },
};

use super::attachment::{CreateHandlePolicy, PendingFileControlBlockClaim, PreparedNodeAttachment};
use super::{CreateCompletionOwner, DriverMutationPass};

/// Namespace allocation authority for one checked parent, name and child kind.
pub(super) struct AuthorizedChildCreation<'a> {
    /// Keeps the FILE_OBJECT alive until first-open preparation.
    owner: CreateCompletionOwner<'a>,
    /// Handle rights granted against the child's projected descriptor.
    granted_access: GrantedAccess,
    /// Directory whose add-child access was checked.
    parent: DirectoryNodeId,
    /// Exact ext4 leaf selected in the checked parent.
    name: Ext4Name,
    /// Short spellings of the directories above the new leaf.
    aliases: OpenedAliases,
    /// Kind and initial owner/mode used when staging the inode.
    target: ChildCreationTarget,
    /// Complete Windows policy stored with the inode under that access model.
    descriptor: Option<NtDescriptor>,
}

impl<'a> AuthorizedChildCreation<'a> {
    /// Authorizes the parent namespace change and the first handle independently.
    /// # Errors
    ///
    /// Returns parent metadata/descriptor errors or native creation/privilege denial before staging
    /// a namespace mutation.
    pub(super) fn authorize(
        mut owner: CreateCompletionOwner<'a>,
        parent: DirectoryNodeId,
        name: Ext4Name,
        aliases: OpenedAliases,
        read: &mut impl CommittedReadPass,
    ) -> DriverResult<Self> {
        let requirement = owner.parameters().target_requirement();
        let kind = match requirement {
            CreateTargetRequirement::Directory => ChildKind::Directory,
            CreateTargetRequirement::Any | CreateTargetRequirement::NonDirectory => ChildKind::File,
        };
        owner
            .metadata
            .validate_new_child(kind, owner.parameters().deletion())?;
        let required = match kind {
            ChildKind::Directory => wdk_sys::FILE_ADD_SUBDIRECTORY,
            ChildKind::File => wdk_sys::FILE_ADD_FILE,
        };
        let parent_descriptor =
            CreateSecurityDescriptor::for_directory(read, parent, owner.access.authority)?;
        let parent_security = read
            .load_node_metadata(NodeId::Directory(parent))?
            .security();
        let creator = match owner.access.authority {
            AccessAuthority::Posix(_) => owner.creator.require()?,
            AccessAuthority::Nt(_) => owner.creator.or_directory(parent_security.owner())?,
        };
        let security = ext4_security::child_security(creator, parent_security, kind)?;
        let child_access = read.child_access(parent, security)?;
        let security = child_access.security();
        let (granted_access, descriptor) = match (owner.access.authority, parent_descriptor.nt()) {
            (AccessAuthority::Posix(map), None) => {
                let child_descriptor = CreateSecurityDescriptor::from_access(child_access, map)?;
                let requested = owner.parameters().desired_access();
                let granted = owner.access.with_access_state(|state| {
                    state.authorize_operation(parent_descriptor.as_native(), required)?;
                    state.authorize_requested(
                        child_descriptor.as_native(),
                        requested,
                        Some(parent_descriptor.as_native()),
                        0,
                    )
                })?;
                (granted, None)
            }
            (AccessAuthority::Nt(_), Some(directory)) => {
                let requested = owner.parameters().desired_access();
                let (granted, descriptor) = owner.access.with_access_state(|state| {
                    state.authorize_operation(parent_descriptor.as_native(), required)?;
                    Ok((
                        state.authorize_new_object(parent_descriptor.as_native(), requested)?,
                        state.assign_descriptor(directory, kind)?,
                    ))
                })?;
                (granted, Some(descriptor))
            }
            (AccessAuthority::Posix(_), Some(_)) | (AccessAuthority::Nt(_), None) => {
                return Err(DriverError::InternalInvariantViolation);
            }
        };
        Ok(Self {
            owner,
            granted_access,
            parent,
            name,
            aliases,
            target: child_creation_target(kind, security),
            descriptor,
        })
    }

    /// Selects the oplock exclusion needed to add this child to its authorized directory.
    pub(super) fn oplock_plan(&self) -> NamespaceOplockPlan {
        NamespaceOplockPlan::single(self.parent, NamespaceParentOplockEffect::Change)
    }

    /// Stages the missing child and its metadata and returns a pending publication. This
    /// step retains the file-object identity; it does not commit or attach the handle.
    /// # Errors
    ///
    /// Rejects invalid EA or paging requirements and an
    /// incompatible handle policy. Parent lookup, creation, notification and metadata
    /// staging, stream projection and capturing the file object can also fail.
    pub(super) fn stage(
        self,
        create_ea: CreateEa,
        operations: &MountedVolumeAccess<'_>,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<PendingCreatePublication> {
        let Self {
            mut owner,
            granted_access,
            parent,
            name,
            aliases,
            target,
            descriptor,
        } = self;
        let parameters = owner.parameters();
        create_ea.authorize_knowledge(parameters.no_ea_knowledge())?;
        let paging_target = if parameters.file_mode() == crate::irp::CreateFileMode::PagingFile {
            let target = paging_file::allocation_bound(
                ext4_core::FileSize::from_bytes(
                    u64::try_from(owner.metadata.allocation)
                        .map_err(|_| DriverError::InvalidParameter)?,
                ),
                operations.volume_geometry().block_size(),
            )?;
            paging_file::validate_bound(
                target,
                ext4_core::FileSize::from_bytes(0),
                u64::from(operations.volume_geometry().block_size().bytes()).max(4096),
            )?;
            Some(target)
        } else {
            None
        };
        let policy =
            CreateHandlePolicy::from_authorized(parameters, granted_access, owner.device())?;

        let pending_deletion = match policy.deletion() {
            CreateDeletion::Retain => None,
            CreateDeletion::DeleteOnClose | CreateDeletion::KernelPagingDeleteOnClose => Some(
                PendingFileDeletion::try_from_delete_on_close_entry(parent, &name)?,
            ),
        };
        let parent_metadata = mutation.load_node_metadata(NodeId::Directory(parent))?;
        let parent_attributes = crate::metadata::staged_node_metadata(
            mutation,
            NodeId::Directory(parent),
            operations.attribute_source(),
        )?
        .windows_attributes();
        let parent_comparison = crate::metadata::DirectoryNameComparison::load(mutation, parent)?;
        let tunneled = if parent_comparison.select(parameters.name_case()) == NameCase::Insensitive
            && !parent_metadata.is_encrypted()
        {
            operations.name_tunnel().find(
                crate::kernel::name_tunnel::directory_key(parent_metadata),
                &WindowsName::from_ext4(&name)?,
            )?
        } else {
            None
        };
        let alias = crate::short_name::prepare(
            mutation,
            parent,
            &name,
            tunneled.as_ref().and_then(|cached| cached.alias),
            operations.names(),
        )?;
        let mut creation = operations.begin_child_creation(mutation, parent, &name, target)?;
        let node = creation.node();
        let notification = DirectoryChange::new(
            mutation,
            owner.access.authority,
            parent,
            &name,
            node,
            DirectoryChangeAction::Added,
        )?;
        create_ea.apply_to_pending_child(&mut creation, mutation)?;
        owner.metadata.apply(
            node,
            mutation,
            parameters.file_mode(),
            crate::request::file_info::CreationAttributeOrigin::NewChild {
                parent: parent_attributes,
            },
            operations.attribute_source(),
        )?;
        if let Some(descriptor) = &descriptor {
            operations.security().store(
                descriptor,
                mutation,
                node,
                ext4_core::AttributeSpace::Available,
            )?;
        }
        let stored = crate::short_name::store(mutation, parent, &name, node, alias)?;
        let link = LinkChange::added(parent, &name, stored);
        if let NodeId::Directory(directory) = node {
            let folder = crate::metadata::KnownFolder::load(mutation, NodeId::Directory(parent))?;
            if folder.raw() != 0 {
                folder.store(mutation, directory)?;
            }
        }
        if matches!(node, NodeId::Directory(_))
            && parent_comparison == crate::metadata::DirectoryNameComparison::CaseSensitive
        {
            let child = mutation.node(node)?;
            crate::metadata::WindowsCaseSensitiveDirectory.store(mutation, child)?;
        }
        if let Some(tunneled) = tunneled {
            let times = mutation.staged_node_metadata(node)?.times();
            let selected = mutation.node(node)?;
            mutation.set_times(
                selected,
                ext4_core::Ext4Times::new(
                    times.accessed(),
                    times.modified(),
                    times.changed(),
                    Some(tunneled.created),
                ),
            )?;
        }
        let staged_stream = StagedNodeStreamMetadata::try_from_staged_snapshot(
            crate::metadata::staged_node_metadata(mutation, node, operations.attribute_source())?,
            operations.volume_geometry().cluster_size(),
        )?;
        let file_object =
            owner.with_file_object(|file_object| Ok(file_object.kernel_file_object()))?;
        Ok(PendingCreatePublication {
            allocation_reserved: matches!(node, NodeId::File(_))
                && parameters.file_mode() == crate::irp::CreateFileMode::Ordinary
                && owner.metadata.allocation > 0,
            paging_target,
            creation,
            staged_stream,
            file_object,
            policy,
            location: OpenedLocation::DirectoryEntry { parent, name },
            aliases,
            pending_deletion,
            link,
            notification,
        })
    }
}

/// Carries the authorized owner and mode into the matching ext4 inode constructor.
fn child_creation_target(kind: ChildKind, security: Ext4Security) -> ChildCreationTarget {
    match kind {
        ChildKind::File => ChildCreationTarget::File(ext4_core::NewFileMetadata::new(
            security.owner(),
            security.permissions(),
        )),
        ChildKind::Directory => ChildCreationTarget::Directory(
            ext4_core::NewDirectoryMetadata::new(security.owner(), security.permissions()),
        ),
    }
}

/// Oplock reservation authority for one transaction-local first-open stream.
#[derive(Debug)]
enum NewCreateOplockState {
    /// The create flags require no atomic oplock establishment.
    Ready,
    /// The live create IRP must establish its requested oplock with this proven handle count.
    Reserve(NonZeroU32),
    /// FsRtl established the oplock and this state owns success-or-backout authority.
    Reserved(AtomicOplockReservation),
}

impl NewCreateOplockState {
    /// Derives the only legal first-open state from normalized create policy.
    const fn from_policy(policy: crate::irp::OplockCreatePolicy, open_count: NonZeroU32) -> Self {
        match policy {
            crate::irp::OplockCreatePolicy::Ordinary
            | crate::irp::OplockCreatePolicy::CompleteIfOplocked => Self::Ready,
            crate::irp::OplockCreatePolicy::RequireUnbrokenOplock
            | crate::irp::OplockCreatePolicy::ReserveFilter => Self::Reserve(open_count),
        }
    }

    /// Returns the proven handle count when FsRtl establishment remains outstanding.
    const fn reservation_target(&self) -> Option<NonZeroU32> {
        match self {
            Self::Reserve(open_count) => Some(*open_count),
            Self::Ready | Self::Reserved(_) => None,
        }
    }

    /// Seals a reservation belonging to the matching first-open FCB.
    fn accept(&mut self, reservation: AtomicOplockReservation, fcb: NonNull<FileControlBlock>) {
        if !matches!(self, Self::Reserve(_)) || !reservation.identifies(fcb) {
            crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                .bugcheck();
        }
        *self = Self::Reserved(reservation);
    }

    /// Consumes one-shot backout authority before a failed create completion.
    /// # Errors
    ///
    /// Denied resource admission retains the claim and reservation for retry; a native result
    /// consumes backout authority even when it reports failure.
    fn abort(&mut self, owned: &crate::irp::OwnedIrp) -> DriverResult<()> {
        let result = match self {
            Self::Reserved(reservation) => reservation.backout(owned),
            Self::Ready | Self::Reserve(_) => Ok(()),
        };
        if result != Err(DriverError::NativeAdmissionDenied) {
            *self = Self::Ready;
        }
        result
    }

    /// Consumes the reservation after the committed handle becomes publishable.
    fn publish(&mut self) {
        let oplock = core::mem::replace(self, Self::Ready);
        match oplock {
            Self::Ready => {}
            Self::Reserved(reservation) => reservation.publish(),
            Self::Reserve(_) => {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption(
                )
                .bugcheck();
            }
        }
    }
}

/// Driver publication seed built during a restartable mutation resolve pass.
#[derive(Debug)]
pub(crate) struct PendingCreatePublication {
    /// Windows allocation has a last-active-handle release obligation.
    allocation_reserved: bool,
    /// A paging create initializes this bound after the namespace transaction checkpoints.
    paging_target: Option<ext4_core::FileSize>,
    /// Staged child identity and stable VCB/FCB-ledger capability.
    creation: PendingChildCreation,
    /// Exact staged stream dimensions after all create-time metadata and EA changes.
    staged_stream: StagedNodeStreamMetadata,
    /// Create-owned FILE_OBJECT identity retained by the top-level IRP.
    file_object: KernelFileObject,
    /// Authorized policy used to prepare the first-open claim and its handle before acceptance.
    policy: CreateHandlePolicy,
    /// Selected namespace link interned when the staged FCB is admitted.
    location: OpenedLocation,
    /// Short spellings of the directories above the new leaf.
    aliases: OpenedAliases,
    /// Optional delete-on-close publication.
    pending_deletion: Option<PendingFileDeletion>,
    /// Names actually staged in this creation, pending publication.
    link: LinkChange,
    /// Preallocated directory notification payload.
    notification: DirectoryChange,
}

impl PendingCreatePublication {
    /// Acquires the unique first-open FCB/share claim for this staged child.
    ///
    /// This boundary runs after mutation intent is reserved and before acceptance. Atomic
    /// create policies remain explicitly unsealed until the live create IRP visits FsRtl.
    /// # Errors
    ///
    /// Returns an error when FCB allocation, first-open admission, reference accounting, or share
    /// recording fails.
    pub(crate) fn prepare(
        self,
        operations: &MountedVolumeAccess<'_>,
    ) -> DriverResult<PreparedCreatePublication> {
        let Self {
            allocation_reserved,
            paging_target,
            creation,
            staged_stream,
            file_object,
            policy,
            location,
            aliases,
            pending_deletion,
            link,
            notification,
        } = self;
        let admission = creation.open_file_control_block(
            ShareClaim {
                file: file_object,
                location: &location,
                access: policy.granted_access(),
                sharing: policy.share_access(),
            },
            staged_stream,
        )?;
        let (fcb, share) = admission.into_parts();
        let claim = PendingFileControlBlockClaim::new(fcb, file_object, share.link);
        let attachment = PreparedNodeAttachment::prepare(
            claim,
            creation.node(),
            OpenedNodeMode::Direct,
            share.location,
            policy,
            pending_deletion,
            allocation_reserved,
        )?
        .with_opened_aliases(aliases);
        let paging = if let Some(target) = paging_target {
            let lease = operations.acquire_paging_file_setup(fcb, file_object, false)?;
            Some(paging_file::PagingInitialization::new(
                lease,
                target,
                ext4_core::FileSize::from_bytes(0),
                ext4_core::FileSize::from_bytes(0),
                operations.volume_geometry().block_size(),
            )?)
        } else {
            None
        };
        Ok(PreparedCreatePublication {
            granted: policy.granted_access(),
            paging,
            attachment,
            oplock: NewCreateOplockState::from_policy(policy.oplock_policy(), share.open_count),
            link,
            notification: Some(notification),
        })
    }
}

/// Fully prepared post-acceptance create publication.
#[derive(Debug)]
pub(crate) struct PreparedCreatePublication {
    /// Pending native grant for the first handle, distinct from namespace publication.
    granted: GrantedAccess,
    /// Setup owns allocation until the fully initialized map can attach its FILE_OBJECT.
    paging: Option<paging_file::PagingInitialization>,
    /// Fully prepared handle and its unpublished stream claim.
    attachment: PreparedNodeAttachment,
    /// Atomic create reservation state retained through acceptance.
    oplock: NewCreateOplockState,
    /// Names actually staged in this creation, pending publication.
    pub(crate) link: LinkChange,
    /// Preallocated directory notification payload.
    notification: Option<DirectoryChange>,
}

impl PreparedCreatePublication {
    /// Moves setup authority while retaining the unpublished FILE_OBJECT claim here.
    pub(crate) fn take_paging(&mut self) -> Option<paging_file::PagingInitialization> {
        self.paging.take()
    }

    /// Announces a committed namespace entry even when later initialization may fail.
    pub(crate) fn publish_namespace(&mut self, operations: &mut MountedVolumeAccess<'_>) {
        if let Some(notification) = self.notification.take() {
            operations.report_directory_change(notification);
        }
    }
    /// Returns the exact first-open stream that must establish an atomic create oplock.
    pub(crate) fn oplock_reservation_target(
        &self,
    ) -> Option<(NonNull<FileControlBlock>, NonZeroU32)> {
        self.oplock
            .reservation_target()
            .map(|open_count| (self.attachment.claim().file_control_block(), open_count))
    }

    /// Seals the synchronous reservation for this exact first-open claim.
    pub(crate) fn accept_oplock_reservation(&mut self, reservation: AtomicOplockReservation) {
        self.oplock
            .accept(reservation, self.attachment.claim().file_control_block());
    }

    /// Backs out a sealed atomic oplock while retaining the unpublished claim until native return.
    /// # Errors
    ///
    /// Denied resource admission retains the claim and reservation for retry; a native result
    /// consumes backout authority even when it reports failure.
    pub(crate) fn abort(&mut self, owned: &crate::irp::OwnedIrp) -> DriverResult<()> {
        self.oplock.abort(owned)
    }

    /// Publishes a committed child using pointer writes and prepared-value moves only.
    pub(crate) fn publish(mut self, operations: &mut MountedVolumeAccess<'_>) -> CreateCompletion {
        self.oplock.publish();
        self.attachment.publish(operations);
        if let Some(notification) = self.notification {
            operations.report_directory_change(notification);
        }
        CreateCompletion::Handle(CreateAction::Created, self.granted)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    fn child_creation_preserves_authorized_kind_owner_and_mode() -> DriverResult<()> {
        let owner = ext4_core::Ext4Owner::new(
            ext4_core::Ext4Uid::from_u32(1000),
            ext4_core::Ext4Gid::from_u32(100),
        );
        let directory_security = Ext4Security::new(owner, ext4_core::Ext4Permissions::new(0o2755)?);
        assert!(
            matches!(child_creation_target(ChildKind::Directory, directory_security), ChildCreationTarget::Directory(metadata) if metadata.owner() == owner && metadata.permissions().as_u16() == 0o2755)
        );
        let file_security = Ext4Security::new(owner, ext4_core::Ext4Permissions::new(0o640)?);
        assert!(
            matches!(child_creation_target(ChildKind::File, file_security), ChildCreationTarget::File(metadata) if metadata.owner() == owner && metadata.permissions().as_u16() == 0o640)
        );
        Ok(())
    }

    #[test]
    fn new_child_keeps_a_separate_delete_on_close_entry() -> DriverResult<()> {
        let parent = DirectoryNodeId::ROOT;
        let name = Ext4Name::new("Cr\u{e8}me-\u{6771}.txt".as_bytes())?;
        let pending = PendingFileDeletion::try_from_delete_on_close_entry(parent, &name)?;
        let location = OpenedLocation::DirectoryEntry { parent, name };
        assert_eq!(
            pending,
            PendingFileDeletion::try_from_delete_on_close(&location)?
        );
        let OpenedLocation::DirectoryEntry { name, .. } = &location else {
            return Err(DriverError::InternalInvariantViolation);
        };
        let target = pending.target_ref();
        assert_eq!(target.parent(), parent);
        assert_eq!(target.name().bytes(), "Cr\u{e8}me-\u{6771}.txt".as_bytes());
        assert_ne!(target.name().bytes().as_ptr(), name.bytes().as_ptr());
        Ok(())
    }

    #[test]
    fn new_directory_rejects_temporary_attribute() {
        let metadata = |attributes| super::super::RequestedCreationMetadata {
            attributes,
            allocation: 0,
        };
        let retain = crate::irp::CreateDeletion::Retain;
        assert_eq!(
            metadata(wdk_sys::FILE_ATTRIBUTE_TEMPORARY)
                .validate_new_child(ChildKind::Directory, retain),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            metadata(wdk_sys::FILE_ATTRIBUTE_TEMPORARY).validate_new_child(ChildKind::File, retain),
            Ok(())
        );
        assert_eq!(
            metadata(wdk_sys::FILE_ATTRIBUTE_HIDDEN)
                .validate_new_child(ChildKind::Directory, retain),
            Ok(())
        );
    }

    #[test]
    fn new_read_only_link_cannot_be_deleted_on_close() {
        let metadata = |attributes| super::super::RequestedCreationMetadata {
            attributes,
            allocation: 0,
        };
        for kind in [ChildKind::File, ChildKind::Directory] {
            for deletion in [
                crate::irp::CreateDeletion::DeleteOnClose,
                crate::irp::CreateDeletion::KernelPagingDeleteOnClose,
            ] {
                assert_eq!(
                    metadata(wdk_sys::FILE_ATTRIBUTE_READONLY).validate_new_child(kind, deletion),
                    Err(DriverError::CannotDelete)
                );
                assert_eq!(
                    metadata(wdk_sys::FILE_ATTRIBUTE_HIDDEN).validate_new_child(kind, deletion),
                    Ok(())
                );
            }
            assert_eq!(
                metadata(wdk_sys::FILE_ATTRIBUTE_READONLY)
                    .validate_new_child(kind, crate::irp::CreateDeletion::Retain),
                Ok(())
            );
        }
    }

    #[test]
    fn new_create_oplock_state_has_only_ready_or_atomic_reservation() {
        assert!(matches!(
            NewCreateOplockState::from_policy(
                crate::irp::OplockCreatePolicy::Ordinary,
                NonZeroU32::MIN,
            ),
            NewCreateOplockState::Ready
        ));
        assert!(matches!(
            NewCreateOplockState::from_policy(
                crate::irp::OplockCreatePolicy::CompleteIfOplocked,
                NonZeroU32::MIN,
            ),
            NewCreateOplockState::Ready
        ));
        assert!(matches!(
            NewCreateOplockState::from_policy(
                crate::irp::OplockCreatePolicy::RequireUnbrokenOplock,
                NonZeroU32::MIN,
            ),
            NewCreateOplockState::Reserve(NonZeroU32::MIN)
        ));
        assert!(matches!(
            NewCreateOplockState::from_policy(
                crate::irp::OplockCreatePolicy::ReserveFilter,
                NonZeroU32::MIN,
            ),
            NewCreateOplockState::Reserve(NonZeroU32::MIN)
        ));
    }
}
