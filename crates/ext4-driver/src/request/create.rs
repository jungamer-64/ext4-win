//! Create/open request decoding and dispatch.

mod attachment;
mod child;
mod existing;
mod query;
mod target;

use alloc::boxed::Box;
use core::num::NonZeroU32;
use core::ptr::NonNull;

use ext4_core::{CommittedReadPass, DirectoryNodeId, NodeId};

use crate::{
    access_authority::AccessAuthority,
    irp::{
        CreateAction, CreateCompletion, CreateParameters, CreateSymlinkReparseBuffer,
        CreateTargetRequirement, GrantedAccess, NamespaceOplockPlan, PendingIrpLease,
    },
    kernel::status::{DriverError, DriverResult},
    memory,
    metadata::WindowsNodeMetadata,
    request::{
        ea::CreateEa,
        reparse::{NodeSymlinkReparsePoint, UnparsedPathLength},
        security::CreateSecurityDescriptor,
    },
    state::{
        FileControlBlock, KernelDevice, MountedVolumeAccess, MountedVolumeDevice,
        OpenedVolumeHandle, PreparedStreamWriteOpen, RawVolumeAccess, UninitializedFileObject,
        VolumeControlBlock,
    },
};

use super::DriverMutationPass;
use attachment::{CreateHandlePolicy, publish_volume_stream};
pub(crate) use child::{PendingCreatePublication, PreparedCreatePublication};
pub(crate) use existing::{
    CheckedCreateOplock, CreateOplockPlan, PendingExistingCreateOpen, ResidentCreateOplock,
    publish_existing_mutation,
};
pub(crate) use query::query_open;
pub(crate) use target::CreateQuotaAdmission;
use target::{CreateTarget, CreateTargetLookup, LookupOptions};

/// Existing opens share one native protocol, but a committed pass has no staging capability.
pub(crate) trait CreatePass: CommittedReadPass {
    /// Whether the request and its final native grant must both be non-modifying.
    const READ_ONLY: bool;

    /// Executes an effect only when the caller owns a writable resolve pass.
    /// # Errors
    /// Returns write protection or the requested staging failure.
    fn with_staging<T>(
        &mut self,
        stage: impl FnOnce(&mut DriverMutationPass<'_, '_, '_>) -> DriverResult<T>,
    ) -> DriverResult<T>;
}

impl CreatePass for DriverMutationPass<'_, '_, '_> {
    const READ_ONLY: bool = false;

    fn with_staging<T>(
        &mut self,
        stage: impl FnOnce(&mut DriverMutationPass<'_, '_, '_>) -> DriverResult<T>,
    ) -> DriverResult<T> {
        stage(self)
    }
}

impl CreatePass for ext4_core::EpochReadPass<'_, '_, '_> {
    const READ_ONLY: bool = true;

    fn with_staging<T>(
        &mut self,
        _stage: impl FnOnce(&mut DriverMutationPass<'_, '_, '_>) -> DriverResult<T>,
    ) -> DriverResult<T> {
        Err(ext4_core::Error::ReadOnlyFilesystem.into())
    }
}

/// Resumes a pending existing open or decodes a fresh create request and selects its
/// next resolution step.
/// # Errors
///
/// Both paths check quota admission. A resumed open can fail revalidation; a fresh
/// request can fail decoding, read-only checks, target resolution, authorization or
/// preparation of the selected open or creation.
pub(crate) fn execute<'a, P: CreatePass>(
    request: PendingIrpLease<'a>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut P,
    continuation: CreateContinuation<'_>,
    creation: crate::identity::CreationContext<'a>,
) -> DriverResult<CreateResolution> {
    let CreateContinuation {
        quota_admission,
        pending_existing,
        prepared_write_open,
        namespace_oplocks,
        checked_oplock,
    } = continuation;
    let authority = creation.authority;
    let creator = creation.creator;
    if pending_existing.is_some() {
        quota_admission.check(None)?;
        return existing::resume_existing_open(
            request,
            operations,
            mutation,
            pending_existing,
            prepared_write_open,
            authority,
            creator,
        );
    }
    let mounted_volume = operations.file_object_owner();
    let decoded = PreparedCreateRequest::decode(request, mounted_volume, authority, creator)?;
    quota_admission.check(Some(&decoded.target))?;
    if P::READ_ONLY {
        decoded.owner.parameters().require_read_only_open()?;
    }
    open_or_create(
        decoded,
        operations,
        mutation,
        pending_existing,
        namespace_oplocks,
        checked_oplock,
    )
}

/// Operation-owned create state lent only for one restart-local resolution pass.
pub(crate) struct CreateContinuation<'state> {
    /// Restricts recovery to direct volume opens on every resolution pass.
    pub(crate) quota_admission: CreateQuotaAdmission,
    /// Share-admitted existing open retained across native size and image gates.
    pub(crate) pending_existing: &'state mut Option<PendingExistingCreateOpen>,
    /// Exact successful image-section preflight, when required.
    pub(crate) prepared_write_open: Option<&'state PreparedStreamWriteOpen>,
    /// Parent exclusions for a namespace creation.
    pub(crate) namespace_oplocks: Option<NamespaceOplockPlan>,
    /// Completed stream break with retained grant exclusion, preceding share admission.
    pub(crate) checked_oplock: &'state mut Option<CheckedCreateOplock>,
}

/// Driver-visible result of one restartable create resolve pass.
#[derive(Debug)]
pub(crate) enum CreateResolution {
    /// No more reads are needed; publish in this same actor turn after the read borrow ends.
    Attach(PreparedOpen),
    /// No filesystem mutation was staged and the create may complete immediately.
    Complete(CreateCompletion),
    /// A resident regular-file write-open must flush its executable image outside the actor.
    PrepareWriteOpen {
        /// Exact FCB whose provisional share claim retains the stream.
        fcb: NonNull<FileControlBlock>,
        /// Exact regular-file inode resolved by create.
        node: NodeId,
    },
    /// An existing stream must complete its create-specific oplock conflict protocol.
    CheckOplock(ResidentCreateOplock),
    /// A create option requires one synchronous atomic oplock reservation before publication.
    ReserveOplock {
        /// Exact provisional FCB whose oplock package owns the reservation.
        fcb: NonNull<FileControlBlock>,
        /// User-handle count atomically admitted with this create claim.
        open_count: NonZeroU32,
    },
    /// A missing child requires parent-directory oplock authority before it can be staged.
    CheckNamespaceOplocks(NamespaceOplockPlan),
    /// An existing claim is retained by the operation while its reset mutation commits.
    ExistingMutation,
    /// A missing child was staged and every driver publication value was preallocated.
    Mutation(Box<PendingCreatePublication>),
}

/// Owned create-only metadata; ordinary opens leave these external fields uninterpreted.
#[derive(Clone, Copy, Debug)]
struct RequestedCreationMetadata {
    /// Initial Windows attributes supplied by the caller.
    attributes: u32,
    /// Initial allocation bound in the signed Windows byte domain.
    allocation: i64,
}

impl RequestedCreationMetadata {
    /// Rejects requested attributes that cannot describe a new link of `kind` with the requested
    /// deletion lifecycle (MS-FSA 2.1.5.1.1 steps 1 and 2), before any namespace authorization or
    /// staging.
    /// # Errors
    /// Returns invalid parameter for a temporary directory, or cannot-delete for a read-only link
    /// that would be deleted on close.
    fn validate_new_child(
        self,
        kind: ext4_security::ChildKind,
        deletion: crate::irp::CreateDeletion,
    ) -> DriverResult<()> {
        if matches!(kind, ext4_security::ChildKind::Directory)
            && self.attributes & crate::metadata::WindowsAttributes::TEMPORARY != 0
        {
            return Err(DriverError::InvalidParameter);
        }
        if deletion.deletes_on_close() && self.attributes & wdk_sys::FILE_ATTRIBUTE_READONLY != 0 {
            return Err(DriverError::CannotDelete);
        }
        Ok(())
    }

    /// Checks the allocation value, reserves space for ordinary files only and applies the
    /// creation attributes to the selected node.
    /// # Errors
    /// Rejects an unrepresentable allocation. Selecting the file, reserving allocation
    /// and staging the attributes can also fail.
    fn apply(
        self,
        node: NodeId,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        mode: crate::irp::CreateFileMode,
        origin: crate::request::file_info::CreationAttributeOrigin,
        source: crate::metadata::AttributeSource,
    ) -> DriverResult<()> {
        let allocation =
            u64::try_from(self.allocation).map_err(|_| DriverError::InvalidParameter)?;
        if let NodeId::File(file) = node
            && mode == crate::irp::CreateFileMode::Ordinary
        {
            let file = mutation.file(file)?;
            mutation.reserve_file_allocation(
                file,
                ext4_core::FileAllocationSize::from_bytes(allocation),
            )?;
        }
        crate::request::file_info::set_creation_attributes(
            mutation,
            node,
            self.attributes,
            origin,
            source,
        )
    }
}

/// Create request whose pointer-bearing inputs have all become owned domain values.
#[derive(Debug)]
struct PreparedCreateRequest<'a> {
    /// Completion and final FILE_OBJECT attachment authority.
    owner: CreateCompletionOwner<'a>,
    /// Fully owned namespace target.
    target: CreateTarget,
    /// Fully owned create-time EA list.
    create_ea: CreateEa,
}

/// Completion authority retained after pointer-bearing create input decoding.
#[derive(Debug)]
struct CreateCompletionOwner<'a> {
    /// Access checks against the create's ACCESS_STATE.
    access: CreateAccess<'a>,
    /// Effective creator identity fixed at logical operation admission.
    creator: crate::identity::CreationIdentity,
    /// Create-only fields captured independently of ordinary-open policy.
    metadata: RequestedCreationMetadata,
    /// Mounted device receiving the create.
    device: KernelDevice,
}

/// Authorization of one create stack, without authority over its FILE_OBJECT contexts.
#[derive(Debug)]
struct CreateAccess<'a> {
    /// Access authority pinned by the logical operation across every replay.
    authority: AccessAuthority<'a>,
    /// Pending IRP lease retaining every create-time pointer through terminal completion.
    request: PendingIrpLease<'a>,
    /// Owned semantic create parameters decoded before suspension.
    parameters: CreateParameters,
}

/// IRP attachment authority paired with rights granted by the Security Reference Monitor.
#[derive(Debug)]
struct AuthorizedOpen<'a> {
    /// Retains the IRP that owns FILE_OBJECT attachment.
    owner: CreateCompletionOwner<'a>,
    /// Rights granted for the selected open, excluding operation-only checks.
    granted_access: GrantedAccess,
}

impl<'a> PreparedCreateRequest<'a> {
    /// Decodes the create request from the current IRP stack.
    /// # Errors
    ///
    /// Returns an error when the stack, FILE_OBJECT, create name, related object, or EA payload is
    /// malformed.
    fn decode(
        mut request: PendingIrpLease<'a>,
        mounted_volume: NonNull<VolumeControlBlock>,
        authority: AccessAuthority<'a>,
        creator: crate::identity::CreationIdentity,
    ) -> Result<Self, crate::kernel::status::DriverError> {
        let (device, parameters, metadata, target, create_ea) = request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let stack = current.create()?;
            let parameters = stack.parameters();
            parameters.validate_supported_flags()?;
            if parameters.file_mode() == crate::irp::CreateFileMode::PagingFile {
                active.require_kernel_requestor()?;
            }
            let mut file_object = UninitializedFileObject::decode(file_object)?;
            let device = active.device();
            MountedVolumeDevice::bind_create_vpb(device, &mut file_object)?;
            Ok::<_, DriverError>((
                device,
                parameters,
                RequestedCreationMetadata {
                    attributes: stack.file_attributes(),
                    allocation: active.create_allocation_size(),
                },
                CreateTarget::decode(
                    &file_object,
                    mounted_volume,
                    parameters.name_interpretation(),
                    parameters.disposition(),
                    parameters.target_selection(),
                )?,
                CreateEa::decode(active, parameters.ea_length())?,
            ))
        })?;
        Ok(Self {
            owner: CreateCompletionOwner {
                access: CreateAccess {
                    authority,
                    request,
                    parameters,
                },
                creator,
                metadata,
                device,
            },
            target,
            create_ea,
        })
    }
}

impl CreateAccess<'_> {
    /// Performs one bounded operation against the active create ACCESS_STATE.
    /// # Errors
    ///
    /// Returns malformed security-context errors or the operation's native authorization failure.
    fn with_access_state<R>(
        &mut self,
        operation: impl for<'view> FnOnce(&mut crate::irp::CreateAccessState<'view>) -> DriverResult<R>,
    ) -> DriverResult<R> {
        let policy = self.parameters.access_check();
        self.request.with_active(|active| {
            let mut state = active.create_access_state(policy)?;
            operation(&mut state)
        })
    }

    /// Checks traversal authority for one directory when SeChangeNotifyPrivilege is absent.
    /// # Errors
    ///
    /// Returns metadata/descriptor errors or denies traversal before looking up a child name.
    fn authorize_traverse(
        &mut self,
        directory: DirectoryNodeId,
        read: &mut impl CommittedReadPass,
    ) -> DriverResult<()> {
        let required = self.with_access_state(|state| Ok(state.requires_traverse_checks()))?;
        if !required {
            return Ok(());
        }
        let descriptor = CreateSecurityDescriptor::for_directory(read, directory, self.authority)?;
        self.with_access_state(|state| {
            state.authorize_operation(descriptor.as_native(), wdk_sys::FILE_TRAVERSE)
        })
    }

    /// Authorizes an existing object and returns its grant with same-pass metadata.
    /// # Errors
    ///
    /// Returns metadata/descriptor errors, native denial, or a grant that this pass or a
    /// read-only data policy cannot honor.
    fn authorize_existing<P: CreatePass>(
        &mut self,
        node: NodeId,
        location: &crate::state::OpenedLocation,
        descriptors: &crate::identity::OpenDescriptors,
        read: &mut P,
    ) -> DriverResult<(GrantedAccess, WindowsNodeMetadata)> {
        let observed = read.observe_node(node)?;
        let metadata = {
            let (inode, xattrs) = observed.parts();
            crate::request::ea::authorize_open_from_xattrs(
                xattrs,
                self.parameters.no_ea_knowledge(),
            )?;
            WindowsNodeMetadata::from_ext4(inode, xattrs, self.authority.attribute_source())?
        };
        let containing = match location {
            crate::state::OpenedLocation::DirectoryEntry { parent, .. } => Some(*parent),
            crate::state::OpenedLocation::Root | crate::state::OpenedLocation::FileReference(_) => {
                None
            }
        };
        let descriptor = CreateSecurityDescriptor::for_open(
            read,
            &observed,
            containing,
            self.authority,
            descriptors,
        )?;
        drop(observed);
        let required = self.parameters.existing_operation_required_access();
        let requested = self.parameters.desired_access();
        let rights = requested.as_raw() | required;
        let parent_first = match self.authority {
            AccessAuthority::Posix(_) => {
                !P::READ_ONLY
                    && rights & (wdk_sys::DELETE | wdk_sys::MAXIMUM_ALLOWED | wdk_sys::GENERIC_ALL)
                        != 0
            }
            AccessAuthority::Nt(_) => rights & wdk_sys::MAXIMUM_ALLOWED != 0,
        };
        let mut parent = match containing {
            Some(directory) if parent_first => Some(CreateSecurityDescriptor::for_directory(
                read,
                directory,
                self.authority,
            )?),
            _ => None,
        };
        let exclusive = self.parameters.require_writable_exclusive();
        let granted_access = loop {
            let attempt = self.with_access_state(|state| {
                if exclusive {
                    state.authorize_operation(descriptor.as_native(), wdk_sys::FILE_WRITE_DATA)?;
                }
                state.authorize_requested(
                    descriptor.as_native(),
                    requested,
                    parent.as_ref().map(CreateSecurityDescriptor::as_native),
                    required,
                )
            });
            match (attempt, containing) {
                // The containing directory can supply deletion or attribute reads that the
                // file itself withholds. Most opens never need its descriptor.
                (
                    Err(DriverError::SecurityCheckFailed(wdk_sys::STATUS_ACCESS_DENIED)),
                    Some(directory),
                ) if parent.is_none() && matches!(self.authority, AccessAuthority::Nt(_)) => {
                    parent = Some(CreateSecurityDescriptor::for_directory(
                        read,
                        directory,
                        self.authority,
                    )?);
                }
                (attempt, _) => break attempt?,
            }
        };
        // Under the Linux model the mode that reports a read-only file also withholds its rights.
        let protected = matches!(node, NodeId::File(_))
            && (metadata.data_policy() == ext4_core::NodeDataPolicy::ReadOnly
                || (matches!(self.authority, AccessAuthority::Nt(_))
                    && metadata.windows_file_attributes() & wdk_sys::FILE_ATTRIBUTE_READONLY != 0));
        let granted_access = if requested.as_raw() & wdk_sys::MAXIMUM_ALLOWED != 0 {
            // A maximum request never fails because a protected object cannot be written.
            if P::READ_ONLY {
                granted_access.limited_to_read_only()
            } else if protected {
                granted_access.without_data_writes()
            } else {
                granted_access
            }
        } else {
            granted_access
        };
        if P::READ_ONLY {
            granted_access.require_read_only()?;
        }
        const DATA_WRITES: u32 = wdk_sys::FILE_WRITE_DATA | wdk_sys::FILE_APPEND_DATA;
        if protected && (granted_access.as_raw() | requested.as_raw()) & DATA_WRITES != 0 {
            return Err(DriverError::AccessDenied);
        }
        Ok((granted_access, metadata))
    }
}

impl<'a> CreateCompletionOwner<'a> {
    /// Returns the mounted device receiving the create.
    const fn device(&self) -> KernelDevice {
        self.device
    }

    /// Returns decoded create parameters.
    const fn parameters(&self) -> CreateParameters {
        self.access.parameters
    }

    /// Executes one non-suspending operation at the sole uninitialized FILE_OBJECT attachment
    /// boundary.
    /// # Errors
    ///
    /// Returns an error when the active create stack or uninitialized FILE_OBJECT is invalid, or
    /// when `operation` rejects the attachment.
    fn with_file_object<R>(
        &mut self,
        operation: impl for<'view> FnOnce(UninitializedFileObject<'view>) -> DriverResult<R>,
    ) -> DriverResult<R> {
        self.access.request.with_active(|active| {
            let current = active.current_stack()?;
            let file_object = current.file_object()?;
            let _stack = current.create()?;
            operation(UninitializedFileObject::decode(file_object)?)
        })
    }

    /// Authorizes an existing object and returns its same-pass metadata with attachment authority.
    /// # Errors
    ///
    /// Returns metadata/descriptor errors or native denial without producing attachment authority.
    fn authorize_existing<P: CreatePass>(
        mut self,
        node: NodeId,
        location: &crate::state::OpenedLocation,
        descriptors: &crate::identity::OpenDescriptors,
        read: &mut P,
    ) -> DriverResult<(AuthorizedOpen<'a>, WindowsNodeMetadata)> {
        let (granted_access, metadata) =
            self.access
                .authorize_existing(node, location, descriptors, read)?;
        Ok((
            AuthorizedOpen {
                owner: self,
                granted_access,
            },
            metadata,
        ))
    }

    /// Authorizes the containing directory independently of the observed leaf.
    /// Replacement authority is checked against the target during set-information.
    /// # Errors
    ///
    /// Returns metadata/descriptor errors or native denial for the parent.
    fn authorize_target_directory(
        mut self,
        directory: DirectoryNodeId,
        requirement: CreateTargetRequirement,
        read: &mut impl CommittedReadPass,
    ) -> DriverResult<AuthorizedOpen<'a>> {
        let directory_descriptor =
            CreateSecurityDescriptor::for_directory(read, directory, self.access.authority)?;
        let requested = self.parameters().desired_access();
        let granted_access = self.access.with_access_state(|state| {
            let required = match requirement {
                CreateTargetRequirement::Directory => wdk_sys::FILE_ADD_SUBDIRECTORY,
                CreateTargetRequirement::Any | CreateTargetRequirement::NonDirectory => {
                    wdk_sys::FILE_ADD_FILE
                }
            };
            state.authorize_operation(directory_descriptor.as_native(), required)?;
            state.authorize_requested(directory_descriptor.as_native(), requested, None, 0)
        })?;
        Ok(AuthorizedOpen {
            owner: self,
            granted_access,
        })
    }
}

impl AuthorizedOpen<'_> {
    /// Returns the mounted device receiving the create.
    const fn device(&self) -> KernelDevice {
        self.owner.device()
    }

    /// Returns decoded create parameters.
    const fn parameters(&self) -> CreateParameters {
        self.owner.parameters()
    }

    /// Returns concrete rights established by create authorization.
    const fn granted_access(&self) -> GrantedAccess {
        self.granted_access
    }

    /// Executes the sole FILE_OBJECT attachment transition.
    /// # Errors
    ///
    /// Returns invalid FILE_OBJECT errors or the attachment operation's failure before publication.
    fn with_file_object<R>(
        &mut self,
        operation: impl for<'view> FnOnce(UninitializedFileObject<'view>) -> DriverResult<R>,
    ) -> DriverResult<R> {
        self.owner.with_file_object(operation)
    }
}

/// Resolves a decoded name with the create's own lookup rules and traversal authority.
/// # Errors
/// Returns the first namespace, delete-pending, traversal, or reparse failure.
fn resolve_target<R: CommittedReadPass>(
    target: target::NamespaceTarget,
    access: &mut CreateAccess<'_>,
    operations: &MountedVolumeAccess<'_>,
    read: &mut R,
) -> DriverResult<CreateTargetLookup> {
    let parameters = access.parameters;
    target.resolve(
        LookupOptions {
            names: operations.names(),
            disposition: parameters.disposition(),
            requirement: parameters.target_requirement(),
            name_case: parameters.name_case(),
            reparse_point_mode: parameters.reparse_point_mode(),
            target_selection: parameters.target_selection(),
        },
        read,
        |directory| operations.ensure_directory_openable(directory),
        |node, location| operations.ensure_location_openable(node, location),
        |directory, read| access.authorize_traverse(directory, read),
    )
}

/// Dispatches one freshly decoded create under the mounted volume's namespace admission.
/// # Errors
/// Returns the target resolution, authorization, or selected create operation's failure.
fn open_or_create<P: CreatePass>(
    request: PreparedCreateRequest<'_>,
    operations: &MountedVolumeAccess<'_>,
    mutation: &mut P,
    pending_existing: &mut Option<PendingExistingCreateOpen>,
    namespace_oplocks: Option<NamespaceOplockPlan>,
    checked_oplock: &mut Option<CheckedCreateOplock>,
) -> DriverResult<CreateResolution> {
    let PreparedCreateRequest {
        mut owner,
        target,
        create_ea,
    } = request;
    let target = match target {
        CreateTarget::Volume => {
            if matches!(
                owner.parameters().target_selection(),
                crate::irp::CreateTargetSelection::ParentDirectory
            ) {
                return Err(DriverError::InvalidParameter);
            }
            operations.authorize_create()?;
            let (owner, _) = owner.authorize_existing(
                NodeId::Directory(DirectoryNodeId::ROOT),
                &crate::state::OpenedLocation::Root,
                operations.open_descriptors(),
                mutation,
            )?;
            return prepare_volume_open(owner, create_ea)
                .map(PreparedOpen::Volume)
                .map(CreateResolution::Attach);
        }
        CreateTarget::Namespace(target) => target,
    };
    operations.authorize_create()?;
    let parameters = owner.parameters();
    if parameters.file_mode() == crate::irp::CreateFileMode::PagingFile
        && operations.mounted_profile().has_internal_quotas()
    {
        return Err(DriverError::NotSupported);
    }
    let lookup = resolve_target(target, &mut owner.access, operations, mutation)?;
    match lookup {
        CreateTargetLookup::Existing(target, aliases) => existing::open_existing_node(
            owner,
            create_ea,
            (target, aliases),
            operations,
            mutation,
            pending_existing,
            checked_oplock,
        ),
        CreateTargetLookup::SpecialFile => Err(existing::special_file_open_error(
            parameters.disposition(),
            parameters.target_requirement(),
        )),
        CreateTargetLookup::Missing {
            parent,
            name,
            aliases,
        } => {
            let creation =
                child::AuthorizedChildCreation::authorize(owner, parent, name, aliases, mutation)?;
            let oplocks = creation.oplock_plan();
            if namespace_oplocks != Some(oplocks) {
                return Ok(CreateResolution::CheckNamespaceOplocks(oplocks));
            }
            let publication =
                mutation.with_staging(|pass| creation.stage(create_ea, operations, pass))?;
            memory::boxed_try_with(move || Ok(publication)).map(CreateResolution::Mutation)
        }
        CreateTargetLookup::ParentDirectory(target) => mutation.with_staging(|pass| {
            existing::open_target_directory(
                owner,
                create_ea,
                target,
                operations,
                pass,
                pending_existing,
                checked_oplock,
            )
        }),
        CreateTargetLookup::ReparseSymlink {
            point,
            unparsed_path,
        } => create_symlink_reparse_completion(mutation, point, unparsed_path)
            .map(CreateResolution::Complete),
    }
}

/// Builds the ownership-bearing completion for a reparse point encountered during create lookup.
/// # Errors
///
/// Returns an error when the node target cannot be converted to the Windows symbolic-link wire
/// form, its exact output buffer cannot be allocated, or packing violates the derived size.
fn create_symlink_reparse_completion(
    read: &mut impl CommittedReadPass,
    point: NodeSymlinkReparsePoint,
    unparsed_path: UnparsedPathLength,
) -> DriverResult<CreateCompletion> {
    let data = point.into_symlink_data(read)?;
    let required_length = data.required_length()?;
    let buffer = CreateSymlinkReparseBuffer::try_pack_exact(required_length, |output| {
        data.pack_create_redirect(unparsed_path, output)
    })?;
    Ok(CreateCompletion::ReparseSymlink(buffer))
}

/// Non-suspending finalization after a read-only or writable existing-open pass.
#[derive(Debug)]
pub(crate) enum PreparedOpen {
    /// The operation retains the share claim and any atomic oplock reservation.
    Existing,
    /// A direct volume requires a final, actor-exclusive share admission.
    Volume(PreparedVolumeOpen),
}

/// A direct volume handle preallocated for the authorizing create's exact file object.
#[derive(Debug)]
pub(crate) struct PreparedVolumeOpen {
    /// Identity retained under the same top-level IRP until synchronous publication.
    file: crate::state::KernelFileObject,
    /// Original grant, sharing and attachment choices.
    policy: CreateHandlePolicy,
    /// Prepared storage transferred to FILE_OBJECT after successful admission.
    handle: Box<OpenedVolumeHandle>,
}

impl PreparedOpen {
    /// Publishes without yielding between committed observation and native attachment.
    /// # Errors
    /// Rejects a changed file identity, invalid retained claim or final share conflict.
    pub(crate) fn publish(
        self,
        mut request: PendingIrpLease<'_>,
        operations: &mut MountedVolumeAccess<'_>,
        pending: &mut Option<PendingExistingCreateOpen>,
        gate: Option<&PreparedStreamWriteOpen>,
    ) -> DriverResult<CreateCompletion> {
        match self {
            Self::Existing => existing::publish_existing_open(pending, gate, operations),
            Self::Volume(prepared) => {
                if pending.is_some() || gate.is_some() {
                    return Err(DriverError::InternalInvariantViolation);
                }
                request.with_active(|active| {
                    let current = active.current_stack()?;
                    let file = UninitializedFileObject::decode(current.file_object()?)?;
                    if file.kernel_file_object() != prepared.file {
                        return Err(DriverError::InternalInvariantViolation);
                    }
                    operations.open_volume_handle(
                        prepared.file,
                        prepared.policy.granted_access(),
                        prepared.policy.share_access(),
                    )?;
                    publish_volume_stream(
                        file,
                        operations.file_object_owner(),
                        prepared.handle,
                        prepared.policy.file_object_flags(),
                    );
                    Ok(CreateCompletion::Handle(
                        CreateAction::Opened,
                        prepared.policy.granted_access(),
                    ))
                })
            }
        }
    }
}

/// Allocates the direct handle only after authorization and option validation.
/// # Errors
/// Returns invalid EA or file-object state, rejected deletion, or allocation failure.
fn prepare_volume_open(
    mut request: AuthorizedOpen<'_>,
    create_ea: CreateEa,
) -> DriverResult<PreparedVolumeOpen> {
    if !create_ea.is_empty() {
        return Err(DriverError::InvalidParameter);
    }
    let parameters = request.parameters();
    let policy = CreateHandlePolicy::from_authorized(
        parameters,
        request.granted_access(),
        request.device(),
    )?;
    if policy.deletion().deletes_on_close() {
        return Err(DriverError::CannotDelete);
    }
    let handle = memory::boxed_try_with(|| {
        Ok(OpenedVolumeHandle::new(RawVolumeAccess::from_granted(
            policy.granted_access(),
        )))
    })?;
    let file = request.with_file_object(|object| Ok(object.kernel_file_object()))?;
    Ok(PreparedVolumeOpen {
        file,
        policy,
        handle,
    })
}
