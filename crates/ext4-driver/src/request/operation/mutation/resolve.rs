//! Mutation staging and namespace revalidation within one restart-local attempt.

use super::*;

/// Restart-local driver state consulted by exactly one concrete request surface.
struct DriverResolveState<'a> {
    /// A paging setup resolves only its exact retained inode, independent of original create paths.
    paging: Option<&'a crate::request::paging_file::PagingInitialization>,
    /// Cleanup deletion plan retained across lower-read suspension.
    cleanup_deletion: &'a mut Option<crate::request::file_info::PendingCleanupDeletion>,
    /// Parent-directory removal authority already established for cleanup deletion.
    cleanup_parent_oplock: &'a [CleanupParentOplockAuthority],
    /// Exact authorized parent plan for create or set-information namespace mutation.
    namespace_oplocks: Option<NamespaceOplockPlan>,
    /// Whether a directory rename already broke its descendants' oplocks.
    descendant_oplocks: crate::request::file_info::DescendantOplockProgress,
    /// Completed pre-share create oplock inputs, independent from share admission.
    create_oplock: Option<&'a crate::request::create::CheckedCreateOplock>,
    /// Grant exclusion held by the initiating handle mutation across every resolve attempt.
    oplock_mutation: Option<&'a crate::state::OplockMutationLease>,
    /// Disposition deletion plan retained across its native preflight.
    disposition_deletion: &'a mut Option<crate::request::file_info::PendingDispositionDeletion>,
    /// Exact successful deletion gate retained for revalidation.
    prepared_deletion: Option<&'a crate::state::PreparedStreamDeletion>,
    /// Existing-node create retained across its native write-open preflight.
    pending_existing_create: &'a mut Option<crate::request::create::PendingExistingCreateOpen>,
    /// Exact successful write-open gate retained for FILE_OBJECT attachment.
    write_open: Option<&'a crate::state::PreparedStreamWriteOpen>,
}

/// Result of one driver request surface invoked inside an ephemeral core resolve pass.
enum DriverResolveDisposition {
    /// Publish an existing handle in the same actor turn after dropping the core borrow.
    Attach(crate::request::create::PreparedOpen),
    /// Raw source reads require cache/paging exclusion established outside the actor.
    PrepareRelocation,
    /// File data access must wait for stream-wide data and section exclusion.
    FreezeStream,
    /// Request completed without staging a filesystem mutation.
    Complete(TopLevelCompletion),
    /// A regular-file disposition must establish a native deletion gate outside the actor.
    PrepareDispositionDeletion {
        /// Image-only or complete MM consent.
        check: crate::kernel::section::DeletionCheck,
        /// Stable FCB retained by the pending SET_INFORMATION IRP.
        fcb: core::ptr::NonNull<crate::state::FileControlBlock>,
        /// Exact regular-file inode bound to that FCB.
        node: ext4_core::NodeId,
    },
    /// Final cleanup must break the parent-directory oplock before staging link removal.
    CheckCleanupParentOplock {
        /// Exact directory containing the stable pending-delete target.
        parent: ext4_core::DirectoryNodeId,
    },
    /// A set-information namespace mutation must establish this exact parent oplock plan.
    CheckNamespaceOplocks {
        /// Current-epoch plan derived without staging an ext4 write.
        plan: NamespaceOplockPlan,
    },
    /// A directory rename must break oplocks of inodes opened below it.
    CheckDescendantOplocks {
        /// Descendant inodes observed in the current epoch.
        nodes: crate::memory::DriverVec<ext4_core::NodeId>,
    },
    /// A namespace change must wait for a handle that cleanup is releasing.
    AwaitHandleRelease {
        /// Release generation observed with the releasing handle.
        releases: crate::state::HandleReleaseGeneration,
    },
    /// A resident regular-file create must flush its executable image outside the actor.
    PrepareWriteOpen {
        /// Stable FCB retained by the provisional existing-node share claim.
        fcb: core::ptr::NonNull<crate::state::FileControlBlock>,
        /// Exact regular-file inode bound to that FCB.
        node: ext4_core::NodeId,
    },
    /// An authorized existing-node create must check oplocks before share admission.
    CheckOplock(crate::request::create::CreateOplockPlan),
    /// An existing-node create must synchronously establish its encoded atomic oplock.
    ReserveOplock {
        /// Exact FCB retained by the provisional create claim.
        fcb: core::ptr::NonNull<crate::state::FileControlBlock>,
        /// User-handle count captured with the same provisional claim.
        open_count: core::num::NonZeroU32,
    },
    /// Core mutation and corresponding post-acceptance driver values were staged.
    Mutation(PendingDriverPublication),
}

impl MutationRequestOperation {
    /// Runs create handling with the same identity and native continuations on either mount type.
    /// # Errors
    /// Returns a create failure or rejects attempts to run unrelated work as an open.
    fn execute_create(
        request: &PreparedMutationRequest,
        state: &mut DriverResolveState<'_>,
        owned: &mut OwnedIrp,
        operations: &MountedVolumeAccess<'_>,
        mutation: &mut impl crate::request::create::CreatePass,
    ) -> DriverResult<DriverResolveDisposition> {
        let PreparedMutationRequest::Create {
            mapping,
            creator,
            quota_admission,
        } = request
        else {
            return Err(DriverError::InternalInvariantViolation);
        };
        match crate::request::create::execute(
            owned.request(),
            operations,
            mutation,
            crate::request::create::CreateContinuation {
                quota_admission: *quota_admission,
                pending_existing: state.pending_existing_create,
                prepared_write_open: state.write_open,
                namespace_oplocks: state.namespace_oplocks,
                checked_oplock: state.create_oplock,
            },
            crate::identity::CreationContext {
                mapping: &mapping.get().map,
                creator: *creator,
            },
        )? {
            crate::request::create::CreateResolution::Attach(open) => {
                Ok(DriverResolveDisposition::Attach(open))
            }
            crate::request::create::CreateResolution::Complete(completion) => Ok(
                DriverResolveDisposition::Complete(TopLevelCompletion::Create(completion)),
            ),
            crate::request::create::CreateResolution::PrepareWriteOpen { fcb, node } => {
                Ok(DriverResolveDisposition::PrepareWriteOpen { fcb, node })
            }
            crate::request::create::CreateResolution::CheckOplock(plan) => {
                Ok(DriverResolveDisposition::CheckOplock(plan))
            }
            crate::request::create::CreateResolution::ReserveOplock { fcb, open_count } => {
                Ok(DriverResolveDisposition::ReserveOplock { fcb, open_count })
            }
            crate::request::create::CreateResolution::CheckNamespaceOplocks(plan) => {
                Ok(DriverResolveDisposition::CheckNamespaceOplocks { plan })
            }
            crate::request::create::CreateResolution::ExistingMutation => {
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::ExistingCreate),
                ))
            }
            crate::request::create::CreateResolution::Mutation(publication) => {
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Create(publication)),
                ))
            }
        }
    }

    /// Selects the driver publication that belongs to one resolved write.
    fn resolved_write(
        resolution: crate::request::file_info::WriteResolution,
    ) -> DriverResolveDisposition {
        use crate::request::file_info::WriteResolution;
        let effect = match resolution {
            WriteResolution::Complete(completion) => {
                return DriverResolveDisposition::Complete(TopLevelCompletion::Normal(completion));
            }
            WriteResolution::Mutation(publication) => PendingDriverEffect::Write(publication),
            WriteResolution::Growth(growth) => PendingDriverEffect::WriteGrowth(growth),
        };
        DriverResolveDisposition::Mutation(PendingDriverPublication::new(effect))
    }

    /// Runs the concrete driver mutation surface inside one restart-local core pass.
    /// # Errors
    ///
    /// Returns an error from request decoding, mutation staging, pre-commit publication
    /// preparation, or cleanup lifecycle validation.
    fn execute_resolve(
        request: &mut PreparedMutationRequest,
        mut state: DriverResolveState<'_>,
        owned: &mut OwnedIrp,
        operations: &mut crate::state::MountedVolumeAccess<'_>,
        mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
    ) -> DriverResult<DriverResolveDisposition> {
        if let Some(paging) = state.paging {
            return paging.resolve(mutation).map(|storage| {
                DriverResolveDisposition::Mutation(PendingDriverPublication::new(
                    PendingDriverEffect::PagingStep(storage),
                ))
            });
        }
        let settled = match &*request {
            // The FILE_OBJECT of a create has no stream before the create publishes one.
            PreparedMutationRequest::Create { .. } => {
                crate::request::file_info::SettledAppends::default()
            }
            PreparedMutationRequest::DataWrite {
                authority:
                    authority @ crate::request::file_info::RegularFileDataAuthority::Paging(_),
                ..
            } => crate::request::file_info::settle_appended_data(
                owned.request(),
                mutation,
                Some(authority),
            )?,
            _ => crate::request::file_info::settle_appended_data(owned.request(), mutation, None)?,
        };
        if let PreparedMutationRequest::DataWrite {
            authority,
            route,
            snapshot,
            ..
        } = request
            && let Some(resolution) = crate::request::file_info::try_retained_write(
                owned.request(),
                mutation,
                authority,
                *route,
                snapshot,
                operations,
            )?
        {
            // Zero-link I/O has no namespace watch target and already applied the exact CCB
            // time policy in its private inode postimage. The linked metadata paths cannot
            // preserve its times or rediscover its obsolete name.
            return Ok(Self::resolved_write(resolution));
        }
        let preservation = match request {
            PreparedMutationRequest::DataWrite {
                authority: crate::request::file_info::RegularFileDataAuthority::Handle,
                ..
            }
            | PreparedMutationRequest::Security { .. }
            | PreparedMutationRequest::SetInformation(_)
            | PreparedMutationRequest::SetEa
            | PreparedMutationRequest::SetUserXattr
            | PreparedMutationRequest::SetProject
            | PreparedMutationRequest::Frozen {
                operation: FrozenOperation::Zero { .. } | FrozenOperation::Sparse(_),
                ..
            }
            | PreparedMutationRequest::SetReparsePoint
            | PreparedMutationRequest::DeleteReparsePoint => {
                crate::request::file_info::PreservedHandleTimes::capture(
                    owned.request(),
                    request.kind() == MutationRequestKind::SetInformation,
                    mutation,
                )?
            }
            _ => None,
        };
        let result: DriverResult<DriverResolveDisposition> = match request {
            PreparedMutationRequest::ReleaseAllocation => {
                if crate::request::file_info::release_cleanup_allocation(owned.request(), mutation)?
                {
                    Ok(DriverResolveDisposition::Mutation(
                        PendingDriverPublication::new(PendingDriverEffect::ReleaseAllocation),
                    ))
                } else if settled.staged {
                    Ok(DriverResolveDisposition::Mutation(
                        PendingDriverPublication::new(PendingDriverEffect::Normal(
                            IrpCompletion::EMPTY,
                        )),
                    ))
                } else {
                    Ok(DriverResolveDisposition::Complete(
                        TopLevelCompletion::Normal(IrpCompletion::EMPTY),
                    ))
                }
            }
            PreparedMutationRequest::MarkVolumeDirty => {
                let completion =
                    crate::request::volume_health::mark(owned.request(), operations, mutation)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(completion)),
                ))
            }
            PreparedMutationRequest::Relocation(relocation)
                if relocation.requires_preparation() =>
            {
                Ok(DriverResolveDisposition::PrepareRelocation)
            }
            PreparedMutationRequest::Relocation(relocation) => {
                let completion = relocation.resolve(mutation)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(completion)),
                ))
            }
            PreparedMutationRequest::ZeroOnDeallocation => {
                let completion = crate::request::cluster_control::set_zero_on_deallocation(
                    owned.request(),
                    operations,
                    mutation,
                )?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(completion)),
                ))
            }
            PreparedMutationRequest::Create { .. } => {
                Self::execute_create(request, &mut state, owned, operations, mutation)
            }
            PreparedMutationRequest::DataWrite {
                authority,
                route,
                snapshot,
                ..
            } => crate::request::file_info::write(
                owned.request(),
                mutation,
                authority,
                *route,
                snapshot,
                operations,
            )
            .map(Self::resolved_write),
            PreparedMutationRequest::SetInformation(mapping) => {
                match crate::request::file_info::set(
                    owned.request(),
                    operations,
                    mutation,
                    crate::request::file_info::SetFileContinuation {
                        oplock_mutation: state.oplock_mutation,
                        pending_disposition: state.disposition_deletion,
                        prepared_deletion: state.prepared_deletion,
                        namespace_oplocks: state.namespace_oplocks,
                        descendant_oplocks: state.descendant_oplocks,
                    },
                    &mapping.get().map,
                )? {
                    crate::request::file_info::SetFileResolution::Complete(completion) => Ok(
                        DriverResolveDisposition::Complete(TopLevelCompletion::Normal(completion)),
                    ),
                    crate::request::file_info::SetFileResolution::PrepareDeletion {
                        fcb,
                        node,
                        check,
                    } => Ok(DriverResolveDisposition::PrepareDispositionDeletion {
                        fcb,
                        node,
                        check,
                    }),
                    crate::request::file_info::SetFileResolution::CheckNamespaceOplocks(plan) => {
                        Ok(DriverResolveDisposition::CheckNamespaceOplocks { plan })
                    }
                    crate::request::file_info::SetFileResolution::CheckDescendantOplocks(nodes) => {
                        Ok(DriverResolveDisposition::CheckDescendantOplocks { nodes })
                    }
                    crate::request::file_info::SetFileResolution::AwaitHandleRelease(releases) => {
                        Ok(DriverResolveDisposition::AwaitHandleRelease { releases })
                    }
                    crate::request::file_info::SetFileResolution::Mutation(publication) => Ok(
                        DriverResolveDisposition::Mutation(PendingDriverPublication::new(
                            PendingDriverEffect::SetFile(publication),
                        )),
                    ),
                }
            }
            PreparedMutationRequest::SetQuota(entries) => {
                crate::request::file_system_control::authorize_path_handle(
                    &mut owned.request(),
                    operations,
                )?;
                for &(subject, limits) in entries.as_slice() {
                    mutation.edit_quota(subject, ext4_core::QuotaEdit::Space(limits))?;
                }
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(
                        IrpCompletion::EMPTY,
                    )),
                ))
            }
            PreparedMutationRequest::SetQuotaPolicy(update) => {
                crate::request::file_system_control::authorize_path_handle(
                    &mut owned.request(),
                    operations,
                )?;
                match *update {
                    ext4_control::quota::QuotaUpdate::Subject(subject, edit) => {
                        mutation.edit_quota(subject, edit)?;
                    }
                    ext4_control::quota::QuotaUpdate::Grace(kind, grace) => {
                        mutation.set_quota_grace(kind, grace)?;
                    }
                }
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(
                        IrpCompletion::EMPTY,
                    )),
                ))
            }
            PreparedMutationRequest::SetProject => {
                crate::request::quota::set_project(owned.request(), mutation, operations)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(
                        IrpCompletion::EMPTY,
                    )),
                ))
            }
            PreparedMutationRequest::SetUserXattr => {
                crate::request::attributes::set_user(owned.request(), mutation, operations)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(
                        IrpCompletion::EMPTY,
                    )),
                ))
            }
            PreparedMutationRequest::SetEa => {
                let completion = crate::request::ea::set(owned.request(), mutation)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(completion)),
                ))
            }
            PreparedMutationRequest::Security { mapping, source } => {
                match crate::request::security::set(
                    owned.request(),
                    mutation,
                    &mapping.get().map,
                    *source,
                    operations,
                )? {
                    crate::request::security::SetSecurityOutcome::Unchanged => {
                        Ok(DriverResolveDisposition::Complete(
                            TopLevelCompletion::Normal(IrpCompletion::EMPTY),
                        ))
                    }
                    crate::request::security::SetSecurityOutcome::Staged => Ok(
                        DriverResolveDisposition::Mutation(PendingDriverPublication::new(
                            PendingDriverEffect::Normal(IrpCompletion::EMPTY),
                        )),
                    ),
                }
            }
            PreparedMutationRequest::DirectoryCasefold { directory, state } => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(
                    &mut request,
                    operations,
                )?;
                if *state == ext4_core::DirectoryCasefold::Enabled
                    && crate::metadata::DirectoryNameComparison::load(mutation, *directory)?
                        == crate::metadata::DirectoryNameComparison::CaseSensitive
                {
                    return Err(DriverError::NotSupported);
                }
                let directory = mutation.directory(*directory)?;
                mutation.set_directory_casefold(directory, *state)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Reinterpreted(
                        IrpCompletion::EMPTY,
                    )),
                ))
            }
            PreparedMutationRequest::SetVolumeInformation => {
                match crate::request::volume_info::set(owned.request(), operations, mutation)? {
                    crate::request::volume_info::SetVolumeResolution::Complete(completion) => Ok(
                        DriverResolveDisposition::Complete(TopLevelCompletion::Normal(completion)),
                    ),
                    crate::request::volume_info::SetVolumeResolution::Mutation(publication) => Ok(
                        DriverResolveDisposition::Mutation(PendingDriverPublication::new(
                            PendingDriverEffect::VolumeLabel(publication),
                        )),
                    ),
                }
            }
            PreparedMutationRequest::SetReparsePoint => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(
                    &mut request,
                    operations,
                )?;
                let completion = crate::request::reparse::set_reparse_point(request, mutation)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Reinterpreted(completion)),
                ))
            }
            PreparedMutationRequest::DeleteReparsePoint => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(
                    &mut request,
                    operations,
                )?;
                let completion = crate::request::reparse::delete_reparse_point(request, mutation)?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Reinterpreted(completion)),
                ))
            }
            PreparedMutationRequest::Frozen {
                operation,
                preparation: FreezePreparation::Sealed(prepared),
            } => {
                let mut request = owned.request();
                crate::request::file_system_control::authorize_path_handle(
                    &mut request,
                    operations,
                )?;
                let completion = match operation {
                    FrozenOperation::EnableVerity => {
                        crate::request::fsctl::enable_verity(request, mutation, prepared)?
                    }
                    _ => file_range::apply(request, mutation, operation, prepared)?,
                };
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Normal(completion)),
                ))
            }
            PreparedMutationRequest::Frozen {
                preparation: FreezePreparation::Required(_),
                ..
            } => Ok(DriverResolveDisposition::FreezeStream),
            PreparedMutationRequest::Frozen {
                preparation: FreezePreparation::Preparing | FreezePreparation::Published,
                ..
            } => Err(DriverError::InternalInvariantViolation),
            PreparedMutationRequest::CleanupDeletion => {
                let Some(deletion) = state.cleanup_deletion.as_mut() else {
                    return Err(DriverError::InternalInvariantViolation);
                };
                deletion.capture_ready(operations)?;
                if let Some(parent) = deletion.unchecked_parent(|parent| {
                    state
                        .cleanup_parent_oplock
                        .iter()
                        .any(|authority| authority.authorizes(parent))
                }) {
                    return Ok(DriverResolveDisposition::CheckCleanupParentOplock { parent });
                }
                let Some(publication) = crate::request::file_info::stage_cleanup_deletion(
                    deletion, operations, mutation,
                )?
                else {
                    return Ok(DriverResolveDisposition::Complete(
                        TopLevelCompletion::Normal(IrpCompletion::EMPTY),
                    ));
                };
                let publication = memory::boxed_try_with(move || Ok(publication))?;
                Ok(DriverResolveDisposition::Mutation(
                    PendingDriverPublication::new(PendingDriverEffect::Cleanup(publication)),
                ))
            }
        };
        let mut result = result?;
        if matches!(result, DriverResolveDisposition::Mutation(_))
            && let Some(preservation) = preservation
        {
            preservation.restore(mutation)?;
        }
        if let DriverResolveDisposition::Mutation(publication) = &mut result {
            publication.stopped_appends = settled.stopped;
            publication.changes = notification::prepare(
                request,
                state.pending_existing_create.as_ref(),
                owned,
                mutation,
                operations,
            )?;
        }
        Ok(result)
    }

    /// Selects cache transfer or coherency work before a fresh core resolution attempt.
    /// Oplock continuation and epoch restarts enter here; completed cache work resumes the
    /// resolver directly. Native size/deletion gates retained across a restart already own
    /// write coherency and must not reacquire the same stream preparation.
    #[inline(never)]
    pub(super) fn prepare_resolution(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        attempt: ResolutionAttempt,
        access: &MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let ResolutionAttempt {
            epoch,
            resolve,
            size_changes,
            deletion,
        } = attempt;
        if size_changes.is_none()
            && deletion.is_none()
            && let PreparedMutationRequest::DataWrite {
                authority,
                route,
                admission,
                ..
            } = &mut self.request
        {
            let plan = match crate::request::file_info::prepare_write_cache_plan(
                owned.request(),
                authority,
                *route,
                admission,
                access,
            ) {
                Ok(plan) => plan,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
            *route = route.replan(matches!(
                plan,
                crate::request::file_info::WriteCachePlan::CachedGrowth
            ));
            match plan {
                crate::request::file_info::WriteCachePlan::Cached {
                    file_object,
                    offset,
                    length,
                    publication,
                } => {
                    self.state = MutationOperationState::CacheWriting { publication };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work: crate::irp::PassiveWork::write(file_object, owned, offset, length),
                        suspended: self,
                    });
                }
                crate::request::file_info::WriteCachePlan::AwaitCache => {
                    self.state = MutationOperationState::Restarting { owned };
                    // Writeback makes the room that this request waits for, so the wait must not
                    // keep an intent that a paging write needs.
                    return MutationStep::Transition(
                        OperationTransition::RestartUnpublishedMutation { suspended: self },
                    );
                }
                crate::request::file_info::WriteCachePlan::PurgeBeforeDirect(work) => {
                    self.state = MutationOperationState::CachePurging {
                        owned,
                        epoch,
                        resolve,
                    };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work,
                        suspended: self,
                    });
                }
                crate::request::file_info::WriteCachePlan::CachedGrowth
                | crate::request::file_info::WriteCachePlan::Direct => {}
            }
        }
        if matches!(self.request, PreparedMutationRequest::SetInformation(_)) {
            let work = owned.request().with_active(|active| {
                let current = active.current_stack()?;
                if current.set_file()?.operation() != crate::irp::SetFileOperation::Basic {
                    return Ok(None);
                }
                let file = current.file_object()?;
                let opened = crate::state::OpenedObject::decode(file)?;
                if opened.file_attributes_write_access()
                    != crate::irp::FileAttributesWriteAccess::Granted
                {
                    return Err(DriverError::AccessDenied);
                }
                if !matches!(opened.node(), ext4_core::NodeId::File(_)) {
                    return Ok(None);
                }
                let lease = access.acquire_file_object_cache_lease(file)?;
                Ok::<_, DriverError>(Some(crate::irp::PassiveWork::flush(lease.into_stream())))
            });
            match work {
                Ok(Some(work)) => {
                    self.state = MutationOperationState::MetadataFlushing {
                        owned,
                        epoch,
                        resolve,
                    };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work,
                        suspended: self,
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            }
        }
        MutationStep::Resolve {
            operation: self,
            owned,
            attempt: ResolutionAttempt {
                epoch,
                resolve,
                size_changes,
                deletion,
            },
            event: DispatchEvent::Admitted,
        }
    }

    /// Reacquires the latest immutable epoch while retaining the original FIFO ticket.
    pub(super) fn restart_resolution(
        self: Box<Self>,
        owned: OwnedIrp,
        size_changes: Option<crate::state::PreparedStreamSizeChanges>,
        deletion: Option<crate::state::PreparedStreamDeletion>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        let epoch = match access.acquire_epoch() {
            Ok(epoch) => epoch,
            Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
        };
        let resolve = MutationResolveOperation::new(access.mounted_profile());
        self.prepare_resolution(
            owned,
            ResolutionAttempt {
                epoch,
                resolve,
                size_changes,
                deletion,
            },
            access,
        )
    }

    /// Reserves and checks the next namespace requirement, or seals the fully checked plan.
    ///
    /// Each grant exclusion is published before its FsRtl check, so no new oplock can be granted
    /// on a checked node before namespace publication releases the authority.
    pub(super) fn continue_namespace_oplocks(
        mut self: Box<Self>,
        owned: OwnedIrp,
        mut pending: PendingNamespaceOplocks,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        while let Some(requirement) = pending.next_requirement() {
            let (mutation, stream) = match access.acquire_node_oplock_mutation(requirement.node()) {
                Ok(pair) => pair,
                Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
            };
            if let Err(error) = pending.reserve(mutation) {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
            if let Some(stream) = stream {
                self.state = MutationOperationState::OplockDelegated {
                    resume: OplockResume::ContinueNamespaceOplocks { pending },
                };
                return MutationStep::Transition(OperationTransition::CheckOplock {
                    check: requirement.check(stream),
                    owned,
                    suspended: self,
                });
            }
        }
        if self
            .namespace_oplocks
            .replace(pending.authorize())
            .is_some()
        {
            return MutationStep::Transition(
                self.complete_error(owned, DriverError::InternalInvariantViolation),
            );
        }
        self.restart_resolution(owned, None, None, access)
    }

    /// Reserves and checks the next renamed-directory descendant, or retains the full authority.
    ///
    /// Each check runs the rename IRP against the descendant's oplock. FsRtl breaks batch, filter
    /// and handle-caching oplocks for a rename of an ancestor directory, so their holders can
    /// close before the rename observes whether any descendant handle remains.
    pub(super) fn continue_descendant_oplocks(
        mut self: Box<Self>,
        owned: OwnedIrp,
        mut pending: PendingDescendantOplocks,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        while let Some(node) = pending.next_node() {
            let (mutation, stream) = match access.acquire_node_oplock_mutation(node) {
                Ok(pair) => pair,
                Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
            };
            if let Err(error) = pending.reserve(mutation) {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
            if let Some(stream) = stream {
                self.state = MutationOperationState::OplockDelegated {
                    resume: OplockResume::ContinueDescendantOplocks { pending },
                };
                return MutationStep::Transition(OperationTransition::CheckOplock {
                    check: OplockCheck::ordinary(stream),
                    owned,
                    suspended: self,
                });
            }
        }
        if self
            .descendant_oplocks
            .replace(pending.authorize())
            .is_some()
        {
            return MutationStep::Transition(
                self.complete_error(owned, DriverError::InternalInvariantViolation),
            );
        }
        self.restart_resolution(owned, None, None, access)
    }

    /// Integrates one resolution event outside the event-dispatch frame.
    ///
    /// Keeping resolution scratch out of the trampoline also keeps it off the event
    /// dispatch path, whose own frames already occupy the kernel stack.
    #[inline(never)]
    pub(super) fn advance_resolution(
        self: Box<Self>,
        owned: OwnedIrp,
        attempt: ResolutionAttempt,
        event: DispatchEvent,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        operations.with_metadata_cache(|cache, operations| {
            self.resolve_event(owned, attempt, event, operations, cache)
        })
    }

    /// Resolves one non-staging open while the coordinator remains immutably borrowed.
    ///
    /// Keep the committed view and open scratch off writable resolution and commit paths.
    /// # Errors
    /// Propagates stale epochs, suspension and normal create failures before attachment.
    #[inline(never)]
    fn resolve_committed_open(
        ready: &mut ext4_core::MutationResolveReady,
        context: ext4_core::CommittedOpenContext<'_>,
        crypto: &mut CngOperation,
        request: &PreparedMutationRequest,
        state: &mut DriverResolveState<'_>,
        owned: &mut OwnedIrp,
        operations: &MountedVolumeAccess<'_>,
    ) -> DriverResult<DriverResolveDisposition> {
        ready.with_committed_open(context, crypto, |read| {
            Self::execute_create(request, state, owned, operations, read)
        })?
    }

    /// Integrates resolution using cache authority scoped to this synchronous reactor pass.
    fn resolve_event(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        attempt: ResolutionAttempt,
        event: DispatchEvent,
        operations: &mut MountedVolumeAccess<'_>,
        cache: &mut ext4_core::MetadataCache,
    ) -> MutationStep {
        let ResolutionAttempt {
            mut epoch,
            resolve,
            size_changes,
            deletion,
        } = attempt;
        let mut ready = match resolve.accept(event.into_storage()) {
            Ok(ready) => ready,
            Err(error) => {
                return MutationStep::Transition(
                    self.complete_error(owned, DriverError::from(error)),
                );
            }
        };
        // The version set sealed below must describe the same inode/allocation snapshot as this
        // pass. A mutation pass carries its still valid reads into the current epoch, so other
        // publications cannot keep a request that waits for storage from finishing. A committed
        // open attaches to exactly one epoch and starts over.
        if !operations.is_current_epoch(&epoch) {
            if operations.mounted_profile().access() == ext4_core::MediaAccess::ReadOnly {
                drop(ready);
                return self.restart_resolution(owned, size_changes, deletion, operations);
            }
            epoch = match operations.acquire_epoch() {
                Ok(epoch) => epoch,
                Err(error) => return MutationStep::Transition(self.complete_error(owned, error)),
            };
        }
        let mut publication = None;
        let mut notifications = crate::quota_control::Notifications::default();
        let resolved = {
            let mut observer =
                self.quota_control
                    .filter(|control| control.logging())
                    .map(|control| {
                        let pending = &mut notifications;
                        move |event| control.observe(pending, event)
                    });
            let request = &mut self.request;
            let mut state = DriverResolveState {
                paging: self.paging.as_ref(),
                cleanup_deletion: &mut self.cleanup_deletion,
                cleanup_parent_oplock: self.cleanup_parent_oplock.as_slice(),
                namespace_oplocks: self.namespace_oplocks.as_ref().map(|held| held.plan),
                descendant_oplocks: if self.descendant_oplocks.is_some() {
                    crate::request::file_info::DescendantOplockProgress::Broken
                } else {
                    crate::request::file_info::DescendantOplockProgress::Unchecked
                },
                create_oplock: self.create_oplock.as_ref(),
                oplock_mutation: self.oplock_mutation.as_ref(),
                disposition_deletion: &mut self.disposition_deletion,
                prepared_deletion: deletion.as_ref(),
                pending_existing_create: &mut self.pending_existing_create,
                write_open: self.write_open.as_ref(),
            };
            // Keep one staging slot in place through resolution and native preflight.
            // A committed open never fills this slot and cannot be resolved as a mutation.
            let mut pass = None;
            let disposition = if operations.mounted_profile().access()
                == ext4_core::MediaAccess::ReadOnly
            {
                let context = match operations.committed_open_context(cache.access(epoch.epoch())) {
                    Ok(context) => context,
                    Err(error) => {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                };
                Self::resolve_committed_open(
                    &mut ready,
                    context,
                    &mut self.crypto,
                    request,
                    &mut state,
                    &mut owned,
                    operations,
                )
            } else {
                let context = match operations.mutation_context(cache.access(epoch.epoch())) {
                    Ok(context) => context,
                    Err(error) => {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                };
                let staged = match ready.begin_pass(context, self.now, &mut self.crypto) {
                    Ok(pass) => pass,
                    Err(error) => {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::from(error)),
                        );
                    }
                };
                let writable = pass.insert(match self.quota_control {
                    Some(control) => staged.with_user_quota_policy(control.policy),
                    None => staged,
                });
                if let Some(observe) = observer.as_mut() {
                    writable.observe_user_quota(observe);
                }
                Self::execute_resolve(request, state, &mut owned, operations, writable)
            };
            match disposition {
                Ok(DriverResolveDisposition::Attach(open)) => {
                    drop(pass);
                    let completion = match open.publish(
                        owned.request(),
                        operations,
                        &mut self.pending_existing_create,
                        self.write_open.as_ref(),
                    ) {
                        Ok(completion) => completion,
                        Err(error) => {
                            return MutationStep::Transition(self.complete_error(owned, error));
                        }
                    };
                    drop(self.write_open.take());
                    return MutationStep::Transition(OperationTransition::Complete(
                        self.prepare_success(owned, TopLevelCompletion::Create(completion)),
                    ));
                }
                Ok(DriverResolveDisposition::Complete(completion)) => {
                    if self.request.kind() == MutationRequestKind::Create {
                        if self.pending_existing_create.is_some() {
                            return MutationStep::Transition(
                                self.complete_error(owned, DriverError::InternalInvariantViolation),
                            );
                        }
                        drop(self.write_open.take());
                    }
                    return MutationStep::Transition(OperationTransition::Complete(
                        self.prepare_success(owned, completion),
                    ));
                }
                Ok(DriverResolveDisposition::CheckCleanupParentOplock { parent }) => {
                    drop(pass);
                    if self.request.kind() != MutationRequestKind::CleanupDeletion
                        || self.cleanup_deletion.is_none()
                        || size_changes.is_some()
                        || deletion.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    return self.acquire_cleanup_parent_oplock(owned, parent, operations);
                }
                Ok(DriverResolveDisposition::CheckNamespaceOplocks { plan }) => {
                    drop(pass);
                    if !matches!(
                        self.request.kind(),
                        MutationRequestKind::Create | MutationRequestKind::SetInformation
                    ) || size_changes.is_some()
                        || deletion.is_some()
                        || self
                            .namespace_oplocks
                            .as_ref()
                            .is_some_and(|held| held.authorizes(plan))
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    return self.acquire_namespace_oplocks(owned, plan, operations);
                }
                Ok(DriverResolveDisposition::CheckDescendantOplocks { nodes }) => {
                    drop(pass);
                    if self.request.kind() != MutationRequestKind::SetInformation
                        || size_changes.is_some()
                        || deletion.is_some()
                        || self.descendant_oplocks.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    let pending = match PendingDescendantOplocks::new(nodes) {
                        Ok(pending) => pending,
                        Err(error) => {
                            return MutationStep::Transition(self.complete_error(owned, error));
                        }
                    };
                    return self.continue_descendant_oplocks(owned, pending, operations);
                }
                Ok(DriverResolveDisposition::AwaitHandleRelease { releases }) => {
                    drop(pass);
                    if self.request.kind() != MutationRequestKind::SetInformation
                        || size_changes.is_some()
                        || deletion.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    self.state = MutationOperationState::AwaitingHandleRelease { owned };
                    return MutationStep::Transition(OperationTransition::Wait {
                        condition: WaitCondition::Barrier(Barrier::HandleRelease {
                            observed: releases,
                        }),
                        suspended: self,
                    });
                }
                Ok(DriverResolveDisposition::PrepareDispositionDeletion { fcb, node, check }) => {
                    drop(pass);
                    let stream = match operations.prepare_stream_deletion(fcb, node, check) {
                        Ok(Some(stream)) => stream,
                        Ok(None) => {
                            return MutationStep::Transition(
                                self.complete_error(owned, DriverError::InternalInvariantViolation),
                            );
                        }
                        Err(error) => {
                            return MutationStep::Transition(self.complete_error(owned, error));
                        }
                    };
                    self.state = MutationOperationState::PreparingDeletion {
                        owned,
                        size_changes,
                    };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work: crate::irp::PassiveWork::prepare_deletion(stream, self.purge_policy),
                        suspended: self,
                    });
                }
                Ok(DriverResolveDisposition::FreezeStream) => {
                    drop(pass);
                    let PreparedMutationRequest::Frozen { preparation, .. } = &mut self.request
                    else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    let FreezePreparation::Required(stream) =
                        core::mem::replace(preparation, FreezePreparation::Preparing)
                    else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    self.state = MutationOperationState::FreezingStream { owned };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work: crate::irp::PassiveWork::FreezeStream { stream },
                        suspended: self,
                    });
                }
                Ok(DriverResolveDisposition::PrepareRelocation) => {
                    drop(pass);
                    let PreparedMutationRequest::Relocation(relocation) = &mut self.request else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    let stream = match relocation.begin_preparation() {
                        Ok(stream) => stream,
                        Err(error) => {
                            return MutationStep::Transition(self.complete_error(owned, error));
                        }
                    };
                    self.state = MutationOperationState::PreparingRelocation { owned };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work: crate::irp::PassiveWork::PrepareRelocation { stream },
                        suspended: self,
                    });
                }
                Ok(DriverResolveDisposition::PrepareWriteOpen { fcb, node }) => {
                    drop(pass);
                    if size_changes.is_some()
                        || deletion.is_some()
                        || self.pending_existing_create.is_none()
                        || self.write_open.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    let stream = match operations.prepare_stream_write_open(fcb, node) {
                        Ok(stream) => stream,
                        Err(error) => {
                            return MutationStep::Transition(self.complete_error(owned, error));
                        }
                    };
                    self.state = MutationOperationState::PreparingWriteOpen { owned };
                    return MutationStep::Transition(OperationTransition::SubmitPassiveWork {
                        work: crate::irp::PassiveWork::prepare_write_open(stream),
                        suspended: self,
                    });
                }
                Ok(DriverResolveDisposition::CheckOplock(plan)) => {
                    drop(pass);
                    if size_changes.is_some()
                        || deletion.is_some()
                        || self.pending_existing_create.is_some()
                        || self.write_open.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    return self.check_existing_create_oplock(owned, plan, operations);
                }
                Ok(DriverResolveDisposition::ReserveOplock { fcb, open_count }) => {
                    drop(pass);
                    if size_changes.is_some()
                        || deletion.is_some()
                        || self.pending_existing_create.is_none()
                        || self.write_open.is_some()
                    {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    return self.reserve_create_oplock(owned, fcb, open_count, operations);
                }
                Ok(DriverResolveDisposition::Mutation(prepared)) => {
                    let Some(pass) = pass else {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    };
                    while let Some(parent) = crate::state::DirectoryChange::uncovered_parent(
                        prepared.changes.as_slice(),
                        self.metadata_oplocks.as_slice(),
                    ) {
                        let (mutation, stream) = match operations
                            .acquire_node_oplock_mutation(ext4_core::NodeId::Directory(parent))
                        {
                            Ok(pair) => pair,
                            Err(error) => {
                                return MutationStep::Transition(self.complete_error(owned, error));
                            }
                        };
                        if let Err(error) = self.metadata_oplocks.try_push_owned(mutation) {
                            return MutationStep::Transition(
                                self.complete_error(owned, error.into_parts().0),
                            );
                        }
                        if let Some(stream) = stream {
                            drop(pass);
                            drop(size_changes);
                            drop(deletion);
                            self.state = MutationOperationState::OplockDelegated {
                                resume: OplockResume::RestartMetadataMutation,
                            };
                            return MutationStep::Transition(OperationTransition::CheckOplock {
                                check: OplockCheck::parent_change(stream),
                                owned,
                                suspended: self,
                            });
                        }
                    }
                    let claim_valid = match &prepared.effect {
                        PendingDriverEffect::PagingStep(_) => self.paging.is_some(),
                        PendingDriverEffect::ExistingCreate => {
                            self.pending_existing_create.is_some()
                        }
                        _ => self.pending_existing_create.is_none() && self.write_open.is_none(),
                    };
                    if !claim_valid {
                        return MutationStep::Transition(
                            self.complete_error(owned, DriverError::InternalInvariantViolation),
                        );
                    }
                    publication = Some(prepared);
                    operations.resolve_mutation(pass, self.ticket)
                }
                Err(DriverError::MediaAdmissionRequired)
                    if self.request.kind() == MutationRequestKind::Create =>
                {
                    drop(pass);
                    return MutationStep::Transition(self.verify_create_admission(owned));
                }
                Err(DriverError::Core(Error::OperationSuspended)) => Err(Error::OperationSuspended),
                Err(DriverError::PlanRevalidationRequired)
                    if self.request.kind() == MutationRequestKind::Create
                        && self.pending_existing_create.is_some() =>
                {
                    drop(pass);
                    return MutationStep::Transition(self.abort_create(
                        owned,
                        None,
                        CreateAbortContinuation::Restart,
                    ));
                }
                Err(DriverError::PlanRevalidationRequired)
                    if matches!(self.request, PreparedMutationRequest::DataWrite { .. }) =>
                {
                    // The end of file or the last name changed after the cache plan. Gates
                    // prepared for that plan would suppress the next one.
                    drop(pass);
                    drop(size_changes);
                    drop(deletion);
                    return self.restart_resolution(owned, None, None, operations);
                }
                Err(error) => {
                    drop(pass);
                    return self.complete_resolution_error(owned, error, operations);
                }
            }
        };
        match ready.finish(resolved) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                self.state = MutationOperationState::Resolving {
                    owned,
                    epoch,
                    resolve: suspended,
                    size_changes,
                    deletion,
                };
                MutationStep::Transition(OperationTransition::SubmitLower {
                    devices: self.devices,
                    request,
                    suspended: self,
                })
            }
            MutationResolveTransition::Complete(Ok(ext4_core::MutationResolution::Unchanged)) => {
                let completion = publication
                    .ok_or(DriverError::InternalInvariantViolation)
                    .and_then(PendingDriverPublication::finish_unchanged);
                let completion = match completion {
                    Ok(completion) => completion,
                    Err(error) => {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                };
                MutationStep::Transition(OperationTransition::Complete(
                    self.prepare_success(owned, TopLevelCompletion::Normal(completion)),
                ))
            }
            MutationResolveTransition::Complete(Ok(ext4_core::MutationResolution::Changed(
                resolved,
            ))) => {
                let through = owned.request().with_active(|active| -> DriverResult<bool> {
                    let stack = active.current_stack()?;
                    if matches!(self.request, PreparedMutationRequest::Create { .. }) {
                        return Ok(matches!(
                            stack.create()?.parameters().write_commitment(),
                            crate::state::WriteCommitment::FlushThrough
                        ));
                    }
                    Ok(stack.file_object()?.flags() & wdk_sys::FO_WRITE_THROUGH != 0)
                });
                let Some(publication) = publication else {
                    return MutationStep::Transition(
                        self.complete_error(owned, DriverError::InternalInvariantViolation),
                    );
                };
                let obligations = AcceptanceObligations::for_attempt(
                    resolved.completion_durability(),
                    through,
                    if matches!(&publication.effect, PendingDriverEffect::Write(_)) {
                        resolved.write_through_durability()
                    } else {
                        ext4_core::MutationCompletionDurability::HomeCheckpoint
                    },
                    self.paging.is_some() || self.paging_create.is_some(),
                    notifications.crossings,
                );
                let resources = resolved.observed_resources().resources();
                let mut requested = match memory::DriverVec::try_with_capacity(resources.len()) {
                    Ok(requested) => requested,
                    Err(error) => {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                };
                for resource in resources {
                    if let Err(error) = requested.try_push(resource) {
                        return MutationStep::Transition(self.complete_error(owned, error));
                    }
                }
                self.state = MutationOperationState::AwaitingIntent {
                    owned,
                    resolved,
                    publication,
                    obligations,
                    size_changes,
                    deletion,
                };
                MutationStep::Transition(OperationTransition::RequestIntent {
                    request: IntentRequest::new(self.ticket, requested),
                    suspended: self,
                })
            }
            MutationResolveTransition::Complete(Err(error)) => {
                if error == Error::DiskQuotaExceeded
                    && let Some(uid) = notifications.denial
                {
                    operations.report_user_quota(ext4_core::UserQuotaEvent::Denied(uid));
                }
                self.complete_resolution_error(owned, DriverError::from(error), operations)
            }
        }
    }

    /// Retains the parent exclusion before delegating a cleanup oplock break.
    fn acquire_cleanup_parent_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        parent: ext4_core::DirectoryNodeId,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        if self
            .cleanup_parent_oplock
            .iter()
            .any(|authority| authority.authorizes(parent))
        {
            return MutationStep::Transition(
                self.complete_error(owned, DriverError::InternalInvariantViolation),
            );
        }
        let (mutation, stream) =
            match operations.acquire_node_oplock_mutation(ext4_core::NodeId::Directory(parent)) {
                Ok(pair) => pair,
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
        if let Err(failure) =
            self.cleanup_parent_oplock
                .try_push_owned(CleanupParentOplockAuthority {
                    parent,
                    _mutation: mutation,
                })
        {
            return MutationStep::Transition(self.complete_error(owned, failure.into_parts().0));
        }
        let Some(stream) = stream else {
            return self.restart_resolution(owned, None, None, operations);
        };
        self.state = MutationOperationState::OplockDelegated {
            resume: OplockResume::RestartCleanupDeletion { parent },
        };
        MutationStep::Transition(OperationTransition::CheckOplock {
            check: OplockCheck::parent_removal(stream),
            owned,
            suspended: self,
        })
    }

    /// Starts a namespace oplock plan, replacing authority for any stale plan.
    fn acquire_namespace_oplocks(
        mut self: Box<Self>,
        owned: OwnedIrp,
        plan: NamespaceOplockPlan,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        drop(self.namespace_oplocks.take());
        self.continue_namespace_oplocks(owned, PendingNamespaceOplocks::new(plan), operations)
    }

    /// Starts the pre-share oplock check for an existing-node create.
    fn check_existing_create_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        plan: crate::request::create::CreateOplockPlan,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        drop(self.create_oplock.take());
        let (mutation, stream) = match operations.acquire_node_oplock_mutation(plan.node) {
            Ok(admission) => admission,
            Err(error) => {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        };
        let Some(stream) = stream else {
            self.create_oplock = match plan.checked(wdk_sys::STATUS_SUCCESS, mutation) {
                Ok(checked) => Some(checked),
                Err(error) => {
                    return MutationStep::Transition(self.complete_error(owned, error));
                }
            };
            return self.restart_resolution(owned, None, None, operations);
        };
        let check = OplockCheck::create(stream, plan.policy, plan.sharing);
        self.state = MutationOperationState::OplockDelegated {
            resume: OplockResume::RestartExistingCreate {
                plan,
                exclusion: mutation,
            },
        };
        MutationStep::Transition(OperationTransition::CheckOplock {
            check,
            owned,
            suspended: self,
        })
    }

    /// Reserves an atomic oplock against the exact provisional share claim.
    fn reserve_create_oplock(
        mut self: Box<Self>,
        owned: OwnedIrp,
        fcb: core::ptr::NonNull<crate::state::FileControlBlock>,
        open_count: core::num::NonZeroU32,
        operations: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        if !self
            .create_oplock
            .as_ref()
            .is_some_and(|checked| checked.permits_atomic_establishment())
        {
            return MutationStep::Transition(
                self.complete_error(owned, DriverError::OplockNotGranted),
            );
        }
        let stream = match operations.acquire_claimed_oplock_stream_lease(fcb) {
            Ok(stream) => stream,
            Err(error) => {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        };
        let reservation = match AtomicOplockReservation::acquire(stream, open_count, &owned) {
            Ok(reservation) => reservation,
            Err(error) => {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
        };
        self.pending_existing_create
            .as_mut()
            .unwrap_or_else(|| {
                crate::kernel::fatal::KernelWideInconsistency::completion_reactor_state_corruption()
                    .bugcheck()
            })
            .accept_oplock_reservation(reservation);
        self.restart_resolution(owned, None, None, operations)
    }
}
