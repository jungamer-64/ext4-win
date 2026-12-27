//! Active opens and native sharing constraints have different counting domains.

use super::*;

/// Whether a handle's cleanup has passed its handle barrier and owes its share removal.
///
/// Cleanup releases the handle's FsRtl oplock state before its share claim. An oplock waiter can
/// therefore resume while the claim is still counted; it must wait for this release instead of
/// treating the handle as one that remains open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandleRelease {
    /// No cleanup has begun releasing this handle.
    Retained,
    /// Cleanup irrevocably owns this handle's share removal.
    Releasing,
}

/// Volume-wide count of completed releasing-handle share removals.
///
/// Only inequality is meaningful: a decision deferred at one value is repeated once any releasing
/// handle on the volume has removed its share claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HandleReleaseGeneration(u64);

impl HandleReleaseGeneration {
    /// Generation of a ledger before any releasing handle has completed.
    pub(super) const INITIAL: Self = Self(0);

    /// Records one completed releasing-handle share removal.
    pub(super) const fn advanced(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// Admitted handles on one inode, as seen by a namespace change that would orphan or move it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NodeHandleOccupancy {
    /// No admitted handle remains.
    Vacant,
    /// At least one handle's cleanup is releasing it; the decision is repeated after the
    /// generation advances past the observed value.
    Releasing(HandleReleaseGeneration),
    /// Every remaining handle is open.
    Open,
}

/// Everything one open contributes to share admission. The stream and link records are checked
/// and updated for the same claim, so none of these facts can come from another open.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ShareClaim<'open> {
    /// FILE_OBJECT whose access the I/O Manager records.
    pub(crate) file: KernelFileObject,
    /// Link selected by this open, which owns its delete sharing.
    pub(crate) location: &'open OpenedLocation,
    /// Access already granted by the create security boundary.
    pub(crate) access: GrantedAccess,
    /// Access that the open permits to other handles.
    pub(crate) sharing: ShareAccess,
}

/// Record against which one open's delete access and delete sharing are compared.
///
/// Windows shares reads and writes across the whole stream, but deletion removes one name: opens
/// through different hard links of an inode do not restrict each other's delete access.
#[derive(Debug)]
pub(super) enum DeleteSharing<'link> {
    /// The open selected this namespace link.
    Link(&'link mut LINK_SHARE_ACCESS),
    /// A file-reference open selects no name, so no link's delete sharing applies to it.
    Unlinked,
    /// A direct volume open has no links; its stream record decides delete sharing as well.
    Stream,
}

impl DeleteSharing<'_> {
    /// Projects the native link record, which is absent for an open without a selected link.
    fn as_native(&mut self) -> wdk_sys::PLINK_SHARE_ACCESS {
        match self {
            Self::Link(record) => core::ptr::from_mut::<LINK_SHARE_ACCESS>(record),
            Self::Unlinked | Self::Stream => core::ptr::null_mut(),
        }
    }

    /// Without a link record the native check compares delete access across the stream, which a
    /// file-reference open must not take part in.
    const fn check_flags(&self) -> wdk_sys::ULONG {
        match self {
            Self::Link(_) | Self::Stream => 0,
            Self::Unlinked => wdk_sys::IO_CHECK_SHARE_ACCESS_DONT_CHECK_DELETE,
        }
    }
}

/// Serially owned accounting from successful create admission through cleanup.
///
/// The native record excludes metadata-only opens and decides read and write sharing; each
/// selected link owns its delete sharing. `active_handles` includes every admitted
/// FILE_OBJECT and is the authority for oplock, deletion and volume-lock decisions. Neither count
/// includes cleaned handles; their remaining lifetime belongs to the FILE_OBJECT reference owner.
pub(super) struct FileObjectShares {
    /// Opaque I/O Manager sharing constraints, never interpreted as a handle count.
    native: SHARE_ACCESS,
    /// Admitted FILE_OBJECTs that have not consumed cleanup or canceled-create rollback.
    active_handles: u32,
    /// Subset of `active_handles` whose cleanup owns the pending share removal.
    releasing_handles: u32,
}

impl FileObjectShares {
    /// Initializes an identity before its first create admission.
    pub(super) const fn new() -> Self {
        Self {
            native: SHARE_ACCESS {
                OpenCount: 0,
                Readers: 0,
                Writers: 0,
                Deleters: 0,
                SharedRead: 0,
                SharedWrite: 0,
                SharedDelete: 0,
            },
            active_handles: 0,
            releasing_handles: 0,
        }
    }

    /// Checks operation-implied rights without admitting a returned handle.
    /// # Errors
    /// Returns the native sharing conflict before either accounting domain changes.
    #[expect(
        unsafe_code,
        reason = "the exclusive owner serializes native share validation"
    )]
    pub(super) fn check_operation(
        &mut self,
        file_object: KernelFileObject,
        access: ExistingOperationAccess,
        sharing: ShareAccess,
        mut link: DeleteSharing<'_>,
    ) -> DriverResult<()> {
        let flags = link.check_flags() | wdk_sys::IO_CHECK_SHARE_ACCESS_DONT_UPDATE_FILE_OBJECT;
        let status = unsafe {
            // SAFETY: The owner retains the FILE_OBJECT and exclusively borrows both records.
            // Without the update flag this checks the operation and publishes no active open.
            ffi::IoCheckLinkShareAccess(
                access.as_raw(),
                sharing.as_ulong(),
                file_object.as_ptr(),
                core::ptr::addr_of_mut!(self.native),
                link.as_native(),
                flags,
            )
        };
        if status < STATUS_SUCCESS {
            return Err(DriverError::ShareAccessConflict);
        }
        Ok(())
    }

    /// Admits one FILE_OBJECT only after both counter capacity and native sharing succeed.
    /// # Errors
    /// Returns capacity exhaustion or native sharing conflict without admitting the open.
    #[expect(
        unsafe_code,
        reason = "exclusive ownership spans native admission and infallible count publication"
    )]
    pub(super) fn open(
        &mut self,
        file_object: KernelFileObject,
        access: GrantedAccess,
        sharing: ShareAccess,
        mut link: DeleteSharing<'_>,
    ) -> DriverResult<NonZeroU32> {
        let next = self.next_handle_count()?;
        let flags = link.check_flags() | wdk_sys::IO_CHECK_SHARE_ACCESS_UPDATE_SHARE_ACCESS;
        let status = unsafe {
            // SAFETY: The live FILE_OBJECT is not yet admitted; this exclusive owner serializes
            // both records. All fallible local preparation precedes this external transition.
            ffi::IoCheckLinkShareAccess(
                access.as_raw(),
                sharing.as_ulong(),
                file_object.as_ptr(),
                core::ptr::addr_of_mut!(self.native),
                link.as_native(),
                flags,
            )
        };
        if status < STATUS_SUCCESS {
            return Err(DriverError::ShareAccessConflict);
        }
        self.record_successful_open(next);
        Ok(next)
    }

    /// Publishes the active share only after successful native admission.
    fn record_successful_open(&mut self, next: NonZeroU32) {
        self.active_handles = next.get();
    }

    /// Counts a modeled successful native admission without simulating the I/O Manager's check.
    /// # Errors
    /// Returns the same active-share capacity exhaustion as an ordinary admission.
    #[cfg(test)]
    pub(super) fn host_admit_share(&mut self) -> DriverResult<()> {
        let next = self.next_handle_count()?;
        self.record_successful_open(next);
        Ok(())
    }

    /// Retires the modeled active share below the unavailable native callback.
    #[cfg(test)]
    pub(super) fn host_retire_share(&mut self, release: HandleRelease) {
        let (active, releasing) = self.counts_after_cleanup(release);
        self.active_handles = active;
        self.releasing_handles = releasing;
    }

    /// Checks capacity before native admission can publish a share claim.
    /// # Errors
    /// Returns exhaustion before native or driver accounting changes.
    fn next_handle_count(&self) -> DriverResult<NonZeroU32> {
        self.active_handles
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(DriverError::InsufficientResources)
    }

    /// Records that one admitted handle's cleanup now owns its share removal.
    pub(super) fn begin_release(&mut self) {
        self.releasing_handles = self
            .releasing_handles
            .checked_add(1)
            .filter(|releasing| *releasing <= self.active_handles)
            .unwrap_or_else(|| {
                KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck()
            });
    }

    /// Consumes the unique cleanup/rollback obligation for one successfully admitted FILE_OBJECT.
    /// `link` selects the record that admitted it, following any later coalescence.
    #[expect(
        unsafe_code,
        reason = "the handle lifecycle grants one serialized native share removal"
    )]
    pub(super) fn cleanup(
        &mut self,
        file_object: KernelFileObject,
        release: HandleRelease,
        mut link: DeleteSharing<'_>,
    ) {
        let (active, releasing) = self.counts_after_cleanup(release);
        unsafe {
            // SAFETY: Successful admission established this exact FILE_OBJECT's native claim.
            // Its lifecycle transfers cleanup once, including metadata-only native no-op claims.
            // The slot retained since that admission selects the link record that counted it.
            ffi::IoRemoveLinkShareAccess(
                file_object.as_ptr(),
                core::ptr::addr_of_mut!(self.native),
                link.as_native(),
            );
        }
        self.active_handles = active;
        self.releasing_handles = releasing;
    }

    /// Computes both counts after one handle of the given release state is removed.
    fn counts_after_cleanup(&self, release: HandleRelease) -> (u32, u32) {
        let active = self.active_handles.checked_sub(1);
        let releasing = match release {
            HandleRelease::Retained => Some(self.releasing_handles),
            HandleRelease::Releasing => self.releasing_handles.checked_sub(1),
        };
        match (active, releasing) {
            (Some(active), Some(releasing)) if releasing <= active => (active, releasing),
            _ => KernelWideInconsistency::file_object_lifecycle_corruption().bugcheck(),
        }
    }

    /// Counts all admitted, uncleaned FILE_OBJECTs, including metadata-only opens.
    pub(super) const fn active_handle_count(&self) -> u32 {
        self.active_handles
    }

    /// Whether all admitted shares are counted in the supplied ready cohort with none releasing.
    pub(super) const fn all_ready_for_retained_unlink(&self, ready: u32) -> bool {
        self.active_handles == ready && self.releasing_handles == 0
    }

    /// Classifies the admitted handles for a namespace change that would orphan or move them,
    /// against the ledger's current release generation.
    pub(super) const fn occupancy(&self, releases: HandleReleaseGeneration) -> NodeHandleOccupancy {
        if self.active_handles == 0 {
            NodeHandleOccupancy::Vacant
        } else if self.releasing_handles != 0 {
            NodeHandleOccupancy::Releasing(releases)
        } else {
            NodeHandleOccupancy::Open
        }
    }
}

impl fmt::Debug for FileObjectShares {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileObjectShares")
            .field("active_handles", &self.active_handles)
            .finish_non_exhaustive()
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
    fn windows_allocation_obligation_waits_for_every_active_handle() {
        let mut state = FileControlBlockOpenState::new();
        assert!(!state.allocation_release_needed());
        state.allocation_reserved = true;
        for active in [2, 1] {
            state.shares.active_handles = active;
            assert!(!state.allocation_release_needed());
        }
        state.shares.active_handles = 0;
        assert!(state.allocation_release_needed());
        state.allocation_reserved = false;
        assert!(!state.allocation_release_needed());
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the single-threaded fixture sets the initial share count before insertion, then the ledger and writeback lease retain the FCB while cleanup clears that count"
    )]
    fn close_writeback_retains_active_streams_through_last_close() -> DriverResult<()> {
        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let mut ledger = FileControlBlockLedger::try_new()?;
        let fcb = ledger.staged_file_control_block(
            NonNull::dangling(),
            &volume_stream,
            StagedNodeStreamMetadata {
                node: NodeId::Directory(DirectoryNodeId::ROOT),
                generation: ext4_core::InodeGeneration::from_u32(0),
                sizes: StreamSizes::EMPTY,
            },
            OperationalTrace::host_test(),
        )?;
        let pointer = NonNull::from(fcb.as_ref().get_ref());
        unsafe {
            // SAFETY: No request or ledger entry observes this exclusively owned fixture yet.
            (*fcb.open_state.get()).shares.active_handles = 1;
        }
        ledger
            .tables_mut()
            .table
            .try_push_owned(fcb)
            .map_err(|failure| failure.into_parts().0)?;
        assert!(matches!(
            ledger.prepare_volume_lock_cache_drain(),
            Err(DriverError::AccessDenied)
        ));
        let mut streams = ledger.prepare_cache_writeback()?;
        assert_eq!(streams.len(), 1);
        let retained_fcb = unsafe {
            // SAFETY: The ledger and snapshot both retain this live FCB at its original address.
            pointer.as_ref()
        };
        unsafe {
            // SAFETY: This single-threaded fixture exclusively owns share state while emulating cleanup.
            (*retained_fcb.open_state.get()).shares.active_handles = 0;
        }
        ledger.close(pointer);
        assert!(!ledger.is_empty());
        let stream = streams
            .pop()
            .ok_or(DriverError::InternalInvariantViolation)?;
        stream.close_writeback()?;
        drop(stream);
        assert!(ledger.is_empty());
        Ok(())
    }

    /// Cleanup's release mark is what a namespace waiter observes on the inode until the share
    /// removal advances the volume's release generation.
    #[test]
    #[expect(
        unsafe_code,
        reason = "the fixture initializes two handles before insertion and uses the ledger-retained FCB to clear both counters during single-threaded cleanup"
    )]
    fn ledger_reports_releasing_handles_against_the_current_generation() -> DriverResult<()> {
        let volume_stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let mut ledger = FileControlBlockLedger::try_new()?;
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        assert_eq!(
            ledger.node_handle_occupancy(node),
            NodeHandleOccupancy::Vacant
        );
        let fcb = ledger.staged_file_control_block(
            NonNull::dangling(),
            &volume_stream,
            StagedNodeStreamMetadata {
                node,
                generation: ext4_core::InodeGeneration::from_u32(0),
                sizes: StreamSizes::EMPTY,
            },
            OperationalTrace::host_test(),
        )?;
        let pointer = NonNull::from(fcb.as_ref().get_ref());
        unsafe {
            // SAFETY: No request or ledger entry observes this exclusively owned fixture yet.
            (*fcb.open_state.get()).shares.active_handles = 2;
        }
        ledger
            .tables_mut()
            .table
            .try_push_owned(fcb)
            .map_err(|failure| failure.into_parts().0)?;
        assert_eq!(
            ledger.node_handle_occupancy(node),
            NodeHandleOccupancy::Open
        );
        ledger.begin_handle_release(pointer);
        let releases = ledger.handle_release_generation();
        assert_eq!(releases, HandleReleaseGeneration::INITIAL);
        assert_eq!(
            ledger.node_handle_occupancy(node),
            NodeHandleOccupancy::Releasing(releases)
        );
        let retained_fcb = unsafe {
            // SAFETY: The ledger retains this live FCB at its original address.
            pointer.as_ref()
        };
        unsafe {
            // SAFETY: This single-threaded fixture exclusively owns share state while emulating
            // both handles' cleanup, which the host cannot perform through the I/O Manager.
            let shares = &mut (*retained_fcb.open_state.get()).shares;
            shares.active_handles = 0;
            shares.releasing_handles = 0;
        }
        ledger.close(pointer);
        assert!(ledger.is_empty());
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the isolated ledger and FILE_OBJECT outlive the paging reservation"
    )]
    fn paging_setup_excludes_dismount_until_its_reservation_is_aborted() -> DriverResult<()> {
        let stream = VolumeStream::try_new_volume(
            StreamSizes::EMPTY,
            OperationalTrace::host_test(),
            crate::kernel::io_reliability::IoReliabilityOwner::try_new()?.observe()?,
        )?;
        let mut ledger = FileControlBlockLedger::try_new()?;
        let fcb = ledger.staged_file_control_block(
            NonNull::dangling(),
            &stream,
            StagedNodeStreamMetadata {
                node: NodeId::Directory(DirectoryNodeId::ROOT),
                generation: ext4_core::InodeGeneration::from_u32(0),
                sizes: StreamSizes::EMPTY,
            },
            OperationalTrace::host_test(),
        )?;
        let pointer = NonNull::from(fcb.as_ref().get_ref());
        ledger
            .tables_mut()
            .table
            .try_push_owned(fcb)
            .map_err(|failure| failure.into_parts().0)?;
        let mut file = FILE_OBJECT::default();
        // SAFETY: This local FILE_OBJECT outlives the sole reservation.
        let file = unsafe { KernelFileObject::from_raw(&raw mut file) }
            .ok_or(DriverError::InvalidParameter)?;
        assert_eq!(ledger.authorize_dismount(), Ok(()));
        let fcb = unsafe {
            // SAFETY: The isolated ledger retains this unpublished stream through reservation drop.
            pointer.as_ref()
        };
        let reservation = unsafe {
            // SAFETY: This fixture owns first-open setup and retains both the FCB and FILE_OBJECT.
            fcb.stream_context.reserve_paging_file(file, false)
        }?;
        assert_eq!(ledger.authorize_dismount(), Err(DriverError::DeviceBusy));
        drop(reservation);
        assert_eq!(ledger.authorize_dismount(), Ok(()));
        ledger.close(pointer);
        Ok(())
    }

    #[test]
    fn admission_capacity_counts_metadata_opens_before_native_publication() {
        let mut shares = FileObjectShares::new();
        assert_eq!(shares.next_handle_count(), Ok(NonZeroU32::MIN));
        shares.active_handles = u32::MAX - 1;
        assert_eq!(shares.native.OpenCount, 0);
        assert_eq!(
            shares.next_handle_count(),
            NonZeroU32::new(u32::MAX).ok_or(DriverError::InsufficientResources)
        );
        shares.active_handles = u32::MAX;
        assert_eq!(
            shares.next_handle_count(),
            Err(DriverError::InsufficientResources)
        );
        assert_eq!(shares.active_handle_count(), u32::MAX);
        assert_eq!(shares.native.OpenCount, 0);
    }
    #[test]
    fn file_control_block_starts_with_empty_share_access() {
        let state = FileControlBlockOpenState::new();
        assert_eq!(state.shares.native.OpenCount, 0);
        assert_eq!(state.shares.native.Readers, 0);
        assert_eq!(state.shares.native.Writers, 0);
        assert_eq!(state.shares.native.Deleters, 0);
        assert_eq!(state.shares.native.SharedRead, 0);
        assert_eq!(state.shares.native.SharedWrite, 0);
        assert_eq!(state.shares.native.SharedDelete, 0);
    }
    /// A releasing handle defers the namespace decision until its share claim is removed; only a
    /// handle whose cleanup has not begun denies it.
    #[test]
    fn releasing_handles_defer_namespace_decisions_until_share_removal() {
        let releases = HandleReleaseGeneration::INITIAL;
        let mut shares = FileObjectShares::new();
        assert_eq!(shares.occupancy(releases), NodeHandleOccupancy::Vacant);
        shares.active_handles = 2;
        assert_eq!(shares.occupancy(releases), NodeHandleOccupancy::Open);
        shares.begin_release();
        assert_eq!(
            shares.occupancy(releases),
            NodeHandleOccupancy::Releasing(releases)
        );
        let (active, releasing) = shares.counts_after_cleanup(HandleRelease::Releasing);
        assert_eq!((active, releasing), (1, 0));
        (shares.active_handles, shares.releasing_handles) = (active, releasing);
        assert_eq!(shares.occupancy(releases), NodeHandleOccupancy::Open);
        shares.begin_release();
        assert_eq!(
            shares.counts_after_cleanup(HandleRelease::Releasing),
            (0, 0)
        );
        shares.releasing_handles = 0;
        assert_eq!(shares.counts_after_cleanup(HandleRelease::Retained), (0, 0));
    }
}
