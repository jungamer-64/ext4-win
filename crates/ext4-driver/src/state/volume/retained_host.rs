//! Drives the mounted actor's exact retained publication with real ordinary ext4 bytes.
//!
//! The standard external-journal fixture exercises the orphan chain. Set
//! `EXT4WIN_RETAINED_HOST_IMAGE` to a fresh regular file formatted with the
//! `verify-retained-internal-interop` profile to exercise orphan-file slots.
//! All lower writes target RAM copies.
#![expect(
    clippy::missing_errors_doc,
    reason = "the test returns setup and actor failures directly to the Rust test harness"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "the test assertions report mismatched actor and filesystem observations"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertions report wrong filesystem state separately from propagated setup failures"
)]

use super::*;
use crate::irp::reactor::{Barrier, MountedHostActor};
use crate::namespace::{LinkChange, NameChange};
use crate::state::volume_runtime::host_mount_fixture::{Device, binding};
use alloc::boxed::Box;
use ext4_core::{
    ChildLookup, CleanCloseOperation, CleanCloseTransition, CommittedReadPass, DataWriteLease,
    DirectoryNodeId, EpochReadOperation, EpochReadPass, Error, Ext4Gid, Ext4Name, Ext4Owner,
    Ext4Permissions, Ext4Timestamp, Ext4Uid, FileNodeId, FileOffset, HomeBlockCompletion,
    JournalGoal, JournalWork, MutationResolution, MutationResolveOperation,
    MutationResolveTransition, NewFileMetadata, NodeId, ReadTransition, RetainedLinkIdentity,
    StorageEvent, StorageRequest, StorageRequestSequence, StorageRequestSequenceStep,
    WriteAdmission, WrittenMutation,
};

mod windows_security;

/// Counts one direct-volume open whose share claim is gone, and returns its detached contexts.
/// Native share admission needs the I/O Manager, so the fixture starts after Cleanup.
pub(crate) fn closed_volume_handle(
    access: &mut MountedVolumeAccess<'_>,
) -> DriverResult<ClosedHandle> {
    let handle = Box::try_new(OpenedVolumeHandle::new(RawVolumeAccess::MetadataOnly))
        .map_err(|_| DriverError::InsufficientResources)?;
    access.volume_control.volume_file_objects = 1;
    Ok(ClosedHandle::Volume {
        volume: access.file_object_owner(),
        handle: NonNull::from(Box::leak(handle)),
    })
}

/// Runs one committed actor pass with real lower completion boundaries.
fn read<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    mut query: impl FnMut(
        &mut EpochReadPass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
) -> DriverResult<R> {
    let mut operation = EpochReadOperation::new(access.mounted_profile());
    let mut event = StorageEvent::Admitted;
    let mut crypto = access.new_crypto_operation()?;
    loop {
        match access.with_metadata_cache(|cache, actor| {
            Ok::<_, DriverError>(operation.run(
                event,
                actor.committed_read(cache)?,
                &mut crypto,
                |pass| query(pass, actor),
            ))
        })? {
            ReadTransition::SubmitLower { request, suspended } => {
                if !matches!(request, StorageRequest::Read { .. }) {
                    return Err(DriverError::InternalInvariantViolation);
                }
                event = StorageEvent::StorageCompleted(disk.complete(request)?);
                operation = suspended;
            }
            ReadTransition::Complete(result) => return result.map_err(DriverError::from),
        }
    }
}

/// Resolves an ordinary operation with actor cache and resource versions, before any lower write.
fn resolve<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    ticket: u64,
    mut edit: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
) -> DriverResult<(ResolvedMutation, R)> {
    let now = Ext4Timestamp::from_seconds(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| DriverError::InternalInvariantViolation)?
            .as_secs()
            .try_into()
            .map_err(|_| DriverError::InternalInvariantViolation)?,
    );
    let epoch = access.acquire_epoch()?;
    let mut crypto = access.new_crypto_operation()?;
    let mut operation = MutationResolveOperation::new(access.mounted_profile());
    let mut event = StorageEvent::Admitted;
    loop {
        let mut ready = operation.accept(event)?;
        let mut output = None;
        let result = access.with_metadata_cache(|cache, actor| {
            let context = actor.mutation_context(cache.access(epoch.epoch()))?;
            let mut pass = ready.begin_pass(context, now, &mut crypto)?;
            let result = match edit(&mut pass, actor) {
                Ok(value) => {
                    output = Some(value);
                    actor.resolve_mutation(pass, ticket)
                }
                Err(error) => Err(error),
            };
            Ok::<_, DriverError>(result)
        })?;
        match ready.finish(result) {
            MutationResolveTransition::SubmitLower { request, suspended } => {
                if !matches!(request, StorageRequest::Read { .. }) {
                    return Err(DriverError::InternalInvariantViolation);
                }
                event = StorageEvent::StorageCompleted(disk.complete(request)?);
                operation = suspended;
            }
            MutationResolveTransition::Complete(result) => match result? {
                MutationResolution::Changed(resolved) => {
                    return Ok((
                        resolved,
                        output.ok_or(DriverError::InternalInvariantViolation)?,
                    ));
                }
                MutationResolution::Unchanged => {
                    return Err(DriverError::InternalInvariantViolation);
                }
            },
        }
    }
}

fn sequence<T>(disk: &mut Device, mut writes: StorageRequestSequence<T>) -> DriverResult<T> {
    loop {
        match writes.advance() {
            StorageRequestSequenceStep::Finished(ready) => return Ok(ready),
            StorageRequestSequenceStep::Submit { request, suspended } => {
                writes = suspended.complete(disk.complete(request)?)?;
            }
        }
    }
}

/// Completes one command and hands its result to the phase that issued it.
macro_rules! transfer {
    ($disk:expr, $phase:expr) => {{
        let (request, pending) = $phase.submit();
        pending.complete($disk.complete(request)?)?
    }};
}

/// Writes the ordered file data of a reserved mutation.
fn write_data(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    reserved: ReservedMutation,
    streams: &PreparedStreamPublication,
) -> DriverResult<(WrittenMutation, DataWriteLease)> {
    let WriteAdmission::Prepared {
        sequence: writes,
        lease,
    } = access.prepare_mutation_writes(reserved, streams)?
    else {
        return Err(DriverError::InternalInvariantViolation);
    };
    Ok((sequence(disk, writes)?, lease))
}

/// Performs the journal writer's steps until every accepted change is in its home blocks.
fn settle(access: &mut MountedVolumeAccess<'_>, disk: &mut Device) -> DriverResult<()> {
    loop {
        let goal = JournalGoal::Checkpointed(access.current_epoch_sequence());
        match access.advance_journal(goal)? {
            JournalWork::Reached => return Ok(()),
            JournalWork::Busy => return Err(DriverError::InternalInvariantViolation),
            JournalWork::Commit(payload) => {
                let record = transfer!(disk, sequence(disk, payload)?);
                let barrier = transfer!(disk, record);
                access.publish_commit(transfer!(disk, barrier))?;
            }
            JournalWork::Checkpoint(homes) => {
                let checkpoint = match transfer!(disk, sequence(disk, homes)?) {
                    HomeBlockCompletion::Checkpointed(checkpoint) => checkpoint,
                    HomeBlockCompletion::Retire(record) => {
                        let barrier = transfer!(disk, record);
                        transfer!(disk, barrier)
                    }
                };
                if access.publish_checkpoint(checkpoint)?.is_some() {
                    return Err(DriverError::InsufficientResources);
                }
            }
        }
    }
}

/// Runs the production receiver selection without any native cache-size worker.
fn streams_for(
    access: &MountedVolumeAccess<'_>,
    reserved: &ReservedMutation,
    retained: Option<RetainedLinkIdentity>,
) -> DriverResult<PreparedStreamPublication> {
    let updates = StreamMetadataUpdates::try_new(
        reserved.node_metadata_updates(),
        access.volume_geometry().cluster_size(),
        access.attribute_source(),
    )?;
    match access.prepare_stream_publication(
        updates,
        None,
        None,
        StreamSizeIntent::Projected,
        retained,
        || Ok(None),
    )? {
        StreamPublicationPreparation::Ready(streams) => Ok(streams),
        StreamPublicationPreparation::SizeChange {
            stream,
            mut plan,
            deletion,
        } => {
            // A host pass has no asynchronous passive worker. Complete the native gates
            // synchronously and require the same reservation to match on revalidation.
            let policy = crate::kernel::section::PurgeFailurePolicy::FilterRetry;
            plan.record_completion(stream.execute(policy)?)?;
            while let Some(stream) = plan.next() {
                plan.record_completion(stream.execute(policy)?)?;
            }
            let updates = StreamMetadataUpdates::try_new(
                reserved.node_metadata_updates(),
                access.volume_geometry().cluster_size(),
                access.attribute_source(),
            )?;
            let StreamPublicationPreparation::Ready(streams) = access.prepare_stream_publication(
                updates,
                plan.into_prepared()?,
                deletion,
                StreamSizeIntent::Projected,
                reserved.retained_origin(),
                || Ok(None),
            )?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            Ok(streams)
        }
    }
}

/// Drives the actual runtime and native projection ordering for ordinary and retained changes.
fn publish(
    access: &mut MountedVolumeAccess<'_>,
    (written, lease): (WrittenMutation, DataWriteLease),
    slot: EpochPublicationSlot,
    mut streams: PreparedStreamPublication,
    names: NameChange<'_>,
) -> DriverResult<()> {
    let MutationAcceptance::Accepted(projection) =
        access.accept_mutation(written, lease, slot, &mut streams, names)?
    else {
        return Err(DriverError::InternalInvariantViolation);
    };
    assert_eq!(projection, StreamProjectionOutcome::Complete);
    Ok(())
}

fn ordinary<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    edit: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
) -> DriverResult<R> {
    commit_edit(access, disk, edit, |_| NameChange::Invalidate)
}

/// Moves one ordinary edit to its home blocks and publishes the name effect of its output.
fn commit_edit<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    edit: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
    names: impl for<'output> FnOnce(&'output R) -> NameChange<'output>,
) -> DriverResult<R> {
    let output = accept_edit(access, disk, edit, names)?;
    assert!(!access.publication_is_idle());
    settle(access, disk)?;
    assert!(access.journal_settled());
    Ok(output)
}

/// Leaves an ordinary edit in the running transaction.
fn accept_edit<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    edit: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
    names: impl for<'output> FnOnce(&'output R) -> NameChange<'output>,
) -> DriverResult<R> {
    let (ticket, _activity) = access.admit_mutation()?;
    let (resolved, output) = resolve(access, disk, ticket, edit)?;
    let slot = access.reserve_epoch_publication()?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let streams = streams_for(access, &reserved, reserved.retained_origin())?;
    let written = write_data(access, disk, reserved, &streams)?;
    publish(access, written, slot, streams, names(&output))?;
    assert!(!access.journal_settled());
    Ok(output)
}

/// Accepts an empty file whose name ends in `number`.
fn accept_numbered(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    number: u32,
) -> DriverResult<()> {
    let name = Ext4Name::new(alloc::format!("numbered-{number}").as_bytes())?;
    accept_edit(
        access,
        disk,
        |pass, _actor| {
            let root = pass.directory(DirectoryNodeId::ROOT)?;
            let metadata = NewFileMetadata::new(
                Ext4Owner::new(Ext4Uid::from_u32(0), Ext4Gid::from_u32(0)),
                Ext4Permissions::new(0o644)?,
            );
            pass.create_file(root, &name, metadata).map(|_file| ())
        },
        |()| NameChange::Invalidate,
    )
}

/// Runs `test` on the mounted actor of a fresh fixture.
fn with_fixture(
    test: impl FnOnce(&MountedHostActor<'_>, &mut Device) -> DriverResult<()>,
) -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| test(&actor, &mut disk))
}

/// Lends a mounted actor whose running transaction freed the clusters of one file. The second
/// argument completes lower requests.
pub(crate) fn with_released_clusters(
    test: impl FnOnce(
        &MountedHostActor<'_>,
        &mut dyn FnMut(StorageRequest) -> ext4_core::Result<ext4_core::StorageCompletion>,
    ) -> DriverResult<()>,
) -> DriverResult<()> {
    with_fixture(|actor, disk| {
        let name = Ext4Name::new(b"released")?;
        actor.with_access(|access| {
            create(access, disk, &name, &[1; 4096])?;
            assert!(!access.has_pending_releases());
            accept_edit(
                access,
                disk,
                |pass, _actor| {
                    let root = pass.directory(DirectoryNodeId::ROOT)?;
                    pass.unlink_file(root, &name)
                },
                |()| NameChange::Invalidate,
            )?;
            assert!(access.has_pending_releases());
            Ok::<_, DriverError>(())
        })?;
        test(actor, &mut |request| disk.complete(request))
    })
}

/// Replaces the final link of a file that has no handle but whose stream is still resident, and
/// lends both files to `stage`. Data the cache accepted before the replacement must still be
/// written, and the inode is reclaimed once the stream is gone.
pub(crate) fn require_writeback_after_replacement(
    source_name: &Ext4Name,
    target_name: &Ext4Name,
    mut stage: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
        FileNodeId,
    ) -> DriverResult<Option<PreparedFileReplacement>>,
) -> DriverResult<()> {
    with_fixture(|actor, disk| {
        let accepted = [0x35; 512];
        let deferred = actor.with_access(|access| {
            create(access, disk, source_name, &[0x51; 512])?;
            let replaced = create(access, disk, target_name, &[0x13; 512])?;
            let node = NodeId::File(replaced);
            let opened = open_recipient(access, disk, node)?;
            assert_eq!(
                access.node_handle_occupancy(node),
                NodeHandleOccupancy::Vacant
            );
            if let Some(displaced) = accept_edit(
                access,
                disk,
                |pass, actor| stage(pass, actor, replaced).map_err(core_from_driver),
                |_| NameChange::Invalidate,
            )? {
                displaced.publish();
            }
            settle(access, disk)?;
            host_direct_overwrite(
                access,
                disk,
                &opened,
                FileOffset::ZERO,
                &accepted,
                HandleTimestampPolicy::AUTOMATIC,
            )?;
            assert_eq!(
                direct_actor_window(access, disk, &opened, FileOffset::ZERO, true)?.1,
                accepted
            );
            let deferred = opened.ledger.retain_regular_stream(opened.fcb, node)?;
            drop(opened);
            Ok::<_, DriverError>(deferred)
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.reclaim_ready(|request| disk.complete(request))?;
        actor.with_access(|access| {
            assert!(!access.volume.file_control_blocks.has_retained_owners());
            Ok(())
        })
    })
}

/// One flush covers every change accepted before it, whatever their number.
#[test]
fn a_flush_shares_one_commit_among_earlier_changes() -> DriverResult<()> {
    let flushes_after = |changes: u32| -> DriverResult<u32> {
        let mut flushes = 0;
        with_fixture(|actor, disk| {
            let goal = actor.with_access(|access| {
                for number in 0..changes {
                    accept_numbered(access, disk, number)?;
                }
                Ok::<_, DriverError>(JournalGoal::Committed(access.current_epoch_sequence()))
            })?;
            let barrier = Barrier::Journal(goal);
            flushes = actor
                .wait_for(barrier, |_request| false, |request| disk.complete(request))?
                .flushes;
            assert!(actor.with_access(|access| access.has_reached(goal)));
            Ok(())
        })?;
        Ok(flushes)
    };
    assert_eq!(flushes_after(20)?, flushes_after(1)?);
    Ok(())
}

/// A flush must not wait for the changes that arrive during it, or a busy volume never ends one.
#[test]
fn a_flush_ends_while_changes_continue() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        let goal = actor.with_access(|access| {
            accept_numbered(access, disk, 0)?;
            Ok::<_, DriverError>(JournalGoal::Committed(access.current_epoch_sequence()))
        })?;
        let mut number = 0;
        let _traffic = actor.wait_for(
            Barrier::Journal(goal),
            |_request| false,
            |request| {
                number += 1;
                actor
                    .with_access(|access| accept_numbered(access, disk, number))
                    .map_err(core_from_driver)?;
                disk.complete(request)
            },
        )?;
        assert!(number > 0);
        actor.with_access(|access| {
            assert!(access.has_reached(goal));
            assert!(!access.has_reached(JournalGoal::Committed(access.current_epoch_sequence())));
        });
        let _traffic = actor.wait_for(
            Barrier::CheckpointDrain,
            |_request| false,
            |request| disk.complete(request),
        )?;
        assert!(actor.with_access(|access| access.journal_settled()));
        Ok(())
    })
}

/// A change that was reported as successful is lost here, so the volume must say so to whoever
/// asks for durability and accept nothing that builds on it.
#[test]
fn a_failed_commit_fails_the_waiting_flush_and_later_changes() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        let goal = actor.with_access(|access| {
            accept_numbered(access, disk, 0)?;
            Ok::<_, DriverError>(JournalGoal::Committed(access.current_epoch_sequence()))
        })?;
        let waited = actor.wait_for(
            Barrier::Journal(goal),
            |request| matches!(request, StorageRequest::Flush { .. }),
            |request| disk.complete(request),
        );
        assert_eq!(waited, Err(DriverError::VolumeDismounted));
        actor.with_access(|access| {
            assert_eq!(
                access.admit_mutation().err(),
                Some(DriverError::VolumeDismounted)
            );
            // Another commit could hide the lost change from recovery.
            assert!(access.journal_settled());
            assert!(!access.has_reached(goal));
        });
        Ok(())
    })
}

fn create(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    payload: &[u8],
) -> DriverResult<FileNodeId> {
    ordinary(access, disk, |pass, _actor| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let metadata = NewFileMetadata::new(
            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
            Ext4Permissions::new(0o644)?,
        );
        let file = pass.create_file(root, name, metadata)?;
        pass.write_file_range(file, FileOffset::ZERO, payload)?;
        Ok(file.id())
    })
}

/// Closes the fixture's initial FCB reference even on a failed host assertion.
struct HostOpenedFcb<'mount> {
    ledger: &'mount FileControlBlockLedger,
    fcb: NonNull<FileControlBlock>,
    snapshot: CommittedNodeStreamMetadata,
}

impl HostOpenedFcb<'_> {
    #[expect(
        unsafe_code,
        reason = "this fixture's initial open reference retains the ledger-owned FCB until close"
    )]
    fn stream(&self) -> &FileControlBlock {
        // SAFETY: This initial FCB reference cannot be removed before this value is dropped.
        unsafe { self.fcb.as_ref() }
    }
}

impl Drop for HostOpenedFcb<'_> {
    fn drop(&mut self) {
        self.ledger.close(self.fcb);
    }
}

fn open_recipient<'mount>(
    access: &mut MountedVolumeAccess<'mount>,
    disk: &mut Device,
    node: NodeId,
) -> DriverResult<HostOpenedFcb<'mount>> {
    let (metadata, xattrs) = read(access, disk, |pass, _actor| {
        Ok((pass.load_node_metadata(node)?, pass.read_xattrs(node)?))
    })?;
    let epoch = access.acquire_epoch()?.epoch().sequence();
    let metadata = crate::metadata::WindowsNodeMetadata::from_ext4(
        metadata,
        &xattrs,
        access.attribute_source(),
    )?;
    let stream = super::super::file_control_block::NodeStreamMetadata::try_from_snapshot(
        metadata,
        access.volume_geometry().cluster_size(),
    )?;
    let stream = super::super::file_control_block::CommittedNodeStreamMetadata::new(stream, epoch);
    let ledger = &access.volume.file_control_blocks;
    let fcb = ledger.host_committed_recipient(access.volume, stream)?;
    Ok(HostOpenedFcb {
        ledger,
        fcb,
        snapshot: stream,
    })
}

/// Models the existing portable retained owner with no Windows metadata authorization.
fn plain_retention_attribute() -> ext4_core::Result<Option<ext4_core::RetainedWriteAttribute>> {
    Ok(None)
}

/// Declares the exact Windows archive metadata using the same persisted encoder as linked writes.
fn archive_retention_attribute() -> ext4_core::Result<Option<ext4_core::RetainedWriteAttribute>> {
    let mask = crate::metadata::WindowsAttributes::new(crate::metadata::WindowsAttributes::ARCHIVE)
        .map_err(core_from_driver)?;
    let overlay = crate::metadata::WindowsOverlay::new(mask);
    let name =
        crate::metadata::WindowsOverlay::attributes_xattr_name().map_err(core_from_driver)?;
    let value = overlay.to_xattr_value().map_err(core_from_driver)?;
    Ok(Some(ext4_core::RetainedWriteAttribute::new(name, value)?))
}

fn core_from_driver(error: DriverError) -> Error {
    match error {
        DriverError::Core(error) => error,
        DriverError::NotSupported => Error::UnsupportedInodeMutation,
        DriverError::InsufficientResources => Error::OutOfMemory,
        _ => Error::DeviceIo,
    }
}

/// Prepares an exact unlink up to its acceptance, which stays with the caller.
fn prepare_retention(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    ticket: u64,
    name: &Ext4Name,
    origin: &RetainedLinkIdentity,
    different_receiver: Option<RetainedLinkIdentity>,
    attribute: fn() -> ext4_core::Result<Option<ext4_core::RetainedWriteAttribute>>,
) -> DriverResult<((WrittenMutation, DataWriteLease), PreparedStreamPublication)> {
    let (resolved, ()) = resolve(access, disk, ticket, |pass, _actor| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.retain_final_link(root, name, origin, attribute()?)
    })?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let selected = different_receiver.or_else(|| reserved.retained_origin());
    let streams = streams_for(access, &reserved, selected)?;
    Ok((write_data(access, disk, reserved, &streams)?, streams))
}

fn require_close_blocked(access: &MountedVolumeAccess<'_>) -> DriverResult<()> {
    let close = Box::try_new(CleanCloseOperation::new(access.mounted_profile()))
        .map_err(|_| DriverError::InsufficientResources)?;
    assert!(matches!(
        access.start_clean_close(close, Ext4Timestamp::from_seconds(900)),
        CleanCloseTransition::Complete(Err(Error::ClusterReferenceConflict))
    ));
    Ok(())
}

/// Reads via the exact same driver backing and window methods as the actor's direct IRP lane.
fn direct_actor_window(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    opened: &HostOpenedFcb<'_>,
    offset: FileOffset,
    retained: bool,
) -> DriverResult<(usize, [u8; 512], usize)> {
    let stream = opened.stream();
    let mut suspensions = 0_usize;
    let (count, output) = read(access, disk, |pass, actor| {
        let mut output = [0; 512];
        let backing = actor
            .regular_file_backing(stream)
            .map_err(|_| Error::DeviceIo)?;
        assert_eq!(matches!(backing, RegularFileBacking::Retained(_)), retained);
        if retained {
            assert_eq!(
                actor.regular_file_backing(stream).err(),
                Some(DriverError::DeviceBusy)
            );
        }
        match backing.read_window(pass, offset, &mut output) {
            Ok(count) => Ok((count.as_usize(), output)),
            Err(Error::OperationSuspended) => {
                suspensions = suspensions
                    .checked_add(1)
                    .ok_or(Error::ArithmeticOverflow)?;
                Err(Error::OperationSuspended)
            }
            Err(error) => Err(error),
        }
    })?;
    Ok((count, output, suspensions))
}

/// Exercises short reads, EOF and same-name recreation while the original FCB remains live.
fn read_live_after_unlink(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    opened: &HostOpenedFcb<'_>,
    original: FileNodeId,
) -> DriverResult<FileNodeId> {
    let (short, bytes, suspensions) =
        direct_actor_window(access, disk, opened, FileOffset::ZERO, true)?;
    assert_eq!(short, 10);
    assert!(
        suspensions > 0,
        "the real lower read must return the loan before resuming"
    );
    assert_eq!(
        bytes.as_slice().get(..short),
        Some(b"old stream".as_slice())
    );
    let beyond = direct_actor_window(access, disk, opened, FileOffset::from_bytes(512), true)?.0;
    assert_eq!(
        crate::request::file_info::require_handle_read_progress(beyond),
        Err(DriverError::EndOfFile)
    );
    let replacement = create(access, disk, name, b"new stream")?;
    assert_ne!(original, replacement);
    let new_open = open_recipient(access, disk, NodeId::File(replacement))?;
    let (new_count, new_bytes, _) =
        direct_actor_window(access, disk, &new_open, FileOffset::ZERO, false)?;
    let (old_count, old_bytes, _) =
        direct_actor_window(access, disk, opened, FileOffset::ZERO, true)?;
    assert_eq!(new_count, 10);
    assert_eq!(old_count, 10);
    assert_eq!(
        new_bytes.as_slice().get(..new_count),
        Some(b"new stream".as_slice())
    );
    assert_eq!(
        old_bytes.as_slice().get(..old_count),
        Some(b"old stream".as_slice())
    );
    Ok(replacement)
}

/// Leaves the original FCB's protection armed until its real deferred-release transition.
fn exact_actor_handoff(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    other_name: &Ext4Name,
    original: FileNodeId,
    other_file: FileNodeId,
    volume_object: KernelFileObject,
) -> DriverResult<(StreamCacheLease, FileNodeId, CommittedNodeStreamMetadata)> {
    let original_origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
    })?;
    let other_origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, other_name)
    })?;
    let opened = open_recipient(access, disk, NodeId::File(original))?;
    let unrelated = open_recipient(access, disk, NodeId::File(other_file))?;
    let ledger = opened.ledger;
    let former = access.acquire_epoch()?;
    let (ticket, activity) = access.admit_mutation()?;
    assert_eq!(
        prepare_retention(
            access,
            disk,
            ticket,
            name,
            &original_origin,
            Some(other_origin),
            plain_retention_attribute,
        )
        .err(),
        Some(Error::StaleReadContext.into()),
    );
    assert!(access.is_current_epoch(&former));
    assert!(!ledger.has_retained_owners());
    drop(activity);
    assert!(access.publication_is_idle());

    let other_origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, other_name)
    })?;
    let (close_ticket, close_activity) = access.admit_mutation()?;
    let close_target = VolumeCloseTarget::Dismount(volume_object);
    let close = access.prepare_volume_close(close_target)?;
    // An already-admitted mutation may stage while writeback is reversible, but it
    // cannot reserve a new retained recipient or begin lower effects.
    assert_eq!(
        prepare_retention(
            access,
            disk,
            close_ticket,
            name,
            &original_origin,
            None,
            plain_retention_attribute
        )
        .err(),
        Some(DriverError::DeviceBusy),
    );
    assert!(access.is_current_epoch(&former));
    assert!(!ledger.has_retained_owners());
    drop(close_activity);
    assert!(access.session_work_drained());
    drop(access.prepare_close_writeback(&close)?);
    assert!(access.abort_or_seal_close(close).is_none());
    assert_eq!(access.volume_control.state, MountedVolumeState::Mounted);

    let (ticket, _activity) = access.admit_mutation()?;
    let slot = access.reserve_epoch_publication()?;
    let other_slot = ledger.reserve_retained_recipient(other_origin)?;
    let (prepared, streams) = prepare_retention(
        access,
        disk,
        ticket,
        name,
        &original_origin,
        None,
        plain_retention_attribute,
    )?;
    drop(other_slot);
    drop(unrelated);
    let duplicate = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
    })?;
    assert_eq!(
        ledger.reserve_retained_recipient(duplicate).err(),
        Some(DriverError::DeviceBusy)
    );
    assert!(ledger.take_ready_retained().is_none());
    let deferred = ledger.retain_regular_stream(opened.fcb, NodeId::File(original))?;
    assert!(access.is_current_epoch(&former));
    publish(access, prepared, slot, streams, NameChange::Invalidate)?;
    assert!(!access.is_current_epoch(&former));
    assert!(matches!(
        read(access, disk, |pass, _actor| pass
            .lookup_child(DirectoryNodeId::ROOT, name))?,
        ChildLookup::NotFound
    ));
    // The retained FCB still owns Close/deferred lifetime, but can no longer admit new opens.
    assert_eq!(
        ledger.reserve_retained_recipient(original_origin).err(),
        Some(DriverError::FileClosed),
    );
    assert!(ledger.take_ready_retained().is_none());
    require_close_blocked(access)?;
    assert_eq!(
        ledger
            .host_committed_recipient(access.volume, opened.snapshot)
            .err(),
        Some(DriverError::FileClosed),
    );

    settle(access, disk)?;
    let replacement = read_live_after_unlink(access, disk, name, &opened, original)?;
    let stale = opened.snapshot;
    drop(opened);
    let (permit, mut streams) = access
        .prepare_retained_dismount(volume_object)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(
        access.prepare_retained_dismount(volume_object).err(),
        Some(DriverError::DeviceBusy)
    );
    assert_eq!(streams.len(), 1);
    streams
        .pop()
        .ok_or(DriverError::InternalInvariantViolation)?
        .close_unused_retained_sections()?;
    assert!(!access.retained_dismount_drained()?);
    let native = permit.try_acquire()?;
    assert_eq!(native.get().native_result(), None);
    drop(permit); // Cleanup may complete the issuing FSCTL before native completion.
    assert_eq!(
        access.prepare_retained_dismount(volume_object).err(),
        Some(DriverError::DeviceBusy)
    );
    native.get().complete_native(Ok(()));
    assert_eq!(native.get().native_result(), Some(Ok(())));
    assert!(!access.retained_dismount_drained()?);
    drop(native);
    assert!(access.prepare_retained_dismount(volume_object)?.is_some());
    assert!(!ledger.is_empty());
    assert!(ledger.take_ready_retained().is_none());
    Ok((deferred, replacement, stale))
}

/// Retains a second ordinary file before the actor observes either Ready signal.
fn retain_second_owner(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    file: FileNodeId,
) -> DriverResult<StreamCacheLease> {
    let opened = open_recipient(access, disk, NodeId::File(file))?;
    let origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
    })?;
    let (ticket, _activity) = access.admit_mutation()?;
    let slot = access.reserve_epoch_publication()?;
    let (prepared, streams) = prepare_retention(
        access,
        disk,
        ticket,
        name,
        &origin,
        None,
        plain_retention_attribute,
    )?;
    let deferred = opened
        .ledger
        .retain_regular_stream(opened.fcb, NodeId::File(file))?;
    publish(access, prepared, slot, streams, NameChange::Invalidate)?;
    settle(access, disk)?;
    drop(opened);
    Ok(deferred)
}

#[test]
#[expect(
    unsafe_code,
    reason = "the close intent's host FILE_OBJECT outlives every access to the mounted actor"
)]
fn retained_owner_moves_through_mounted_actor() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mut volume_file = wdk_sys::FILE_OBJECT::default();
    // SAFETY: The stack-local test FILE_OBJECT outlives the mounted binding and close intent.
    let volume_object = unsafe { KernelFileObject::from_raw(&raw mut volume_file) }
        .ok_or(DriverError::InvalidParameter)?;
    let mounted = binding(&mut disk, &mut native)?;
    let name = Ext4Name::new(b"driver-retained")?;
    let other = Ext4Name::new(b"driver-other")?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        let (before, deferred, replacement, stale) = actor.with_access(|access| {
            let original = create(access, &mut disk, &name, b"old stream")?;
            let other_file = create(access, &mut disk, &other, b"other file")?;
            let before = access
                .acquire_epoch()?
                .epoch()
                .geometry()
                .free_cluster_count();
            let (deferred, replacement, stale) = exact_actor_handoff(
                access,
                &mut disk,
                &name,
                &other,
                original,
                other_file,
                volume_object,
            )?;
            let second = retain_second_owner(access, &mut disk, &other, other_file)?;
            Ok::<_, DriverError>((before, (deferred, second), replacement, stale))
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.with_access(|access| {
            let ledger = &access.volume.file_control_blocks;
            assert!(ledger.retained_reclaim_ready());
            assert!(
                access
                    .prepare_retained_dismount(volume_object)?
                    .is_some_and(|(_, streams)| streams.is_empty())
            );
            assert!(!access.retained_dismount_drained()?);
            assert!(!ledger.is_empty());
            assert!(access.prepare_cache_writeback()?.is_empty());
            assert_eq!(
                ledger.host_committed_recipient(access.volume, stale).err(),
                Some(DriverError::FileClosed),
            );
            assert_eq!(
                access
                    .prepare_volume_close(VolumeCloseTarget::Dismount(volume_object))
                    .err(),
                Some(DriverError::DeviceBusy),
            );
            require_close_blocked(access)
        })?;
        // The mounted actor—not the harness—takes Ready, retires the inode and checkpoints.
        actor.reclaim_ready(|request| disk.complete(request))?;
        actor.with_access(|access| {
            assert!(access.retained_dismount_drained()?);
            assert!(access.prepare_retained_dismount(volume_object)?.is_none());
            assert!(!access.volume.file_control_blocks.has_retained_owners());
            assert!(access.publication_is_idle());
            assert_eq!(
                access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count()
                    .as_u64(),
                before
                    .as_u64()
                    .checked_add(1)
                    .ok_or(DriverError::InternalInvariantViolation)?
            );
            let bytes = read(access, &mut disk, |pass, _actor| {
                let ChildLookup::Found(child) = pass.lookup_child(DirectoryNodeId::ROOT, &name)?
                else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                if *child.node() != NodeId::File(replacement)
                    || !matches!(
                        pass.lookup_child(DirectoryNodeId::ROOT, &other)?,
                        ChildLookup::NotFound
                    )
                {
                    return Err(Error::StaleReadContext);
                }
                let mut data = [0; 10];
                let count = pass.read_file(replacement, FileOffset::ZERO, &mut data)?;
                Ok((count.as_usize(), data))
            })?;
            assert_eq!(bytes, (10, *b"new stream"));
            let close = disk.close(access.mounted_profile(), access.runtime.coordinator())?;
            access.runtime.request_mmp_close(close)?;
            assert!(access.runtime.mmp_close_ready()?);
            assert!(access.runtime.finish_mmp_close()?.is_none());
            Ok(())
        })
    })
}

/// Routes a sector-aligned synthetic request through the production backing and write stage.
/// The host supplies captured bytes and a typed CCB policy, not a native IRP or user pointer.
fn host_direct_overwrite(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    opened: &HostOpenedFcb<'_>,
    offset: FileOffset,
    data: &[u8; 512],
    policy: HandleTimestampPolicy,
) -> DriverResult<()> {
    let mode = DataTransferMode::Direct(NoIntermediateTransfer::from_device(
        access.storage_route().filesystem_control_device(),
    )?);
    mode.validate_range(offset.bytes(), data.len())?;
    ordinary(access, disk, |pass, actor| {
        let RegularFileBacking::Retained(loan) = actor
            .regular_file_backing(opened.stream())
            .map_err(core_from_driver)?
        else {
            return Err(Error::StaleReadContext);
        };
        crate::request::file_info::stage_retained_overwrite(pass, &loan, offset, data, policy)
            .map_err(core_from_driver)
    })
}

#[test]
fn retained_direct_overwrite_uses_the_windows_archive_profile() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    let name = Ext4Name::new(b"driver-retained-write")?;
    let unrelated = ext4_core::XattrName::new(ext4_core::XattrNamespace::User, b"fixture.example")?;
    let old = [0x13; 512];
    let first = [0x29; 512];
    let second = [0x35; 512];
    let replacement_data = [0x51; 512];
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        let (deferred, replacement, expected_free) = actor.with_access(|access| {
            let original = create(access, &mut disk, &name, &old)?;
            let after_create = access
                .acquire_epoch()?
                .epoch()
                .geometry()
                .free_cluster_count();
            ordinary(access, &mut disk, |pass, _actor| {
                let node = pass.node(NodeId::File(original))?;
                pass.set_xattr(
                    node,
                    ext4_core::XattrName::new(unrelated.namespace(), unrelated.local())?,
                    ext4_core::XattrValue::new(b"ordinary unrelated user attribute")?,
                )
            })?;
            let origin = read(access, &mut disk, |pass, _actor| {
                pass.open_retained_link_identity(DirectoryNodeId::ROOT, &name)
            })?;
            let opened = open_recipient(access, &mut disk, NodeId::File(original))?;
            let (ticket, activity) = access.admit_mutation()?;
            let slot = access.reserve_epoch_publication()?;
            let (prepared, streams) = prepare_retention(
                access,
                &mut disk,
                ticket,
                &name,
                &origin,
                None,
                archive_retention_attribute,
            )?;
            publish(access, prepared, slot, streams, NameChange::Invalidate)?;
            settle(access, &mut disk)?;
            drop(activity);
            let replacement = create(access, &mut disk, &name, &replacement_data)?;
            assert_ne!(replacement, original);

            let before = access.acquire_epoch()?;
            assert_eq!(
                host_direct_overwrite(
                    access,
                    &mut disk,
                    &opened,
                    FileOffset::from_bytes(u64::MAX - 511),
                    &first,
                    HandleTimestampPolicy::AUTOMATIC
                ),
                Err(Error::ArithmeticOverflow.into()),
            );
            assert!(access.is_current_epoch(&before));
            assert_eq!(
                direct_actor_window(access, &mut disk, &opened, FileOffset::ZERO, true)?.1,
                old
            );
            host_direct_overwrite(
                access,
                &mut disk,
                &opened,
                FileOffset::ZERO,
                &first,
                HandleTimestampPolicy {
                    modified: AutomaticTimeUpdate::Suppressed,
                    ..HandleTimestampPolicy::AUTOMATIC
                },
            )?;
            assert_eq!(
                direct_actor_window(access, &mut disk, &opened, FileOffset::ZERO, true)?.1,
                first
            );
            host_direct_overwrite(
                access,
                &mut disk,
                &opened,
                FileOffset::ZERO,
                &second,
                HandleTimestampPolicy {
                    changed: AutomaticTimeUpdate::Suppressed,
                    ..HandleTimestampPolicy::AUTOMATIC
                },
            )?;
            assert_eq!(
                direct_actor_window(access, &mut disk, &opened, FileOffset::ZERO, true)?.1,
                second
            );
            read(access, &mut disk, |pass, actor| {
                let RegularFileBacking::Retained(loan) = actor
                    .regular_file_backing(opened.stream())
                    .map_err(core_from_driver)?
                else {
                    return Err(Error::StaleReadContext);
                };
                let observed = pass.observe_retained(loan.owner())?;
                let (metadata, attrs) = observed.parts();
                assert_eq!(metadata.node(), NodeId::File(original));
                assert_eq!(metadata.links_count(), ext4_core::Ext4LinkCount::Unlinked);
                assert_eq!(metadata.size().bytes(), 512);
                assert_eq!(observed.access()?.security(), metadata.security());
                assert!(
                    pass.retained_data_allocation(loan.owner(), FileOffset::ZERO)?
                        .is_some_and(|run| run.physical().is_some())
                );
                assert_eq!(
                    attrs.get(&unrelated).ok_or(Error::DeviceIo)?.bytes(),
                    b"ordinary unrelated user attribute"
                );
                let archive = crate::metadata::WindowsOverlay::attributes_xattr_name()
                    .map_err(core_from_driver)?;
                assert_eq!(
                    crate::metadata::WindowsOverlay::parse(
                        attrs.get(&archive).ok_or(Error::DeviceIo)?
                    )
                    .map_err(core_from_driver)?
                    .attributes()
                    .bits(),
                    crate::metadata::WindowsAttributes::ARCHIVE
                );
                Ok(())
            })?;
            host_direct_overwrite(
                access,
                &mut disk,
                &opened,
                FileOffset::from_bytes(8192),
                &first,
                HandleTimestampPolicy::AUTOMATIC,
            )?;
            assert_eq!(
                direct_actor_window(
                    access,
                    &mut disk,
                    &opened,
                    FileOffset::from_bytes(8192),
                    true
                )?
                .1,
                first
            );
            let deferred = opened
                .ledger
                .retain_regular_stream(opened.fcb, NodeId::File(original))?;
            drop(opened);
            Ok::<_, DriverError>((deferred, replacement, after_create))
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.reclaim_ready(|request| disk.complete(request))?;
        actor.with_access(|access| {
            assert_eq!(
                access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count(),
                expected_free
            );
            let (bytes, replacement_attrs) = read(access, &mut disk, |pass, _actor| {
                let mut bytes = [0; 512];
                let count = pass.read_file(replacement, FileOffset::ZERO, &mut bytes)?;
                if count.as_usize() != bytes.len() {
                    return Err(Error::DeviceIo);
                }
                Ok((bytes, pass.read_xattrs(NodeId::File(replacement))?))
            })?;
            assert_eq!(bytes, replacement_data);
            assert!(replacement_attrs.is_empty());
            assert!(!access.volume.file_control_blocks.has_retained_owners());
            let close = disk.close(access.mounted_profile(), access.runtime.coordinator())?;
            access.runtime.request_mmp_close(close)?;
            assert!(access.runtime.mmp_close_ready()?);
            assert!(access.runtime.finish_mmp_close()?.is_none());
            Ok(())
        })
    })
}

/// The exact link selector used by Cleanup, below the native share and oplock boundary.
#[expect(
    unsafe_code,
    reason = "the real host-open reference pins the exact claimed FCB"
)]
fn claim_retained_host_unlink(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    opened: &HostOpenedFcb<'_>,
    objects: [KernelFileObject; 4],
) -> DriverResult<super::super::opened_location::OpenedLocationLease> {
    let [issuer, unrelated, survivor, cached_object] = objects;
    let named = || OpenedLocation::try_directory_entry(DirectoryNodeId::ROOT, name);
    let a = opened.ledger.host_acquire_link(opened.fcb, &named()?)?;
    let b = opened.ledger.host_acquire_link(opened.fcb, &named()?)?;
    let c = opened.ledger.host_acquire_link(opened.fcb, &named()?)?;
    let arm_with = |access: &mut MountedVolumeAccess<'_>,
                    disk: &mut Device,
                    exclusion: &OplockMutationLease| {
        let origin = read(access, disk, |pass, _actor| {
            pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
        })?;
        let pending = super::super::PendingFileDeletion::try_from_retained_disposition(
            &a.location(),
            issuer,
            origin,
            crate::state::DeleteReadonlyPolicy::Enforce,
        )?;
        access.arm_retained_delete(opened.fcb, pending, exclusion)
    };
    let arm = |access: &mut MountedVolumeAccess<'_>, disk: &mut Device| {
        // Model the grant barrier retained by a handle SET_INFORMATION after FsRtl has
        // completed its stream check. Publishing a disposition does not request a new grant.
        let (exclusion, checked_stream) =
            access.acquire_node_oplock_mutation(opened.stream().node())?;
        drop(checked_stream);
        assert!(!access.oplock_grant_available(opened.fcb));
        arm_with(access, disk, &exclusion)
    };
    let ledger = opened.ledger;
    let fcb = opened.fcb;
    for _ in 0..2 {
        ledger.host_admit_share(fcb)?;
        opened
            .stream()
            .publish_share_attachment(RetainedShareClass::Stream);
    }

    let (parent_barrier, parent_stream) =
        access.acquire_node_oplock_mutation(NodeId::Directory(DirectoryNodeId::ROOT))?;
    drop(parent_stream);
    assert_eq!(
        arm_with(access, disk, &parent_barrier),
        Err(DriverError::InternalInvariantViolation)
    );
    assert!(!a.delete_pending());
    drop(parent_barrier);

    // A third share has passed native admission but not published its CCB. It cannot disappear
    // from the cohort just because only A and B have fully attached contexts.
    ledger.host_admit_share(fcb)?;
    assert_eq!(arm(access, disk), Err(DriverError::NotSupported));
    assert!(!a.delete_pending());
    ledger.host_rollback_share(fcb);

    // A special-use CCB cannot participate in ordinary stream routing.
    ledger.host_admit_share(fcb)?;
    opened
        .stream()
        .publish_share_attachment(RetainedShareClass::LinkedOnly);
    assert_eq!(arm(access, disk), Err(DriverError::NotSupported));
    assert!(!a.delete_pending());
    let cached = opened.ledger.host_acquire_link(opened.fcb, &named()?)?;
    assert_eq!(
        ledger.host_cleanup_link(fcb, &cached, cached_object, RetainedShareClass::LinkedOnly),
        super::super::FileCleanupDisposition::Retained
    );
    drop(cached);

    // A deferred stream pin extends ownership beyond the issuing cleanup.
    let (worker_barrier, worker) = access.acquire_node_oplock_mutation(opened.stream().node())?;
    drop(worker_barrier);
    arm(access, disk)?;
    ledger.clear_delete_pending(opened.fcb, &a, issuer, crate::irp::CreateDeletion::Retain);
    drop(worker);

    ledger.host_admit_share(fcb)?;
    opened
        .stream()
        .publish_share_attachment(RetainedShareClass::Stream);
    let (atomic_create, checked_stream) =
        access.acquire_node_oplock_mutation(opened.stream().node())?;
    drop(checked_stream);
    assert!(atomic_create.permits_atomic_grant());
    arm(access, disk)?;
    let sibling =
        OpenedLocation::try_directory_entry(DirectoryNodeId::ROOT, &Ext4Name::new(b"sibling")?)?;
    assert_eq!(
        access.ensure_location_openable(opened.stream().node(), &named()?),
        Err(DriverError::DeletePending)
    );
    access.ensure_location_openable(opened.stream().node(), &sibling)?;
    ledger.host_admit_share(fcb)?;
    ledger.host_rollback_share(fcb);
    assert!(!ledger.oplock_grant_available(fcb));
    assert!(!atomic_create.permits_atomic_grant());
    // An independent object's cancellation leaves the initiating mark intact.
    assert_eq!(
        c.require_disposition_authority(unrelated),
        Err(DriverError::DeletePending)
    );
    ledger.clear_delete_pending(
        opened.fcb,
        &c,
        unrelated,
        crate::irp::CreateDeletion::Retain,
    );
    assert!(a.delete_pending());
    // The issuing object can cancel before Cleanup; no namespace removal has occurred.
    a.require_disposition_authority(issuer)?;
    ledger.clear_delete_pending(opened.fcb, &a, issuer, crate::irp::CreateDeletion::Retain);
    assert!(!a.delete_pending());
    // Cancelling before Cleanup reopens the unchanged ordinary share and oplock gates.
    assert!(atomic_create.permits_atomic_grant());
    drop(atomic_create);
    assert!(ledger.oplock_grant_available(fcb));
    ledger.host_admit_share(fcb)?;
    ledger.host_rollback_share(fcb);
    arm(access, disk)?;
    assert_eq!(
        opened.ledger.host_acquire_link(opened.fcb, &named()?).err(),
        Some(DriverError::DeletePending)
    );
    assert_eq!(
        ledger.host_cleanup_link(opened.fcb, &c, unrelated, RetainedShareClass::Stream),
        super::super::FileCleanupDisposition::Retained
    );
    assert_eq!(
        access.claim_file_delete(opened.fcb),
        super::super::FileCleanupDisposition::Retained
    );
    assert!(matches!(
        read(access, disk, |pass, _actor| pass
            .lookup_child(DirectoryNodeId::ROOT, name))?,
        ChildLookup::Found(_)
    ));
    assert_ne!(issuer, survivor);

    // An alias of the same FILE_OBJECT is the same issuer. The I/O Manager delivers only one
    // Cleanup after its last duplicate handle; this fixture models that event, not DuplicateHandle.
    let last_issuing_object = issuer;
    let super::super::FileCleanupDisposition::Delete(target) = ledger.host_cleanup_link(
        opened.fcb,
        &a,
        last_issuing_object,
        RetainedShareClass::Stream,
    ) else {
        return Err(DriverError::CannotDelete);
    };
    assert_eq!(
        ledger.host_admit_share(fcb),
        Err(DriverError::DeletePending)
    );
    // Both ordinary Set actions check this same authority, including a resumed delete preflight.
    assert_eq!(
        b.require_disposition_authority(survivor),
        Err(DriverError::DeletePending)
    );
    ledger.clear_delete_pending(opened.fcb, &b, survivor, crate::irp::CreateDeletion::Retain);
    let ordinary_pending = super::super::PendingFileDeletion::try_from_disposition(&b.location())?;
    access.set_file_delete_pending(opened.fcb, ordinary_pending);
    assert!(b.delete_pending());
    // SAFETY: This is the exact Removing target from the modeled Cleanup; opened pins its FCB
    // until the caller has checkpointed the mutation, tested survivor I/O, and released it.
    let mut cleanup = unsafe {
        crate::request::file_info::PendingCleanupDeletion::from_claim(
            opened.fcb,
            opened.stream().node(),
            target,
        )
    };
    assert!(cleanup.retains_stream());
    cleanup.capture_ready(access)?;
    let (ticket, _activity) = access.admit_mutation()?;
    let (resolved, notification) = resolve(access, disk, ticket, |pass, actor| {
        crate::request::file_info::stage_cleanup_deletion(&mut cleanup, actor, pass)
            .map_err(core_from_driver)?
            .ok_or(Error::StaleReadContext)
    })?;
    let slot = access.reserve_epoch_publication()?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let node = opened.stream().node();
    let retained = reserved.retained_origin();
    assert!(retained.as_ref().is_some_and(|origin| {
        origin.matches_allocation(node, opened.stream().allocation_generation())
    }));
    let streams = streams_for(access, &reserved, retained)?;
    cleanup.require_retained_profile(access)?;
    let written = write_data(access, disk, reserved, &streams)?;
    publish(access, written, slot, streams, NameChange::Invalidate)?;
    // The production actor gives up rollback in the same step that accepts the removal.
    cleanup.retain_accepted_removal();
    let _completion = notification.publish(access);
    assert!(matches!(
        read(access, disk, |pass, _actor| pass
            .lookup_child(DirectoryNodeId::ROOT, name))?,
        ChildLookup::NotFound
    ));
    assert_eq!(
        access.claim_file_delete(opened.fcb),
        super::super::FileCleanupDisposition::Retained
    );
    assert_eq!(
        b.require_disposition_authority(survivor),
        Err(DriverError::DeletePending)
    );
    ledger.clear_delete_pending(opened.fcb, &b, survivor, crate::irp::CreateDeletion::Retain);
    assert!(b.delete_pending());
    settle(access, disk)?;
    Ok(b)
}

#[test]
#[expect(
    unsafe_code,
    reason = "each live test FILE_OBJECT has a stable stack address"
)]
fn retained_cleanup_redeems_only_the_issuing_file_object() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mut a = wdk_sys::FILE_OBJECT::default();
    let mut b = wdk_sys::FILE_OBJECT::default();
    let mut c = wdk_sys::FILE_OBJECT::default();
    let mut d = wdk_sys::FILE_OBJECT::default();
    // SAFETY: The initiating stack object stays live until actor teardown.
    let a =
        unsafe { KernelFileObject::from_raw(&raw mut a) }.ok_or(DriverError::InvalidParameter)?;
    // SAFETY: The survivor's distinct stack object stays live until actor teardown.
    let b =
        unsafe { KernelFileObject::from_raw(&raw mut b) }.ok_or(DriverError::InvalidParameter)?;
    // SAFETY: The independently cleaned stack object stays live until actor teardown.
    let c =
        unsafe { KernelFileObject::from_raw(&raw mut c) }.ok_or(DriverError::InvalidParameter)?;
    // SAFETY: The separate cached stack object stays live until actor teardown.
    let d =
        unsafe { KernelFileObject::from_raw(&raw mut d) }.ok_or(DriverError::InvalidParameter)?;
    let mounted = binding(&mut disk, &mut native)?;
    let name = Ext4Name::new(b"driver-retained-cleanup")?;
    let old = [0x13; 512];
    let updated = [0x29; 512];
    let new = [0x51; 512];
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        let (deferred, free_after_one_file, replacement) = actor.with_access(|access| {
            let original = create(access, &mut disk, &name, &old)?;
            let free = access
                .acquire_epoch()?
                .epoch()
                .geometry()
                .free_cluster_count();
            let opened = open_recipient(access, &mut disk, NodeId::File(original))?;
            let survivor =
                claim_retained_host_unlink(access, &mut disk, &name, &opened, [a, c, b, d])?;
            // The old stream is still usable; its independent uncleaned share forbids a drain.
            assert_eq!(
                access.prepare_retained_dismount(c).err(),
                Some(DriverError::DeviceBusy)
            );
            let replacement = create(access, &mut disk, &name, &new)?;
            assert_ne!(replacement, original);
            let (count, data, _) =
                direct_actor_window(access, &mut disk, &opened, FileOffset::ZERO, true)?;
            assert_eq!(count, old.len());
            assert_eq!(data.as_slice(), old);
            host_direct_overwrite(
                access,
                &mut disk,
                &opened,
                FileOffset::ZERO,
                &updated,
                HandleTimestampPolicy::AUTOMATIC,
            )?;
            let (count, data, _) =
                direct_actor_window(access, &mut disk, &opened, FileOffset::ZERO, true)?;
            assert_eq!(count, updated.len());
            assert_eq!(data.as_slice(), updated);
            assert_eq!(
                opened.ledger.host_cleanup_link(
                    opened.fcb,
                    &survivor,
                    b,
                    RetainedShareClass::Stream
                ),
                super::super::FileCleanupDisposition::Retained
            );
            drop(survivor);
            let linked = open_recipient(access, &mut disk, NodeId::File(replacement))?;
            linked.ledger.host_admit_share(linked.fcb)?;
            let (_permit, streams) = access
                .prepare_retained_dismount(c)?
                .ok_or(DriverError::InternalInvariantViolation)?;
            assert_eq!(streams.len(), 1);
            assert_eq!(
                streams
                    .as_slice()
                    .first()
                    .map(|lease| lease.stream().node()),
                Some(NodeId::File(original))
            );
            drop(streams);
            linked.ledger.host_rollback_share(linked.fcb);
            drop(linked);
            let deferred = opened
                .ledger
                .retain_regular_stream(opened.fcb, NodeId::File(original))?;
            drop(opened);
            assert!(!access.volume.file_control_blocks.retained_reclaim_ready());
            Ok::<_, DriverError>((deferred, free, replacement))
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.reclaim_ready(|request| disk.complete(request))?;
        actor.with_access(|access| {
            assert!(!access.volume.file_control_blocks.has_retained_owners());
            assert_eq!(
                access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count(),
                free_after_one_file
            );
            read(access, &mut disk, |pass, _actor| {
                let ChildLookup::Found(child) = pass.lookup_child(DirectoryNodeId::ROOT, &name)?
                else {
                    return Err(Error::DirectoryEntryNotFound);
                };
                assert_eq!(*child.node(), NodeId::File(replacement));
                let mut data = [0; 512];
                assert_eq!(
                    pass.read_file(replacement, FileOffset::ZERO, &mut data)?
                        .as_usize(),
                    new.len()
                );
                assert_eq!(data, new);
                Ok(())
            })?;
            let close = disk.close(access.mounted_profile(), access.runtime.coordinator())?;
            access.runtime.request_mmp_close(close)?;
            assert!(access.runtime.mmp_close_ready()?);
            assert!(access.runtime.finish_mmp_close()?.is_none());
            Ok(())
        })
    })
}

/// Creates an empty directory or a native symbolic link in the root.
fn create_dataless(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    is_directory: bool,
) -> DriverResult<NodeId> {
    ordinary(access, disk, |pass, _actor| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        let owner = Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000));
        let permissions = Ext4Permissions::new(0o755)?;
        if is_directory {
            let metadata = ext4_core::NewDirectoryMetadata::new(owner, permissions);
            let directory = pass.create_directory(root, name, metadata)?;
            return Ok(NodeId::Directory(directory.id()));
        }
        let metadata = ext4_core::NewSymlinkMetadata::new(owner, permissions);
        let target = ext4_core::SymlinkTarget::new(b"target")?;
        let symlink = pass.create_symlink(root, name, &target, metadata)?;
        Ok(NodeId::Symlink(symlink.id()))
    })
}

#[test]
#[expect(
    unsafe_code,
    reason = "the four identities are only compared while their stack FILE_OBJECTs stay live"
)]
fn posix_cleanup_unlinks_directories_and_symlinks_before_other_handles_close() -> DriverResult<()> {
    for is_directory in [true, false] {
        let mut disk = Device::retained_fixture()?;
        let mut native = wdk_sys::DEVICE_OBJECT {
            SectorSize: 512,
            Flags: wdk_sys::DO_DIRECT_IO,
            ..Default::default()
        };
        let mut files = [(); 4].map(|()| wdk_sys::FILE_OBJECT::default());
        let [issuer, unrelated, survivor, cached] = files.each_mut().map(|file| {
            // SAFETY: Each distinct stack object outlives the mounted actor below.
            unsafe { KernelFileObject::from_raw(core::ptr::from_mut(file)) }
        });
        let missing = DriverError::InvalidParameter;
        let survivor = survivor.ok_or(missing)?;
        let objects = [
            issuer.ok_or(missing)?,
            unrelated.ok_or(missing)?,
            survivor,
            cached.ok_or(missing)?,
        ];
        let mounted = binding(&mut disk, &mut native)?;
        let name = Ext4Name::new(b"driver-retained-dataless")?;
        crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
            let (deferred, free) = actor.with_access(|access| {
                let free = access
                    .acquire_epoch()?
                    .epoch()
                    .geometry()
                    .free_cluster_count();
                let node = create_dataless(access, &mut disk, &name, is_directory)?;
                let opened = open_recipient(access, &mut disk, node)?;
                assert!(access.retained_node(opened.stream())?.is_none());
                opened.ledger.require_linked(opened.fcb)?;
                let location =
                    claim_retained_host_unlink(access, &mut disk, &name, &opened, objects)?;

                // The surviving handle still observes the node, but no longer as a namespace member.
                let metadata = read(access, &mut disk, |pass, actor| {
                    let loan = actor
                        .retained_node(opened.stream())
                        .map_err(core_from_driver)?
                        .ok_or(Error::StaleReadContext)?;
                    Ok(pass.observe_retained(loan.owner())?.into_parts().0)
                })?;
                assert_eq!(metadata.node(), node);
                assert_eq!(
                    opened.ledger.require_linked(opened.fcb),
                    Err(DriverError::DeletePending)
                );
                if let NodeId::Directory(directory) = node {
                    assert_eq!(
                        access.ensure_directory_openable(directory),
                        Err(DriverError::DeletePending)
                    );
                }
                // The name is free at once, and the held allocation is not handed out again.
                let successor = create_dataless(access, &mut disk, &name, is_directory)?;
                assert_ne!(successor, node);
                ordinary(access, &mut disk, |pass, _actor| {
                    let root = pass.directory(DirectoryNodeId::ROOT)?;
                    if is_directory {
                        pass.remove_empty_directory(root, &name)
                    } else {
                        pass.remove_symlink(root, &name)
                    }
                })?;
                assert_eq!(
                    opened.ledger.host_cleanup_link(
                        opened.fcb,
                        &location,
                        survivor,
                        RetainedShareClass::Stream
                    ),
                    super::super::FileCleanupDisposition::Retained
                );
                drop(location);
                let (_permit, deferred) = access
                    .prepare_retained_dismount(survivor)?
                    .ok_or(DriverError::InternalInvariantViolation)?;
                assert_eq!(
                    deferred
                        .as_slice()
                        .first()
                        .map(|lease| lease.stream().node()),
                    Some(node)
                );
                drop(opened);
                assert!(!access.volume.file_control_blocks.retained_reclaim_ready());
                Ok::<_, DriverError>((deferred, free))
            })?;
            actor.await_retained_release(move || drop(deferred))?;
            actor.reclaim_ready(|request| disk.complete(request))?;
            actor.with_access(|access| {
                assert!(!access.volume.file_control_blocks.has_retained_owners());
                assert_eq!(
                    access
                        .acquire_epoch()?
                        .epoch()
                        .geometry()
                        .free_cluster_count(),
                    free
                );
                let close = disk.close(access.mounted_profile(), access.runtime.coordinator())?;
                access.runtime.request_mmp_close(close)?;
                assert!(access.runtime.mmp_close_ready()?);
                assert!(access.runtime.finish_mmp_close()?.is_none());
                Ok(())
            })
        })?;
    }
    Ok(())
}

/// Uses a fresh index for an independent traversal or the mounted actor's persistent index.
fn lookup_spelling(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    parent: DirectoryNodeId,
    spelling: &[u8],
    reuse: bool,
) -> DriverResult<Option<NodeId>> {
    use crate::kernel::name_expression::NameCase;
    use crate::namespace::{NameIndex, WindowsName, lookup_child};
    let name = WindowsName::from_ext4(&Ext4Name::new(spelling)?)?;
    let lookup = NameCase::Insensitive.lookup(&name).encode()?;
    read(access, disk, |pass, actor| {
        let cold = NameIndex::default();
        let result = lookup_child(
            pass,
            parent,
            &lookup,
            if reuse { actor.names() } else { &cold },
        );
        match result {
            Err(DriverError::Core(error)) => Err(error),
            Ok(ChildLookup::Found(entry)) => Ok(Ok(Some(*entry.node()))),
            Ok(ChildLookup::NotFound) => Ok(Ok(None)),
            Ok(ChildLookup::Special(_)) => Ok(Err(DriverError::NotSupported)),
            Err(error) => Ok(Err(error)),
        }
    })?
}

/// Compares cold walks and mount-local projections through the real ext4 reader and restart loop.
#[test]
fn mounted_name_lookup_preserves_collisions_ambiguity_and_exact_precedence() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    let parent = DirectoryNodeId::ROOT;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let first = create(access, &mut disk, &Ext4Name::new(b"libfoo~1.rme")?, b"a")?;
            let mixed = create(access, &mut disk, &Ext4Name::new(b"Module")?, b"b")?;
            create(access, &mut disk, &Ext4Name::new(b"MODULE")?, b"c")?;
            let library = Ext4Name::new(b"libfoo-test.rmeta")?;
            let file = ordinary(access, &mut disk, |pass, actor| {
                let alias = crate::short_name::prepare(pass, parent, &library, None, actor.names())
                    .map_err(core_from_driver)?;
                let root = pass.directory(parent)?;
                let file = pass.create_file(
                    root,
                    &library,
                    NewFileMetadata::new(
                        Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                        Ext4Permissions::new(0o644)?,
                    ),
                )?;
                let stored = crate::short_name::store(
                    pass,
                    parent,
                    &library,
                    NodeId::File(file.id()),
                    alias,
                )
                .map_err(core_from_driver)?;
                assert_eq!(
                    stored.map(|alias| alias.bytes() == b"LIBFOO~2.RME"),
                    Some(true)
                );
                Ok(file.id())
            })?;
            let mut lookup = |spelling: &[u8], reuse: bool| {
                lookup_spelling(access, &mut disk, parent, spelling, reuse)
            };
            for reuse in [false, true] {
                assert_eq!(lookup(b"missing", reuse)?, None);
                assert_eq!(lookup(b"Module", reuse)?, Some(NodeId::File(mixed)));
                assert_eq!(lookup(b"module", reuse), Err(DriverError::AmbiguousName));
                assert_eq!(lookup(b"LIBFOO~1.RME", reuse)?, Some(NodeId::File(first)));
                assert_eq!(lookup(b"libfoo~2.rme", reuse)?, Some(NodeId::File(file)));
                assert_eq!(
                    lookup(b"LIBFOO-TEST.RMETA", reuse)?,
                    Some(NodeId::File(file))
                );
            }
            for reuse in [
                false, true, true, false, false, true, true, false, false, true,
            ] {
                let start = std::time::Instant::now();
                for _ in 0..32 {
                    assert_eq!(lookup(b"missing", reuse)?, None);
                }
                std::println!("32 mounted misses, reuse {reuse}, {:?}", start.elapsed());
            }
            let renamed = crate::short_name::ShortName::from_utf16(
                &"OTHER~1.RME".encode_utf16().collect::<alloc::vec::Vec<_>>(),
            )?;
            ordinary(access, &mut disk, |pass, _| {
                crate::short_name::assign(pass, parent, &library, NodeId::File(file), Some(renamed))
                    .map_err(core_from_driver)
            })?;
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"libfoo~2.rme", true)?,
                None
            );
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"other~1.rme", true)?,
                Some(NodeId::File(file))
            );
            let added = create(access, &mut disk, &Ext4Name::new(b"missing")?, b"d")?;
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"MISSING", true)?,
                Some(NodeId::File(added))
            );
            Ok(())
        })
    })
}

/// Unmapped growth must be able to consume its original reservation. Neither native
/// EOF nor data becomes visible when section exclusion is granted.
#[test]
fn unmapped_growth_uses_one_reservation_and_is_published_when_accepted() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let file = create(access, &mut disk, &Ext4Name::new(b"growth")?, b"abc")?;
            let opened = open_recipient(access, &mut disk, NodeId::File(file))?;
            let (ticket, _activity) = access.admit_mutation()?;
            let (resolved, ()) = resolve(access, &mut disk, ticket, |pass, _actor| {
                let target = pass.file(file)?;
                pass.write_file_range(target, FileOffset::from_bytes(3), b"def")?;
                Ok(())
            })?;
            let slot = access.reserve_epoch_publication()?;
            let intent = access.grant_intent(ticket);
            let reserved = access.reserve_mutation(resolved, intent)?;
            let updates = StreamMetadataUpdates::try_new(
                reserved.node_metadata_updates(),
                access.volume_geometry().cluster_size(),
                access.attribute_source(),
            )?;
            let StreamPublicationPreparation::Ready(streams) = access.prepare_stream_publication(
                updates,
                None,
                None,
                StreamSizeIntent::Projected,
                None,
                || Ok(None),
            )?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            assert_eq!(opened.stream().stream_sizes()?.file_size(), 3);
            let written = write_data(access, &mut disk, reserved, &streams)?;
            assert_eq!(opened.stream().stream_sizes()?.file_size(), 3);
            publish(access, written, slot, streams, NameChange::Invalidate)?;
            assert_eq!(opened.stream().stream_sizes()?.file_size(), 6);
            settle(access, &mut disk)?;
            read(access, &mut disk, |pass, _actor| {
                let mut data = [0_u8; 6];
                pass.read_file(file, FileOffset::ZERO, &mut data)?;
                assert_eq!(&data, b"abcdef");
                Ok(())
            })
        })
    })
}

/// A growth whose bytes follow through the cache publishes its size over unwritten storage and
/// keeps other owners out until the copy ends.
#[test]
fn cached_growth_stays_exclusive_from_publication_until_its_copy_ends() -> DriverResult<()> {
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let file = create(access, disk, &Ext4Name::new(b"cached-growth")?, b"abc")?;
            let node = NodeId::File(file);
            let opened = open_recipient(access, disk, node)?;
            let (ticket, _activity) = access.admit_mutation()?;
            let (resolved, extension) = resolve(access, disk, ticket, |pass, _actor| {
                let target = pass.file(file)?;
                pass.extend_file_for_payload(
                    target,
                    FileOffset::from_bytes(5),
                    ext4_core::FileSize::from_bytes(8),
                    ext4_core::FileAllocationSize::from_bytes(0),
                )
            })?;
            let appends = crate::kernel::stream::AppendWindow::new(
                extension.mapped_end(),
                access.volume_geometry().cluster_size(),
            )?;
            let slot = access.reserve_epoch_publication()?;
            let intent = access.grant_intent(ticket);
            let reserved = access.reserve_mutation(resolved, intent)?;
            let updates = StreamMetadataUpdates::try_new(
                reserved.node_metadata_updates(),
                access.volume_geometry().cluster_size(),
                access.attribute_source(),
            )?;
            let StreamPublicationPreparation::Ready(mut streams) = access
                .prepare_stream_publication(
                    updates,
                    None,
                    None,
                    StreamSizeIntent::CachedGrowth { node, appends },
                    None,
                    || Ok(None),
                )?
            else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let (written, lease) = write_data(access, disk, reserved, &streams)?;
            assert_eq!(opened.stream().stream_sizes()?.file_size(), 3);
            assert!(matches!(
                access.accept_mutation(
                    written,
                    lease,
                    slot,
                    &mut streams,
                    NameChange::Invalidate
                )?,
                MutationAcceptance::Accepted(StreamProjectionOutcome::Complete)
            ));
            let copy = streams.take_growth(node)?;
            assert!(streams.take_growth(node).is_err());
            drop(streams);
            assert_eq!(opened.stream().stream_sizes()?.file_size(), 8);
            assert!(!opened.stream().stream_context.try_complete_empty_purge()?);
            drop(copy);
            assert!(opened.stream().stream_context.try_complete_empty_purge()?);
            settle(access, disk)?;
            // The bytes that a crash would keep from the cache read as zeroes.
            read(access, disk, |pass, _actor| {
                let mut data = [0xff_u8; 8];
                pass.read_file(file, FileOffset::ZERO, &mut data)?;
                assert_eq!(&data, b"abc\0\0\0\0\0");
                Ok(())
            })
        })
    })
}

/// A query by name reports what an open would, and leaves every other create to that open.
#[test]
#[expect(
    unsafe_code,
    reason = "the record's file size is read through the LARGE_INTEGER union arm that the actor wrote"
)]
fn a_query_by_name_answers_without_a_handle() -> DriverResult<()> {
    const ATTRIBUTES: u32 = wdk_sys::FILE_READ_ATTRIBUTES;
    with_fixture(|actor, disk| {
        let name = Ext4Name::new(b"answer")?;
        let file = actor.with_access(|access| create(access, disk, &name, b"abc"))?;
        let mut query = |path, access| {
            let (status, record) =
                actor.query_open(path, access, &mut |request| disk.complete(request))?;
            // SAFETY: Every bit pattern of this plain integer union is a valid i64.
            Ok::<_, DriverError>((status, unsafe { record.EndOfFile.QuadPart }))
        };
        let (status, size) = query("\\ANSWER", ATTRIBUTES)?;
        assert_eq!((status, size), (wdk_sys::STATUS_SUCCESS, 3));
        for (path, access, expected) in [
            (
                "\\absent",
                ATTRIBUTES,
                wdk_sys::STATUS_OBJECT_NAME_NOT_FOUND,
            ),
            (
                "\\absent\\child",
                ATTRIBUTES,
                wdk_sys::STATUS_OBJECT_PATH_NOT_FOUND,
            ),
            ("", ATTRIBUTES, wdk_sys::STATUS_NOT_SUPPORTED),
            (
                "\\answer",
                ATTRIBUTES | wdk_sys::FILE_READ_DATA,
                wdk_sys::STATUS_NOT_SUPPORTED,
            ),
        ] {
            assert_eq!(query(path, access)?.0, expected, "{path}");
        }
        // An open stream owns the size that its handles report.
        let growth = actor.with_access(|access| {
            let opened = open_recipient(access, disk, NodeId::File(file))?;
            ordinary(access, disk, |pass, _actor| {
                let target = pass.file(file)?;
                pass.write_file_range(target, FileOffset::from_bytes(3), b"def")
            })?;
            let resident = access.resident_stream_sizes(NodeId::File(file))?;
            assert_eq!(resident, Some(opened.stream().stream_sizes()?));
            Ok::<_, DriverError>(resident.map(crate::kernel::stream::StreamSizes::file_size))
        })?;
        assert_eq!(growth, Some(6));
        Ok(())
    })
}

/// Directories have no section gate, so an open one must still accept the size that a new entry
/// block commits. Its header otherwise stops the volume after an accepted create.
#[test]
fn open_directory_publishes_the_growth_of_its_entry_blocks() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let root = NodeId::Directory(DirectoryNodeId::ROOT);
            let opened = open_recipient(access, &mut disk, root)?;
            let initial = opened.stream().stream_sizes()?.file_size();
            // Each name fills about a quarter of a kibibyte of the entry block.
            for index in 0..32 {
                let name = std::format!("{index:0>250}");
                create(access, &mut disk, &Ext4Name::new(name.as_bytes())?, b"")?;
                if opened.stream().stream_sizes()?.file_size() != initial {
                    break;
                }
            }
            let published = opened.stream().stream_sizes()?.file_size();
            assert!(published > initial);
            let committed = read(access, &mut disk, |pass, _actor| {
                Ok(pass.load_node_metadata(root)?.size().bytes())
            })?;
            assert_eq!(u64::try_from(published), Ok(committed));
            Ok(())
        })
    })
}

/// A completed link can satisfy a fresh query without any disk metadata.
/// Moving it to another directory must revoke both the spelling and parent.
#[test]
fn committed_directory_queries_reuse_only_live_parent_links() -> DriverResult<()> {
    use ext4_core::{NamespaceDestination, NewDirectoryMetadata};
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let root = DirectoryNodeId::ROOT;
            let before = Ext4Name::new(b"build")?;
            let after = Ext4Name::new(b"Output")?;
            let create_dir = |pass: &mut MutationResolvePass<'_, '_, '_>, name: &Ext4Name| {
                let parent = pass.directory(root)?;
                Ok(pass
                    .create_directory(
                        parent,
                        name,
                        NewDirectoryMetadata::new(
                            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                            Ext4Permissions::new(0o755)?,
                        ),
                    )?
                    .id())
            };
            let child = ordinary(access, &mut disk, |pass, _| create_dir(pass, &before))?;
            let target = ordinary(access, &mut disk, |pass, _| {
                create_dir(pass, &Ext4Name::new(b"bin")?)
            })?;
            let query = |pass: &mut EpochReadPass<'_, '_, '_>, actor: &MountedVolumeAccess<'_>| {
                actor
                    .names()
                    .query_parent(pass, child)
                    .map_err(core_from_driver)
            };
            let initial = read(access, &mut disk, query)?;
            assert_eq!(initial.directory, root);
            assert!(
                initial
                    .name
                    .utf16()
                    .iter()
                    .copied()
                    .eq("build".encode_utf16())
            );
            let mut cold = ext4_core::MetadataCache::default();
            let mut crypto = access.new_crypto_operation()?;
            let result = EpochReadOperation::new(access.mounted_profile()).run(
                StorageEvent::Admitted,
                access.committed_read(&mut cold)?,
                &mut crypto,
                |pass| query(pass, access),
            );
            let ReadTransition::Complete(hit) = result else {
                return Err(DriverError::InternalInvariantViolation);
            };
            let hit = hit?;
            assert_eq!(hit.directory, initial.directory);
            assert_eq!(hit.name, initial.name);
            ordinary(access, &mut disk, |pass, _| {
                let from = pass.directory(root)?;
                let to = pass.directory(target)?;
                pass.rename_child(from, &before, to, &after, NamespaceDestination::Vacant)
            })?;
            let moved = read(access, &mut disk, query)?;
            assert_eq!(moved.directory, target);
            assert!(
                moved
                    .name
                    .utf16()
                    .iter()
                    .copied()
                    .eq("Output".encode_utf16())
            );
            Ok(())
        })
    })
}

#[test]
fn mounted_lookup_tracks_hard_links_moves_replacement_and_recreation() -> DriverResult<()> {
    use ext4_core::{HardLinkNodeId, NamespaceDestination, NewDirectoryMetadata};
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    let parent = DirectoryNodeId::ROOT;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let file = create(access, &mut disk, &Ext4Name::new(b"source")?, b"source")?;
            let old = create(access, &mut disk, &Ext4Name::new(b"dest")?, b"old")?;
            let link = Ext4Name::new(b"second")?;
            let dest = Ext4Name::new(b"dest")?;
            let directory = ordinary(access, &mut disk, |pass, _| {
                let root = pass.directory(parent)?;
                Ok(pass
                    .create_directory(
                        root,
                        &Ext4Name::new(b"build")?,
                        NewDirectoryMetadata::new(
                            Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                            Ext4Permissions::new(0o755)?,
                        ),
                    )?
                    .id())
            })?;
            assert_eq!(
                lookup_spelling(access, &mut disk, directory, b"SECOND", true)?,
                None
            );
            ordinary(access, &mut disk, |pass, _| {
                let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
                let target = pass.directory(directory)?;
                pass.create_hard_link(source, target, &link, NamespaceDestination::Vacant)
            })?;
            assert_eq!(
                lookup_spelling(access, &mut disk, directory, b"SECOND", true)?,
                Some(NodeId::File(file))
            );
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"DEST", true)?,
                Some(NodeId::File(old))
            );
            ordinary(access, &mut disk, |pass, _| {
                let from = pass.directory(directory)?;
                let root = pass.directory(parent)?;
                pass.rename_child(
                    from,
                    &link,
                    root,
                    &dest,
                    NamespaceDestination::Replace {
                        existing_name: &dest,
                    },
                )
            })?;
            for reuse in [true, false] {
                assert_eq!(
                    lookup_spelling(access, &mut disk, directory, b"SECOND", reuse)?,
                    None
                );
                assert_eq!(
                    lookup_spelling(access, &mut disk, parent, b"DEST", reuse)?,
                    Some(NodeId::File(file))
                );
            }
            ordinary(access, &mut disk, |pass, _| {
                let root = pass.directory(parent)?;
                pass.unlink_file(root, &dest)
            })?;
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"DEST", true)?,
                None
            );
            let replacement = create(access, &mut disk, &dest, b"new")?;
            assert_ne!(replacement, file);
            for reuse in [true, false] {
                assert_eq!(
                    lookup_spelling(access, &mut disk, parent, b"DEST", reuse)?,
                    Some(NodeId::File(replacement))
                );
                assert_eq!(
                    lookup_spelling(access, &mut disk, parent, b"SOURCE", reuse)?,
                    Some(NodeId::File(file))
                );
            }
            Ok(())
        })
    })
}

/// Replacing one of two links detaches only the handles that opened it, even when they are
/// closed and only their FILE_OBJECT remains, while the inode stays open through the other link.
#[test]
fn replacing_one_link_leaves_handles_of_the_other_link_attached() -> DriverResult<()> {
    use ext4_core::{HardLinkNodeId, NamespaceDestination};
    with_fixture(|actor, disk| {
        actor.with_access(|access| {
            let root = DirectoryNodeId::ROOT;
            let (replaced, other) = (Ext4Name::new(b"replaced")?, Ext4Name::new(b"other")?);
            let file = create(access, disk, &replaced, b"linked twice")?;
            ordinary(access, disk, |pass, _| {
                let source = pass.hard_link_source(HardLinkNodeId::File(file))?;
                let target = pass.directory(root)?;
                pass.create_hard_link(source, target, &other, NamespaceDestination::Vacant)
            })?;
            let node = NodeId::File(file);
            let opened = open_recipient(access, disk, node)?;
            let replaced = OpenedLocation::try_directory_entry(root, &replaced)?;
            let other = OpenedLocation::try_directory_entry(root, &other)?;
            assert!(access.prepare_link_replacement(node, &replaced)?.is_none());

            let closed = opened.ledger.host_acquire_link(opened.fcb, &replaced)?;
            let survivor = opened.ledger.host_acquire_link(opened.fcb, &other)?;
            opened.ledger.host_admit_share(opened.fcb)?;
            assert_eq!(
                access.link_handle_use(node, &replaced),
                LinkHandleUse::DeletionShared
            );
            assert_eq!(closed.cleanup(None), None);
            assert_eq!(
                access.link_handle_use(node, &replaced),
                LinkHandleUse::Unopened
            );
            assert_eq!(
                access.node_handle_occupancy(node),
                NodeHandleOccupancy::Open
            );

            // An abandoned replacement changes nothing.
            drop(access.prepare_link_replacement(node, &replaced)?);
            assert!(!closed.delete_pending());
            access
                .prepare_link_replacement(node, &replaced)?
                .ok_or(DriverError::InternalInvariantViolation)?
                .publish();
            assert!(closed.delete_pending());
            assert!(!survivor.delete_pending());
            assert!(access.prepare_link_replacement(node, &replaced)?.is_none());
            assert_eq!(
                access.link_handle_use(node, &other),
                LinkHandleUse::DeletionShared
            );
            opened.ledger.host_rollback_share(opened.fcb);
            Ok(())
        })
    })
}

/// Creates a file as the driver does, with its generated alias and enough xattr payload to
/// need an external block.
fn create_aliased(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    parent: DirectoryNodeId,
    name: &Ext4Name,
) -> DriverResult<FileNodeId> {
    commit_edit(
        access,
        disk,
        |pass, actor| {
            let alias = crate::short_name::prepare(pass, parent, name, None, actor.names())
                .map_err(core_from_driver)?;
            let directory = pass.directory(parent)?;
            let metadata = NewFileMetadata::new(
                Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                Ext4Permissions::new(0o644)?,
            );
            let file = pass.create_file(directory, name, metadata)?.id();
            let node = NodeId::File(file);
            let selected = pass.node(node)?;
            pass.set_xattr(
                selected,
                ext4_core::XattrName::new(ext4_core::XattrNamespace::User, b"payload")?,
                ext4_core::XattrValue::new(&[0x5a; 400])?,
            )?;
            let stored = crate::short_name::store(pass, parent, name, node, alias)
                .map_err(core_from_driver)?;
            Ok((file, LinkChange::added(parent, name, stored)))
        },
        |(_, link)| NameChange::Links(core::slice::from_ref(link)),
    )
    .map(|(file, _)| file)
}

/// Requires the persistent index to answer exactly like walks that never consult it.
fn require_indexed_answers(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    parent: DirectoryNodeId,
    spellings: &[&[u8]],
) -> DriverResult<()> {
    for spelling in spellings {
        assert_eq!(
            lookup_spelling(access, disk, parent, spelling, true),
            lookup_spelling(access, disk, parent, spelling, false),
            "{}",
            alloc::string::String::from_utf8_lossy(spelling)
        );
    }
    Ok(())
}

/// Every namespace commit updates the index in place, and the result matches a fresh walk.
#[test]
fn committed_link_changes_keep_the_name_index_complete() -> DriverResult<()> {
    use ext4_core::{HardLinkNodeId, NamespaceDestination};
    let mut disk = Device::retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    let parent = DirectoryNodeId::ROOT;
    let spellings: &[&[u8]] = &[
        b"LIBFOO-ONE.RMETA",
        b"LIBFOO-TWO.RMETA",
        b"LIBFOO-THREE.RMETA",
        b"RENAMED-LONG-NAME.RMETA",
        b"libfoo~1.rme",
        b"libfoo~2.rme",
        b"libfoo~3.rme",
        b"rename~1.rme",
        b"custom~7.rme",
        b"absent",
    ];
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let one = Ext4Name::new(b"libfoo-one.rmeta")?;
            let two = Ext4Name::new(b"libfoo-two.rmeta")?;
            let three = Ext4Name::new(b"libfoo-three.rmeta")?;
            let renamed = Ext4Name::new(b"renamed-long-name.rmeta")?;
            let first = create_aliased(access, &mut disk, parent, &one)?;
            let second = create_aliased(access, &mut disk, parent, &two)?;
            let third = create_aliased(access, &mut disk, parent, &three)?;
            assert!(access.names().siblings(parent).is_some());
            require_indexed_answers(access, &mut disk, parent, spellings)?;

            // A move over an existing link frees both old aliases for later names.
            commit_edit(
                access,
                &mut disk,
                |pass, actor| {
                    let (from, to) = (NodeId::File(first), NodeId::File(second));
                    let mut edit = || {
                        let alias =
                            crate::short_name::prepare(pass, parent, &two, None, actor.names())?;
                        let source = crate::short_name::removed_link(pass, parent, &one, from)?;
                        let victim = crate::short_name::removed_link(pass, parent, &two, to)?;
                        crate::short_name::forget(pass, parent, &one, from)?;
                        let root = pass.directory(parent)?;
                        let destination = NamespaceDestination::Replace {
                            existing_name: &two,
                        };
                        pass.rename_child(root, &one, root, &two, destination)?;
                        let stored = crate::short_name::store(pass, parent, &two, from, alias)?;
                        assert_eq!(
                            stored.map(|alias| alias.bytes() == b"LIBFOO~2.RME"),
                            Some(true),
                            "the replaced link does not block its own alias"
                        );
                        Ok([source, victim, LinkChange::added(parent, &two, stored)])
                    };
                    edit().map_err(core_from_driver)
                },
                |links| NameChange::Links(links),
            )?;
            assert!(access.names().siblings(parent).is_some());
            require_indexed_answers(access, &mut disk, parent, spellings)?;
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"libfoo~1.rme", true)?,
                None
            );

            // A second link to one inode has an alias of its own.
            commit_edit(
                access,
                &mut disk,
                |pass, actor| {
                    let node = NodeId::File(third);
                    let mut edit = || {
                        let alias = crate::short_name::prepare(
                            pass,
                            parent,
                            &renamed,
                            None,
                            actor.names(),
                        )?;
                        let source = pass.hard_link_source(HardLinkNodeId::File(third))?;
                        let root = pass.directory(parent)?;
                        pass.create_hard_link(
                            source,
                            root,
                            &renamed,
                            NamespaceDestination::Vacant,
                        )?;
                        let stored = crate::short_name::store(pass, parent, &renamed, node, alias)?;
                        Ok(LinkChange::added(parent, &renamed, stored))
                    };
                    edit().map_err(core_from_driver)
                },
                |link| NameChange::Links(core::slice::from_ref(link)),
            )?;
            require_indexed_answers(access, &mut disk, parent, spellings)?;
            let custom = crate::short_name::ShortName::from_utf16(
                &"CUSTOM~7.RME"
                    .encode_utf16()
                    .collect::<alloc::vec::Vec<_>>(),
            )?;
            commit_edit(
                access,
                &mut disk,
                |pass, _| {
                    let node = NodeId::File(third);
                    crate::short_name::assign(pass, parent, &renamed, node, Some(custom))
                        .map_err(core_from_driver)
                },
                |links| NameChange::Links(links),
            )?;
            require_indexed_answers(access, &mut disk, parent, spellings)?;
            for (name, file) in [(&three, third), (&renamed, third), (&two, first)] {
                commit_edit(
                    access,
                    &mut disk,
                    |pass, _| {
                        let node = NodeId::File(file);
                        let mut edit = || {
                            let link = crate::short_name::removed_link(pass, parent, name, node)?;
                            crate::short_name::forget(pass, parent, name, node)?;
                            let root = pass.directory(parent)?;
                            pass.unlink_file(root, name)?;
                            Ok(link)
                        };
                        edit().map_err(core_from_driver)
                    },
                    |link| NameChange::Links(core::slice::from_ref(link)),
                )?;
                require_indexed_answers(access, &mut disk, parent, spellings)?;
            }
            assert!(access.names().siblings(parent).is_some());
            assert_eq!(
                lookup_spelling(access, &mut disk, parent, b"custom~7.rme", true)?,
                None
            );
            Ok(())
        })
    })
}

/// A cold directory needs many lower reads. Each resumed pass must continue the walk, and a
/// listing must reach the same alias visibility with one shared set of names.
#[test]
fn interrupted_walks_resume_with_complete_counts() -> DriverResult<()> {
    let mut disk = Device::retained_fixture()?;
    let parent = DirectoryNodeId::ROOT;
    let count = 48_u32;
    let name = |id: u32| Ext4Name::new(alloc::format!("libcargo-{id:04}.rmeta").as_bytes());
    let shadow = Ext4Name::new(b"libcar~7.rme")?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            for id in 0..count {
                create_aliased(access, &mut disk, parent, &name(id)?)?;
            }
            // Another ext4 implementation can add a name that hides a stored alias.
            create(access, &mut disk, &shadow, b"literal").map(drop)
        })
    })?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mounted = binding(&mut disk, &mut native)?;
    crate::irp::reactor::with_mounted_host_actor(mounted, |actor| {
        actor.with_access(|access| {
            let mut passes = 0_u32;
            read(access, &mut disk, |pass, actor| {
                passes = passes.saturating_add(1);
                let generation = crate::short_name::unencrypted_alias_parent(pass, parent)
                    .map_err(core_from_driver)?
                    .ok_or(Error::InvalidInode)?;
                actor
                    .names()
                    .complete(pass, parent, generation)
                    .map_err(core_from_driver)
            })?;
            assert!(
                passes > count / 2,
                "the fixture must interrupt the walk between entries"
            );
            assert!(access.names().siblings(parent).is_some());
            for id in 0..count {
                let long = name(id)?;
                let alias = alloc::format!("libcar~{}.rme", id.saturating_add(1));
                for spelling in [long.bytes(), alias.as_bytes()] {
                    require_indexed_answers(access, &mut disk, parent, &[spelling])?;
                }
            }
            let mut visible = crate::short_name::VisibleDosNames::new();
            let cold = crate::namespace::NameIndex::default();
            for id in 0..count {
                let long = name(id)?;
                let (listed, expected) = read(access, &mut disk, |pass, _| {
                    let ChildLookup::Found(child) = pass.lookup_child(parent, &long)? else {
                        return Err(Error::InvalidDirectoryEntry);
                    };
                    let node = *child.node();
                    let xattrs = pass.read_xattrs(node)?;
                    let listed = crate::short_name::visible_alias_from_xattrs(
                        pass,
                        parent,
                        &long,
                        &xattrs,
                        &cold,
                        &mut visible,
                    )
                    .map_err(core_from_driver)?;
                    let expected =
                        crate::short_name::visible_alias(pass, parent, &long, node, &cold)
                            .map_err(core_from_driver)?;
                    Ok((listed, expected))
                })?;
                assert_eq!(listed, expected);
                assert_eq!(listed.is_none(), id == 6, "only the literal hides an alias");
            }
            Ok(())
        })
    })
}
