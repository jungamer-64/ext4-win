//! Drives the mounted actor's exact retained publication with real ordinary ext4 bytes.
//!
//! With e2fsprogs 1.47.2, format a fresh 64 MiB regular file as in
//! `cargo xtask verify-retained-internal-interop`:
//! `mke2fs -F -t ext4 -b 4096 -O has_journal,orphan_file,metadata_csum,metadata_csum_seed,64bit,^bigalloc,^quota,^inline_data -E lazy_itable_init=0,lazy_journal_init=0 -J size=4 IMAGE`.
//! Verify it with `e2fsck -fn IMAGE`, set `EXT4WIN_RETAINED_HOST_IMAGE` to the regular file,
//! then run `cargo test -p ext4win --lib --locked --offline retained_owner_moves_through_mounted_actor -- --ignored`.
//! The test copies the file into RAM; it never loads the driver, mounts a device, or edits IMAGE.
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
use crate::state::volume_runtime::host_mount_fixture::{Device, binding};
use alloc::boxed::Box;
use ext4_core::{
    ChildLookup, CleanCloseOperation, CleanCloseTransition, CommittedReadPass, DirectoryNodeId,
    EpochReadOperation, EpochReadPass, Error, Ext4Gid, Ext4Name, Ext4Owner, Ext4Permissions,
    Ext4Timestamp, Ext4Uid, FileNodeId, FileOffset, MutationResolution, MutationResolveOperation,
    MutationResolveTransition, NewFileMetadata, NodeId, ReadTransition, RetainedLinkIdentity,
    StorageEvent, StorageRequest, StorageRequestSequence, StorageRequestSequenceStep,
};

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

fn commit(disk: &mut Device, prepared: CommitReadyMutation) -> DriverResult<DurableMutation> {
    let ordered = sequence(disk, prepared.start())?;
    let (request, pending) = ordered.submit();
    let payload_writes = pending.complete(disk.complete(request)?)?;
    let payloads = sequence(disk, payload_writes)?;
    let (request, pending) = payloads.submit();
    let record = pending.complete(disk.complete(request)?)?;
    let (request, pending) = record.submit();
    let barrier = pending.complete(disk.complete(request)?)?;
    let (request, pending) = barrier.submit();
    Ok(pending.complete(disk.complete(request)?)?)
}

fn checkpoint(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    pending: PendingCheckpoint,
) -> DriverResult<()> {
    let (operation, publication, epoch) = pending.into_parts();
    let authority = access
        .try_grant_checkpoint(epoch)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    let writes = access
        .start_checkpoint(operation, authority)
        .map_err(|(error, _operation)| error)?;
    let home = sequence(disk, writes)?;
    let (request, pending) = home.submit();
    let clean_record = pending.complete(disk.complete(request)?)?;
    let (request, pending) = clean_record.submit();
    let clean_barrier = pending.complete(disk.complete(request)?)?;
    let (request, pending) = clean_barrier.submit();
    access.publish_checkpoint(pending.complete(disk.complete(request)?)?, publication)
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
    )?;
    match access.prepare_stream_publication(updates, None, None, None, retained, || Ok(None))? {
        StreamPublicationPreparation::Ready(streams) => Ok(streams),
        StreamPublicationPreparation::SizeChange { .. } => {
            Err(DriverError::InternalInvariantViolation)
        }
    }
}

/// Drives the actual runtime and native projection ordering for ordinary and retained commits.
fn publish(
    access: &mut MountedVolumeAccess<'_>,
    ticket: u64,
    durable: DurableMutation,
    slots: EpochPublicationSlots,
    mut streams: PreparedStreamPublication,
) -> DriverResult<PendingCheckpoint> {
    let (durable_slot, checkpoint_slot) = slots.into_parts();
    let visibility = access
        .try_grant_visibility(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    let (pending, projection) = access
        .publish_durable(
            durable,
            visibility,
            durable_slot,
            checkpoint_slot,
            &mut streams,
        )?
        .into_parts();
    assert_eq!(projection, StreamProjectionOutcome::Complete);
    Ok(pending)
}

fn ordinary<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    edit: impl FnMut(
        &mut MutationResolvePass<'_, '_, '_>,
        &MountedVolumeAccess<'_>,
    ) -> ext4_core::Result<R>,
) -> DriverResult<R> {
    let (ticket, _activity) = access.admit_mutation()?;
    let (resolved, output) = resolve(access, disk, ticket, edit)?;
    let slots = access.reserve_epoch_publication()?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let streams = streams_for(access, &reserved, reserved.retained_origin())?;
    let claim = access
        .acquire_commit(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    let durable = commit(
        disk,
        access.prepare_mutation_commit(reserved, claim, &streams)?,
    )?;
    let pending = publish(access, ticket, durable, slots, streams)?;
    checkpoint(access, disk, pending)?;
    Ok(output)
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
    file: FileNodeId,
) -> DriverResult<HostOpenedFcb<'mount>> {
    let node = NodeId::File(file);
    let (metadata, xattrs) = read(access, disk, |pass, _actor| {
        Ok((pass.load_node_metadata(node)?, pass.read_xattrs(node)?))
    })?;
    let epoch = access.acquire_epoch()?.epoch().sequence();
    let metadata = crate::metadata::WindowsNodeMetadata::from_ext4(metadata, &xattrs)?;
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

/// Resolves an exact unlink; no lower write occurs until the returned commit phase starts.
fn prepare_retention(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    ticket: u64,
    name: &Ext4Name,
    origin: &RetainedLinkIdentity,
    different_receiver: Option<RetainedLinkIdentity>,
    attribute: fn() -> ext4_core::Result<Option<ext4_core::RetainedWriteAttribute>>,
) -> DriverResult<(CommitReadyMutation, PreparedStreamPublication)> {
    let (resolved, ()) = resolve(access, disk, ticket, |pass, _actor| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.retain_final_file_link(root, name, origin, attribute()?)
    })?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let selected = different_receiver.or_else(|| reserved.retained_origin());
    let streams = streams_for(access, &reserved, selected)?;
    let claim = access
        .acquire_commit(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    Ok((
        access.prepare_mutation_commit(reserved, claim, &streams)?,
        streams,
    ))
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
    let mode = DataTransferMode::Direct(NoIntermediateTransfer::from_device(
        access.storage_route().filesystem_control_device(),
    )?);
    let stream = opened.stream();
    let mut suspensions = 0_usize;
    let (count, output) = read(access, disk, |pass, actor| {
        let mut output = [0; 512];
        let backing = actor
            .regular_file_backing(stream, mode)
            .map_err(|_| Error::DeviceIo)?;
        assert_eq!(backing.is_retained(), retained);
        if retained {
            assert_eq!(
                actor.regular_file_backing(stream, mode).err(),
                Some(DriverError::DeviceBusy)
            );
            assert_eq!(
                actor
                    .regular_file_backing(stream, DataTransferMode::Cached)
                    .err(),
                Some(DriverError::NotSupported),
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
    assert_eq!(
        access.require_linked_regular_stream(opened.stream()),
        Err(DriverError::NotSupported)
    );
    let replacement = create(access, disk, name, b"new stream")?;
    assert_ne!(original, replacement);
    let new_open = open_recipient(access, disk, replacement)?;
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
    let opened = open_recipient(access, disk, original)?;
    let unrelated = open_recipient(access, disk, other_file)?;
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
    let slots = access.reserve_epoch_publication()?;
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
    let other_origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, other_name)
    })?;
    let durable = commit(disk, prepared)?;
    let (error, durable) = durable
        .bind_retained_receiver(&other_origin)
        .err()
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(error, Error::StaleReadContext);
    assert!(access.is_current_epoch(&former));
    let pending = publish(access, ticket, durable, slots, streams)?;
    assert_eq!(access.acquire_epoch()?.epoch().sequence(), pending.epoch());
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

    checkpoint(access, disk, pending)?;
    let replacement = read_live_after_unlink(access, disk, name, &opened, original)?;
    let stale = opened.snapshot;
    drop(opened);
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
    let opened = open_recipient(access, disk, file)?;
    let origin = read(access, disk, |pass, _actor| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
    })?;
    let (ticket, _activity) = access.admit_mutation()?;
    let slots = access.reserve_epoch_publication()?;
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
    let durable = commit(disk, prepared)?;
    let pending = publish(access, ticket, durable, slots, streams)?;
    checkpoint(access, disk, pending)?;
    drop(opened);
    Ok(deferred)
}

#[test]
#[ignore = "requires a fresh standard 4 KiB internal ext4 image from e2fsprogs 1.47.2"]
#[expect(
    unsafe_code,
    reason = "the close intent's host FILE_OBJECT outlives every access to the mounted actor"
)]
fn retained_owner_moves_through_mounted_actor() -> DriverResult<()> {
    // Format a new disposable 64 MiB regular file with the verify-retained-internal-interop
    // profile. EXT4WIN_RETAINED_HOST_IMAGE is read-only; all lower writes target the RAM copy.
    let mut disk = Device::internal_retained_fixture()?;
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
        // The mounted actor—not the harness—takes Ready, commits retirement and checkpoints.
        actor.reclaim_ready(2, |request| disk.complete(request))?;
        actor.with_access(|access| {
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
            .regular_file_backing(opened.stream(), mode)
            .map_err(core_from_driver)?
        else {
            return Err(Error::StaleReadContext);
        };
        crate::request::file_info::stage_retained_overwrite(pass, &loan, offset, data, policy)
            .map_err(core_from_driver)
    })
}

#[test]
#[ignore = "requires a fresh standard 4 KiB internal ext4 image from pinned e2fsprogs"]
fn retained_direct_overwrite_uses_the_windows_archive_profile() -> DriverResult<()> {
    let mut disk = Device::internal_retained_fixture()?;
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
            let before = access.acquire_epoch()?;
            let (ticket, activity) = access.admit_mutation()?;
            assert_eq!(
                prepare_retention(
                    access,
                    &mut disk,
                    ticket,
                    &name,
                    &origin,
                    None,
                    archive_retention_attribute
                )
                .err(),
                Some(Error::UnsupportedInodeMutation.into()),
            );
            assert!(access.is_current_epoch(&before));
            drop(activity);
            ordinary(access, &mut disk, |pass, _actor| {
                let node = pass.node(NodeId::File(original))?;
                pass.remove_xattr(node, &unrelated).map(|_removed| ())
            })?;

            let opened = open_recipient(access, &mut disk, original)?;
            let (ticket, activity) = access.admit_mutation()?;
            let slots = access.reserve_epoch_publication()?;
            let (prepared, streams) = prepare_retention(
                access,
                &mut disk,
                ticket,
                &name,
                &origin,
                None,
                archive_retention_attribute,
            )?;
            let durable = commit(&mut disk, prepared)?;
            let checkpoint_work = publish(access, ticket, durable, slots, streams)?;
            checkpoint(access, &mut disk, checkpoint_work)?;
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
            let deferred = opened
                .ledger
                .retain_regular_stream(opened.fcb, NodeId::File(original))?;
            drop(opened);
            Ok::<_, DriverError>((deferred, replacement, after_create))
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.reclaim_ready(1, |request| disk.complete(request))?;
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
    let a = opened.stream().acquire_opened_location(named()?)?;
    let b = opened.stream().acquire_opened_location(named()?)?;
    let c = opened.stream().acquire_opened_location(named()?)?;
    let arm = |access: &mut MountedVolumeAccess<'_>, disk: &mut Device| {
        let origin = read(access, disk, |pass, _actor| {
            pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
        })?;
        let pending = super::super::PendingFileDeletion::try_from_retained_disposition(
            &a.location(),
            issuer,
            origin,
        )?;
        access.arm_retained_file_delete(opened.fcb, pending)
    };
    let ledger = opened.ledger;
    let fcb = opened.fcb;
    for _ in 0..2 {
        ledger.host_admit_share(fcb)?;
        opened
            .stream()
            .publish_share_attachment(RetainedShareClass::DirectNamed);
    }

    // A third share has passed native admission but not published its CCB. It cannot disappear
    // from the cohort just because only A and B have fully attached contexts.
    ledger.host_admit_share(fcb)?;
    assert_eq!(arm(access, disk), Err(DriverError::NotSupported));
    assert!(!a.delete_pending());
    ledger.host_rollback_share(fcb);
    assert!(ledger.retained_cohort_ready(fcb));

    // A cached CCB accounts for an active share, never for qualified attached membership.
    ledger.host_admit_share(fcb)?;
    opened
        .stream()
        .publish_share_attachment(RetainedShareClass::LinkedOnly);
    assert_eq!(arm(access, disk), Err(DriverError::NotSupported));
    assert!(!a.delete_pending());
    let cached = opened.stream().acquire_opened_location(named()?)?;
    assert_eq!(
        ledger.host_cleanup_link(fcb, &cached, cached_object, RetainedShareClass::LinkedOnly),
        super::super::FileCleanupDisposition::Retained
    );
    drop(cached);

    // A different in-flight stream worker also prevents arming while its explicit pin remains.
    let worker = ledger.retain_regular_stream(fcb, opened.stream().node())?;
    assert_eq!(arm(access, disk), Err(DriverError::NotSupported));
    drop(worker);

    ledger.host_admit_share(fcb)?;
    opened
        .stream()
        .publish_share_attachment(RetainedShareClass::DirectNamed);
    arm(access, disk)?;
    assert_eq!(
        ledger.host_admit_share(fcb),
        Err(DriverError::DeletePending)
    );
    assert!(!ledger.oplock_grant_available(fcb));
    // An independent object's cancellation leaves the initiating mark intact.
    assert_eq!(
        c.require_disposition_authority(unrelated),
        Err(DriverError::DeletePending)
    );
    ledger.clear_delete_pending(opened.fcb, &c, unrelated);
    assert!(a.delete_pending());
    // The issuing object can cancel before Cleanup; no namespace removal has occurred.
    a.require_disposition_authority(issuer)?;
    ledger.clear_delete_pending(opened.fcb, &a, issuer);
    assert!(!a.delete_pending());
    // Cancelling before Cleanup reopens the unchanged ordinary share and oplock gates.
    assert!(ledger.oplock_grant_available(fcb));
    ledger.host_admit_share(fcb)?;
    ledger.host_rollback_share(fcb);
    arm(access, disk)?;
    assert_eq!(
        opened.stream().acquire_opened_location(named()?).err(),
        Some(DriverError::DeletePending)
    );
    assert_eq!(
        ledger.host_cleanup_link(opened.fcb, &c, unrelated, RetainedShareClass::DirectNamed),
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
        RetainedShareClass::DirectNamed,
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
    ledger.clear_delete_pending(opened.fcb, &b, survivor);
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
    let slots = access.reserve_epoch_publication()?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let NodeId::File(file) = opened.stream().node() else {
        return Err(DriverError::InternalInvariantViolation);
    };
    let retained = reserved.retained_origin();
    assert!(retained.as_ref().is_some_and(|origin| {
        origin.matches_allocation(file, opened.stream().allocation_generation())
    }));
    let streams = streams_for(access, &reserved, retained)?;
    let grant = access
        .acquire_commit(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    cleanup.require_retained_profile(access)?;
    let ready = access.prepare_mutation_commit(reserved, grant, &streams)?;
    // The production executor makes the same no-rollback transition as lower effects begin.
    cleanup.preserve_pending_after_uncertain_effect();
    let durable = commit(disk, ready)?;
    let pending = publish(access, ticket, durable, slots, streams)?;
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
    ledger.clear_delete_pending(opened.fcb, &b, survivor);
    assert!(b.delete_pending());
    checkpoint(access, disk, pending)?;
    Ok(b)
}

#[test]
#[ignore = "requires a fresh standard 4 KiB internal ext4 image from pinned e2fsprogs"]
#[expect(
    unsafe_code,
    reason = "each live test FILE_OBJECT has a stable stack address"
)]
fn retained_cleanup_redeems_only_the_issuing_file_object() -> DriverResult<()> {
    let mut disk = Device::internal_retained_fixture()?;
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
            let opened = open_recipient(access, &mut disk, original)?;
            let survivor =
                claim_retained_host_unlink(access, &mut disk, &name, &opened, [a, c, b, d])?;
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
                    RetainedShareClass::DirectNamed
                ),
                super::super::FileCleanupDisposition::Retained
            );
            drop(survivor);
            let deferred = opened
                .ledger
                .retain_regular_stream(opened.fcb, NodeId::File(original))?;
            drop(opened);
            assert!(!access.volume.file_control_blocks.retained_reclaim_ready());
            Ok::<_, DriverError>((deferred, free, replacement))
        })?;
        actor.await_retained_release(move || drop(deferred))?;
        actor.reclaim_ready(1, |request| disk.complete(request))?;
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
