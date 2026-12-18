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
use core::mem::MaybeUninit;
use ext4_core::{
    ChildLookup, CommittedReadPass, DirectoryNodeId, EpochReadOperation, EpochReadPass, Error,
    Ext4Gid, Ext4Name, Ext4Owner, Ext4Permissions, Ext4Timestamp, Ext4Uid, FileNodeId, FileOffset,
    MutationResolution, MutationResolveOperation, MutationResolveTransition, NewFileMetadata,
    NodeId, ReadTransition, RetainedFile, RetainedLinkIdentity, StorageEvent, StorageRequest,
    StorageRequestSequence, StorageRequestSequenceStep,
};

/// Preallocated actor escrow for one exact regular stream, pinned only through handoff.
struct HostRetainedReceiver {
    origin: RetainedLinkIdentity,
    vacant: Box<MaybeUninit<RetainedFile>>,
    pin: StreamCacheLease,
}

impl HostRetainedReceiver {
    fn reserve(
        access: &MountedVolumeAccess<'_>,
        fcb: NonNull<FileControlBlock>,
        file: FileNodeId,
        origin: RetainedLinkIdentity,
    ) -> DriverResult<Self> {
        let pin = access
            .volume
            .file_control_blocks
            .retain_regular_stream(fcb, NodeId::File(file))?;
        if !origin.matches_allocation(file, pin.stream().allocation_generation()) {
            return Err(DriverError::FileClosed);
        }
        let vacant = Box::try_new_uninit().map_err(|_| DriverError::InsufficientResources)?;
        Ok(Self {
            origin,
            vacant,
            pin,
        })
    }

    fn publish(
        self,
        access: &mut MountedVolumeAccess<'_>,
        durable: DurableMutation,
        ticket: u64,
        slots: EpochPublicationSlots,
    ) -> DriverResult<(PendingCheckpoint, Box<RetainedFile>)> {
        let exact = durable
            .bind_retained_receiver(&self.origin)
            .map_err(|(error, _durable)| error)?;
        let visibility = access
            .try_grant_visibility(ticket)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        let (checkpoint, owner) = access
            .runtime
            .publish_retained_host_epoch(exact, visibility, slots)
            .map_err(|(error, _durable)| error)?;
        let Self { vacant, pin, .. } = self;
        let owned = Box::write(vacant, owner);
        drop(pin);
        Ok((checkpoint, owned))
    }
}

/// Runs one committed actor pass with real lower completion boundaries.
fn read<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    mut query: impl FnMut(&mut EpochReadPass<'_, '_, '_>) -> ext4_core::Result<R>,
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
                &mut query,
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
    mut edit: impl FnMut(&mut MutationResolvePass<'_, '_, '_>) -> ext4_core::Result<R>,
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
            let result = match edit(&mut pass) {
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

fn ordinary<R>(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    edit: impl FnMut(&mut MutationResolvePass<'_, '_, '_>) -> ext4_core::Result<R>,
) -> DriverResult<R> {
    let (ticket, _activity) = access.admit_mutation()?;
    let (resolved, output) = resolve(access, disk, ticket, edit)?;
    let slots = access.reserve_epoch_publication()?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let claim = access
        .acquire_commit(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    let durable = commit(disk, access.prepare_mutation_commit(reserved, claim)?)?;
    let (durable_slot, checkpoint_slot) = slots.into_parts();
    let visibility = access
        .try_grant_visibility(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    let pending =
        access
            .runtime
            .publish_durable(durable, visibility, durable_slot, checkpoint_slot)?;
    checkpoint(access, disk, pending)?;
    Ok(output)
}

fn create(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    payload: &[u8],
) -> DriverResult<FileNodeId> {
    ordinary(access, disk, |pass| {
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
    let (metadata, xattrs) = read(access, disk, |pass| {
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
    Ok(HostOpenedFcb { ledger, fcb })
}

fn prepare_retention(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    ticket: u64,
    name: &Ext4Name,
    origin: &RetainedLinkIdentity,
    receiver: &RetainedLinkIdentity,
) -> DriverResult<CommitReadyMutation> {
    let (resolved, ()) = resolve(access, disk, ticket, |pass| {
        let root = pass.directory(DirectoryNodeId::ROOT)?;
        pass.retain_final_file_link(root, name, origin)
    })?;
    let intent = access.grant_intent(ticket);
    let reserved = access.reserve_mutation(resolved, intent)?;
    let claim = access
        .acquire_commit(ticket)?
        .ok_or(DriverError::InternalInvariantViolation)?;
    Ok(access
        .runtime
        .prepare_retained_host_commit(reserved, claim, receiver)?)
}

fn exact_actor_handoff(
    access: &mut MountedVolumeAccess<'_>,
    disk: &mut Device,
    name: &Ext4Name,
    other_name: &Ext4Name,
    original: FileNodeId,
) -> DriverResult<Box<RetainedFile>> {
    let original_origin = read(access, disk, |pass| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, name)
    })?;
    let other_origin = read(access, disk, |pass| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, other_name)
    })?;
    let opened = open_recipient(access, disk, original)?;
    let fcb = opened.fcb;
    let bad_stream = HostRetainedReceiver::reserve(access, fcb, original, other_origin);
    assert_eq!(bad_stream.err(), Some(DriverError::FileClosed));
    let receiver = HostRetainedReceiver::reserve(access, fcb, original, original_origin)?;
    let other_origin = read(access, disk, |pass| {
        pass.open_retained_link_identity(DirectoryNodeId::ROOT, other_name)
    })?;
    let former = access.acquire_epoch()?;
    let (ticket, activity) = access.admit_mutation()?;
    assert_eq!(
        prepare_retention(access, disk, ticket, name, &receiver.origin, &other_origin).err(),
        Some(Error::StaleReadContext.into()),
    );
    assert!(access.is_current_epoch(&former));
    drop(activity);
    assert!(access.publication_is_idle());

    let (ticket, _activity) = access.admit_mutation()?;
    let slots = access.reserve_epoch_publication()?;
    let prepared = prepare_retention(
        access,
        disk,
        ticket,
        name,
        &receiver.origin,
        &receiver.origin,
    )?;
    let durable = commit(disk, prepared)?;
    let (error, durable) = durable
        .bind_retained_receiver(&other_origin)
        .err()
        .ok_or(DriverError::InternalInvariantViolation)?;
    assert_eq!(error, Error::StaleReadContext);
    assert!(access.is_current_epoch(&former));
    let (pending, retained) = receiver.publish(access, durable, ticket, slots)?;
    assert_eq!(access.acquire_epoch()?.epoch().sequence(), pending.epoch());
    assert!(matches!(
        read(access, disk, |pass| pass
            .lookup_child(DirectoryNodeId::ROOT, name))?,
        ChildLookup::NotFound
    ));

    // Close the initial stream reference but independently retain a deferred lease. The escrow is
    // actor-owned; once that lease drains, the FCB may die before the owner is surrendered.
    let ledger = &access.volume.file_control_blocks;
    let deferred = ledger.retain_regular_stream(fcb, NodeId::File(original))?;
    drop(opened);
    assert!(!ledger.is_empty());
    drop(deferred);
    assert!(ledger.is_empty());
    checkpoint(access, disk, pending)?;
    Ok(retained)
}

#[test]
#[ignore = "requires a fresh standard 4 KiB internal ext4 image from e2fsprogs 1.47.2"]
fn retained_owner_moves_through_mounted_actor() -> DriverResult<()> {
    // Format a new disposable 64 MiB regular file with the verify-retained-internal-interop
    // profile. EXT4WIN_RETAINED_HOST_IMAGE is read-only; all lower writes target the RAM copy.
    let mut disk = Device::internal_retained_fixture()?;
    let mut native = wdk_sys::DEVICE_OBJECT {
        SectorSize: 512,
        Flags: wdk_sys::DO_DIRECT_IO,
        ..Default::default()
    };
    let mut mounted = binding(&mut disk, &mut native)?;
    let name = Ext4Name::new(b"driver-retained")?;
    let other = Ext4Name::new(b"driver-other")?;
    mounted.with_access(|access| {
        let original = create(access, &mut disk, &name, b"old stream")?;
        let _other = create(access, &mut disk, &other, b"other file")?;
        let before = access
            .acquire_epoch()?
            .epoch()
            .geometry()
            .free_cluster_count();
        let owner = exact_actor_handoff(access, &mut disk, &name, &other, original)?;
        let bytes = read(access, &mut disk, |pass| {
            let mut output = [0; 10];
            let n = pass.read_retained_file(&owner, FileOffset::ZERO, &mut output)?;
            Ok((n.as_usize(), output))
        })?;
        assert_eq!(bytes, (10, *b"old stream"));

        let replacement = create(access, &mut disk, &name, b"new stream")?;
        assert_ne!(original, replacement);
        ordinary(access, &mut disk, |pass| {
            pass.overwrite_retained_file(&owner, FileOffset::ZERO, b"old edited")
        })?;
        let bytes = read(access, &mut disk, |pass| {
            let ChildLookup::Found(child) = pass.lookup_child(DirectoryNodeId::ROOT, &name)? else {
                return Err(Error::DirectoryEntryNotFound);
            };
            if *child.node() != NodeId::File(replacement) {
                return Err(Error::StaleReadContext);
            }
            let mut old = [0; 10];
            let mut new = [0; 10];
            let old_count = pass.read_retained_file(&owner, FileOffset::ZERO, &mut old)?;
            let new_count = pass.read_file(replacement, FileOffset::ZERO, &mut new)?;
            if old_count.as_usize() != old.len() || new_count.as_usize() != new.len() {
                return Err(Error::DeviceIo);
            }
            Ok((old, new))
        })?;
        assert_eq!(bytes, (*b"old edited", *b"new stream"));

        let reclaim = (*owner)
            .into_reclaim(access.runtime.coordinator())
            .map_err(|(error, _owner)| error)?;
        ordinary(access, &mut disk, |pass| {
            pass.reclaim_retained_file(&reclaim)
        })?;
        assert_eq!(
            access
                .acquire_epoch()?
                .epoch()
                .geometry()
                .free_cluster_count(),
            before
        );
        let close = disk.close(access.mounted_profile(), access.runtime.coordinator())?;
        access.runtime.request_mmp_close(close)?;
        assert!(access.runtime.mmp_close_ready()?);
        assert!(access.runtime.finish_mmp_close()?.is_none());
        Ok(())
    })
}
