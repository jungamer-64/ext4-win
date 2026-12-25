//! Shared in-memory storage, mount harness and independent fixture byte projections.

use super::*;

/// Selects the on-disk inline-data feature using format constants and an independent CRC.
/// # Errors
/// Returns an invalid fixture field or failed production mount.
pub(super) fn inline_fixture() -> Result<Fixture> {
    fixture_with_incompatible_features(0x8000)
}

/// Declares an explicit format-vector feature profile without changing tracked image inputs.
/// # Errors
/// Propagates malformed fixture fields and production mount rejection.
#[expect(
    clippy::disallowed_methods,
    reason = "checked fixture fields receive exact little-endian values"
)]
pub(super) fn fixture_with_incompatible_features(features: u32) -> Result<Fixture> {
    let mut disk = Disk::fixture();
    let flags = fixture_u32(&disk.filesystem, 1120)? | features;
    disk.filesystem
        .get_mut(1120..1124)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&flags.to_le_bytes());
    let checksum = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    disk.filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&checksum.to_le_bytes());
    Fixture::from_disk(disk)
}

/// Constructs a filesystem encoding from independent on-disk constants.
/// # Errors
/// Returns truncated fixture fields or production mount rejection.
#[expect(
    clippy::disallowed_methods,
    reason = "exact fixture fields receive independently specified little-endian format values"
)]
pub(super) fn casefold_fixture(features: u32, encoding_flags: u16) -> Result<Fixture> {
    let mut disk = Disk::fixture();
    let flags = fixture_u32(&disk.filesystem, 1120)? | 0x0002_0000 | features;
    disk.filesystem
        .get_mut(1120..1124)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&flags.to_le_bytes());
    disk.filesystem
        .get_mut(1660..1662)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&1_u16.to_le_bytes());
    disk.filesystem
        .get_mut(1662..1664)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&encoding_flags.to_le_bytes());
    let checksum = fixture_crc32c(
        u32::MAX,
        disk.filesystem.get(1024..2044).ok_or(Error::DeviceRange)?,
    );
    disk.filesystem
        .get_mut(2044..2048)
        .ok_or(Error::DeviceRange)?
        .copy_from_slice(&checksum.to_le_bytes());
    Fixture::from_disk(disk)
}

/// Independent hashing and HKDF oracle; plaintext fixtures must never invoke a cipher.
#[derive(Debug)]
pub(super) struct PlainCrypto;

impl CryptographicOperation for PlainCrypto {
    fn fill_random(&mut self, _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn hkdf_sha512(&mut self, key: &[u8], info: &[u8], output: &mut [u8]) -> Result<()> {
        hkdf::Hkdf::<sha2::Sha512>::new(None, key)
            .expand(info, output)
            .map_err(|_| Error::CryptographicFailure)
    }
    fn encrypt_aes_256_xts(&mut self, _: &[u8; 64], _: u64, _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn decrypt_aes_256_xts(&mut self, _: &[u8; 64], _: u64, _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn encrypt_aes_256_cbc_cs3(&mut self, _: &[u8; 32], _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn decrypt_aes_256_cbc_cs3(&mut self, _: &[u8; 32], _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn sha256(&mut self, bytes: &[u8]) -> Result<[u8; 32]> {
        Ok(sha2::Sha256::digest(bytes).into())
    }
    fn sha512(&mut self, bytes: &[u8]) -> Result<[u8; 64]> {
        Ok(sha2::Sha512::digest(bytes).into())
    }
}

/// Reversible cipher stand-in for inode-context routing, not a cryptographic conformance oracle.
/// Its key- and data-unit-dependent bytes expose a stale nonce or incorrect key selection.
#[derive(Debug)]
pub(super) struct ContextCrypto {
    /// Distinct deterministic nonce supplied to each attempted inode construction.
    pub(super) nonce: u8,
}

impl CryptographicOperation for ContextCrypto {
    fn fill_random(&mut self, bytes: &mut [u8]) -> Result<()> {
        self.nonce = self.nonce.wrapping_add(1);
        bytes.fill(self.nonce);
        Ok(())
    }
    fn hkdf_sha512(&mut self, key: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        PlainCrypto.hkdf_sha512(key, info, out)
    }
    fn encrypt_aes_256_xts(&mut self, key: &[u8; 64], unit: u64, bytes: &mut [u8]) -> Result<()> {
        context_cipher(key, unit, bytes)
    }
    fn decrypt_aes_256_xts(&mut self, key: &[u8; 64], unit: u64, bytes: &mut [u8]) -> Result<()> {
        context_cipher(key, unit, bytes)
    }
    fn encrypt_aes_256_cbc_cs3(&mut self, key: &[u8; 32], bytes: &mut [u8]) -> Result<()> {
        context_cipher(key, 0, bytes)
    }
    fn decrypt_aes_256_cbc_cs3(&mut self, key: &[u8; 32], bytes: &mut [u8]) -> Result<()> {
        context_cipher(key, 0, bytes)
    }
    fn sha256(&mut self, bytes: &[u8]) -> Result<[u8; 32]> {
        PlainCrypto.sha256(bytes)
    }
    fn sha512(&mut self, bytes: &[u8]) -> Result<[u8; 64]> {
        PlainCrypto.sha512(bytes)
    }
}

/// Applies the test provider's reversible transform with independent key and unit coordinates.
/// # Errors
/// A nonempty input requires a nonempty key. Failed coordinate or byte lookups return
/// `CryptographicFailure`; an empty input performs no lookups.
fn context_cipher(key: &[u8], unit: u64, bytes: &mut [u8]) -> Result<()> {
    let unit = unit.to_le_bytes();
    for (position, byte) in bytes.iter_mut().enumerate() {
        let key_position = position
            .checked_rem(key.len())
            .ok_or(Error::CryptographicFailure)?;
        let unit_position = position
            .checked_rem(unit.len())
            .ok_or(Error::CryptographicFailure)?;
        *byte ^= *key.get(key_position).ok_or(Error::CryptographicFailure)?
            ^ *unit.get(unit_position).ok_or(Error::CryptographicFailure)?;
    }
    Ok(())
}

/// Observable boundaries of the simulated host's mount protocol.
#[derive(Debug)]
pub(super) enum MountBoundary<'a> {
    /// Independent candidate validation finished; no replay cursor is retained.
    JournalValidated,
    /// A concrete transfer is about to reach the simulated device.
    Lower(&'a StorageRequest),
}

/// Only these private in-memory copies are mutated; tracked fixture images remain inputs.
#[derive(Debug)]
pub(super) struct Disk {
    pub(super) filesystem: Vec<u8>,
    pub(super) journal: Vec<u8>,
    /// Submitted writes and flushes, including requests made before mount publication.
    pub(super) storage_effects: usize,
    /// Byte ranges submitted as filesystem writes, in order. A test clears them to observe
    /// one commit and its checkpoint.
    pub(super) filesystem_writes: Vec<core::ops::Range<usize>>,
    /// Fail one submitted barrier after its request ownership reaches the lower simulator.
    pub(super) fail_next_flush: bool,
}

impl Disk {
    /// Declares verity support using independent raw superblock fields before mounting.
    /// # Errors
    /// Returns an error when the fixture does not contain the declared superblock fields.
    pub(super) fn enable_verity_feature(&mut self) -> Result<()> {
        self.enable_ro_compatible_feature(0x8000)
    }

    /// Declares a feature using the fixture's independent superblock checksum.
    ///
    /// # Errors
    /// Returns an error if either the feature word or checksum is outside the fixture image.
    #[expect(
        clippy::disallowed_methods,
        reason = "checked fixture superblock words receive exactly four independently encoded bytes"
    )]
    pub(super) fn enable_ro_compatible_feature(&mut self, feature: u32) -> Result<()> {
        let features = u32::from_le_bytes(
            self.filesystem
                .get(1124..1128)
                .ok_or(Error::InvalidSuperblock)?
                .try_into()
                .map_err(|_| Error::InvalidSuperblock)?,
        );
        self.filesystem
            .get_mut(1124..1128)
            .ok_or(Error::InvalidSuperblock)?
            .copy_from_slice(&(features | feature).to_le_bytes());
        let checksum = fixture_crc32c(
            u32::MAX,
            self.filesystem
                .get(1024..2044)
                .ok_or(Error::InvalidSuperblock)?,
        );
        self.filesystem
            .get_mut(2044..2048)
            .ok_or(Error::InvalidSuperblock)?
            .copy_from_slice(&checksum.to_le_bytes());
        Ok(())
    }

    /// Encodes flags and a private encryption xattr in the independent 4 KiB/256-byte fixture.
    /// Its inode-table address and CRC32C computation come from the disk format, not core encoders.
    /// # Errors
    /// Returns an invalid fixture layout or an out-of-range encoded field.
    pub(super) fn encode_inode(
        &mut self,
        node: NodeId,
        flags: u32,
        context: Option<&[u8; 40]>,
    ) -> Result<()> {
        self.encode_inode_number(node.inode().as_u32(), flags, context)
    }

    /// Seals independently edited namespace or attribute inode fields.
    /// # Errors
    /// Propagates fixture bounds and checksum-field failures.
    #[expect(
        clippy::disallowed_methods,
        reason = "checked fixture field copies have equal lengths"
    )]
    pub(super) fn encode_inode_number(
        &mut self,
        number: u32,
        flags: u32,
        context: Option<&[u8; 40]>,
    ) -> Result<()> {
        let index = usize::try_from(number.checked_sub(1).ok_or(Error::InvalidInode)?)
            .map_err(|_| Error::ArithmeticOverflow)?;
        let start = index
            .checked_mul(256)
            .and_then(|offset| offset.checked_add(35 * 4096))
            .ok_or(Error::ArithmeticOverflow)?;
        let end = start.checked_add(256).ok_or(Error::ArithmeticOverflow)?;
        let uuid = self
            .filesystem
            .get(1128..1144)
            .ok_or(Error::InvalidSuperblock)?
            .to_vec();
        let record = self
            .filesystem
            .get_mut(start..end)
            .ok_or(Error::InvalidInode)?;
        record
            .get_mut(32..36)
            .ok_or(Error::InvalidInode)?
            .copy_from_slice(&flags.to_le_bytes());
        if let Some(context) = context {
            record
                .get_mut(128..130)
                .ok_or(Error::InvalidInode)?
                .copy_from_slice(&32_u16.to_le_bytes());
            record.get_mut(160..).ok_or(Error::InvalidInode)?.fill(0);
            record
                .get_mut(160..164)
                .ok_or(Error::InvalidInode)?
                .copy_from_slice(&0xea02_0000_u32.to_le_bytes());
            *record.get_mut(164).ok_or(Error::InvalidInode)? = 1;
            *record.get_mut(165).ok_or(Error::InvalidInode)? = 9;
            record
                .get_mut(166..168)
                .ok_or(Error::InvalidInode)?
                .copy_from_slice(&52_u16.to_le_bytes());
            record
                .get_mut(172..176)
                .ok_or(Error::InvalidInode)?
                .copy_from_slice(&40_u32.to_le_bytes());
            *record.get_mut(180).ok_or(Error::InvalidInode)? = b'c';
            record
                .get_mut(216..256)
                .ok_or(Error::InvalidInode)?
                .copy_from_slice(context);
        }
        let generation = record.get(100..104).ok_or(Error::InvalidInode)?.to_vec();
        record.get_mut(124..126).ok_or(Error::InvalidInode)?.fill(0);
        record.get_mut(130..132).ok_or(Error::InvalidInode)?.fill(0);
        let crc = fixture_crc32c(
            fixture_crc32c(
                fixture_crc32c(fixture_crc32c(u32::MAX, &uuid), &number.to_le_bytes()),
                &generation,
            ),
            record,
        );
        let checksum = crc.to_le_bytes();
        record
            .get_mut(124..126)
            .ok_or(Error::InvalidInode)?
            .copy_from_slice(checksum.get(..2).ok_or(Error::InvalidInode)?);
        record
            .get_mut(130..132)
            .ok_or(Error::InvalidInode)?
            .copy_from_slice(checksum.get(2..).ok_or(Error::InvalidInode)?);
        if context.is_some() {
            let mut features = [0_u8; 4];
            features.copy_from_slice(
                self.filesystem
                    .get(1120..1124)
                    .ok_or(Error::InvalidSuperblock)?,
            );
            self.filesystem
                .get_mut(1120..1124)
                .ok_or(Error::InvalidSuperblock)?
                .copy_from_slice(&(u32::from_le_bytes(features) | 0x0001_0000).to_le_bytes());
            let crc = fixture_crc32c(
                u32::MAX,
                self.filesystem
                    .get(1024..2044)
                    .ok_or(Error::InvalidSuperblock)?,
            );
            self.filesystem
                .get_mut(2044..2048)
                .ok_or(Error::InvalidSuperblock)?
                .copy_from_slice(&crc.to_le_bytes());
        }
        Ok(())
    }

    pub(super) fn fixture() -> Self {
        Self {
            filesystem: include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-4k-v3-64.filesystem.img"
            )
            .to_vec(),
            journal: include_bytes!(
                "../../../../tools/xtask/fixtures/journal/external-4k-v3-64.journal.img"
            )
            .to_vec(),
            storage_effects: 0,
            filesystem_writes: Vec::new(),
            fail_next_flush: false,
        }
    }

    /// Executes one transfer against the selected in-memory image, counting writes and flushes.
    /// An injected flush failure is a failed completion, not an error from the fixture itself.
    ///
    /// # Errors
    /// Rejects a counter overflow, a transfer outside its image or an unexpected transfer kind.
    pub(super) fn complete(&mut self, mut request: StorageRequest) -> Result<StorageCompletion> {
        if !matches!(request, StorageRequest::Read { .. }) {
            self.storage_effects = self
                .storage_effects
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        if matches!(request, StorageRequest::Flush { .. })
            && core::mem::take(&mut self.fail_next_flush)
        {
            return Ok(StorageCompletion::failure(
                CompletedStorageTransfer::from_request(request),
                Error::DeviceIo,
            ));
        }
        let written = matches!(request, StorageRequest::Write { .. })
            && request.target() == StorageTarget::Filesystem;
        let image = match request.target() {
            StorageTarget::Filesystem => &mut self.filesystem,
            StorageTarget::ExternalJournal => &mut self.journal,
        };
        match &mut request {
            StorageRequest::Read { offset, buffer, .. }
            | StorageRequest::Write { offset, buffer, .. } => {
                let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
                let end = start.checked_add(buffer.len()).ok_or(Error::DeviceRange)?;
                let range = image.get_mut(start..end).ok_or(Error::DeviceRange)?;
                if written {
                    self.filesystem_writes.push(start..end);
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the checked image range is constructed with the exact request buffer length before either copy"
                )]
                match &mut request {
                    StorageRequest::Read { buffer, .. } => buffer.copy_from_slice(range),
                    StorageRequest::Write { buffer, .. } => range.copy_from_slice(buffer),
                    StorageRequest::Flush { .. } => return Err(Error::DeviceIo),
                }
            }
            StorageRequest::Flush { .. } => {}
        }
        let length = request.byte_count();
        Ok(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            length,
        ))
    }

    /// Mounts at time zero without injecting peer activity at discovery boundaries.
    ///
    /// # Errors
    /// Propagates mount admission, external journal discovery, recovery and I/O failures.
    pub(super) fn mount(&mut self, access: MountAccess) -> Result<CompletedMount> {
        self.mount_observing(access, |_disk, _boundary, _millis| Ok(()))
    }

    /// Drives mount with latency or peer changes at the exclusive-discovery boundary.
    /// # Errors
    /// Preserves probe, discovery, ownership and recovery failure without retrying effects.
    pub(super) fn mount_observing(
        &mut self,
        access: MountAccess,
        observe: impl FnMut(&mut Self, MountBoundary<'_>, &mut u64) -> Result<()>,
    ) -> Result<CompletedMount> {
        self.mount_at(access, 0, observe)
    }

    /// Drives the production mount protocol with an explicit wall-clock sample.
    /// # Errors
    /// Preserves admission, discovery, recovery and physical completion failure.
    pub(super) fn mount_at(
        &mut self,
        access: MountAccess,
        unix_seconds: u64,
        observe: impl FnMut(&mut Self, MountBoundary<'_>, &mut u64) -> Result<()>,
    ) -> Result<CompletedMount> {
        self.mount_devices(
            access,
            ext4_core::DeviceWriteAccess::Writable,
            ext4_core::DeviceWriteAccess::Writable,
            unix_seconds,
            observe,
        )
    }

    /// Supplies independently observed primary and journal write availability to the mount.
    /// # Errors
    /// Preserves the mount reason; production retains its separate media outcome.
    pub(super) fn mount_devices(
        &mut self,
        access: MountAccess,
        primary_access: ext4_core::DeviceWriteAccess,
        journal_access: ext4_core::DeviceWriteAccess,
        unix_seconds: u64,
        mut observe: impl FnMut(&mut Self, MountBoundary<'_>, &mut u64) -> Result<()>,
    ) -> Result<CompletedMount> {
        let length = u64::try_from(self.filesystem.len()).map_err(|_| Error::DeviceRange)?;
        let mut probe = Box::try_new(ext4_core::MountProbeOperation::new(
            DeviceLength::from_bytes(length),
        ))
        .map_err(|_| Error::OutOfMemory)?
        .advance(StorageEvent::Admitted);
        let prepared = loop {
            probe = match probe {
                ext4_core::MountProbeTransition::SubmitLower { request, suspended } => {
                    suspended.advance(StorageEvent::StorageCompleted(self.complete(request)?))
                }
                ext4_core::MountProbeTransition::Complete(result) => break result?,
            };
        };
        let mut millis = 0_u64;
        let now = ext4_core::MmpTime::new(millis, unix_seconds);
        let mut step = Box::try_new(prepared.start(
            FscryptKeySet::empty(),
            access,
            primary_access,
            ext4_core::MmpOwner::new([0x65; 16])?,
            now,
        )?)
        .map_err(|_| Error::OutOfMemory)?
        .advance(MountEvent::Admitted, now);
        loop {
            step = match step {
                MountTransition::SubmitLower { request, suspended }
                | MountTransition::SubmitOwnership { request, suspended } => {
                    observe(self, MountBoundary::Lower(&request), &mut millis)?;
                    suspended.advance(
                        MountEvent::StorageCompleted(self.complete(request)?),
                        ext4_core::MmpTime::new(millis, unix_seconds),
                    )
                }
                MountTransition::WaitForTimer { seconds, suspended } => {
                    millis = millis.saturating_add(u64::from(seconds).saturating_mul(1000));
                    suspended.advance(
                        MountEvent::TimerElapsed,
                        ext4_core::MmpTime::new(millis, unix_seconds),
                    )
                }
                MountTransition::Complete(result) => {
                    return result
                        .map(|mounted| *mounted)
                        .map_err(|failure| failure.reason);
                }
                MountTransition::DiscoverExternalJournal {
                    requirement,
                    suspended,
                } => {
                    let length =
                        u64::try_from(self.journal.len()).map_err(|_| Error::DeviceRange)?;
                    let mut probe = Box::try_new(ExternalJournalProbeOperation::new(
                        requirement,
                        DeviceLength::from_bytes(length),
                    ))
                    .map_err(|_| Error::OutOfMemory)?
                    .advance(StorageEvent::Admitted);
                    let journal = loop {
                        probe = match probe {
                            ExternalJournalProbeTransition::SubmitLower { request, suspended } => {
                                suspended.advance(StorageEvent::StorageCompleted(
                                    self.complete(request)?,
                                ))
                            }
                            ExternalJournalProbeTransition::Complete(result) => match result? {
                                ExternalJournalProbeOutcome::Match(journal) => break journal,
                                ExternalJournalProbeOutcome::Mismatch => {
                                    return Err(Error::UnsupportedJournal);
                                }
                            },
                        };
                    };
                    observe(self, MountBoundary::JournalValidated, &mut millis)?;
                    suspended.attach_external_journal(
                        journal,
                        journal_access,
                        ext4_core::MmpTime::new(millis, unix_seconds),
                    )
                }
            };
        }
    }

    /// Completes one request and hands its completion to the matching suspended transfer.
    ///
    /// # Errors
    /// Propagates fixture errors and any rejection of the completion by the pending transfer.
    pub(super) fn transfer<N>(
        &mut self,
        (request, pending): (StorageRequest, PendingStorageTransfer<N>),
    ) -> Result<N> {
        pending.complete(self.complete(request)?)
    }

    /// With the external fixture a transaction starts with one filesystem fence, which makes the
    /// file data of every gathered mutation durable before any log write.
    pub(super) fn filesystem_fence<N>(
        &mut self,
        sequence: StorageRequestSequence<N>,
    ) -> Result<StorageRequestSequence<N>> {
        let StorageRequestSequenceStep::Submit {
            request:
                request @ StorageRequest::Flush {
                    target: StorageTarget::Filesystem,
                },
            suspended,
        } = sequence.advance()
        else {
            return Err(Error::DeviceIo);
        };
        suspended.complete(self.complete(request)?)
    }

    /// Completes the file data writes of one mutation and rejects any other transfer.
    pub(super) fn ordered_data<N>(
        &mut self,
        mut sequence: StorageRequestSequence<N>,
        mut observe: impl FnMut(ByteOffset, &[u8]) -> Result<()>,
    ) -> Result<N> {
        loop {
            match sequence.advance() {
                StorageRequestSequenceStep::Submit { request, suspended } => {
                    let StorageRequest::Write {
                        target: StorageTarget::Filesystem,
                        offset,
                        buffer,
                    } = &request
                    else {
                        return Err(Error::DeviceIo);
                    };
                    observe(*offset, buffer)?;
                    sequence = suspended.complete(self.complete(request)?)?;
                }
                StorageRequestSequenceStep::Finished(next) => return Ok(next),
            }
        }
    }

    /// Drives a request sequence in submission order until it yields the next protocol state.
    ///
    /// # Errors
    /// Stops at the first transfer or completion error without advancing to later requests.
    pub(super) fn sequence<N>(&mut self, mut sequence: StorageRequestSequence<N>) -> Result<N> {
        loop {
            match sequence.advance() {
                StorageRequestSequenceStep::Submit { request, suspended } => {
                    sequence = suspended.complete(self.complete(request)?)?;
                }
                StorageRequestSequenceStep::Finished(next) => return Ok(next),
            }
        }
    }

    /// Drives one transaction from its log writes to a durable commit record.
    pub(super) fn log(
        &mut self,
        transaction: StorageRequestSequence<JournalPayloadDurability>,
    ) -> Result<CommittedTransaction> {
        let payload = self.sequence(transaction)?;
        let commit_record = self.transfer(payload.submit())?;
        let durability = self.transfer(commit_record.submit())?;
        let (request, pending) = durability.submit();
        pending.complete(self.complete(request)?)
    }

    /// Drives one checkpoint from its home writes to a durable log retirement.
    pub(super) fn write_homes(
        &mut self,
        checkpoint: StorageRequestSequence<HomeBlockDurability>,
    ) -> Result<CheckpointPublication> {
        let home = self.sequence(checkpoint)?;
        match self.transfer(home.submit())? {
            HomeBlockCompletion::Checkpointed(publication) => Ok(publication),
            HomeBlockCompletion::Retire(record) => {
                let durability = self.transfer(record.submit())?;
                let (request, pending) = durability.submit();
                pending.complete(self.complete(request)?)
            }
        }
    }

    /// Reruns the mutation callback after each suspended read against the supplied epoch.
    /// Only the final pass contributes the result paired with the resolved mutation.
    ///
    /// # Errors
    /// Propagates pass setup, I/O or resolution failures and rejects a missing callback result.
    pub(super) fn resolve_change<F, R>(
        &mut self,
        profile: &MountedProfile,
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        ticket: u64,
        crypto: &mut dyn CryptographicOperation,
        mutate: F,
    ) -> Result<(ResolvedMutation, R)>
    where
        F: for<'storage, 'epoch, 'crypto> FnMut(
            &mut MutationResolvePass<'storage, 'epoch, 'crypto>,
        ) -> Result<R>,
    {
        let (resolution, output) =
            self.resolve(profile, epoch, coordinator, ticket, crypto, mutate)?;
        let MutationResolution::Changed(change) = resolution else {
            return Err(Error::DeviceIo);
        };
        Ok((change, output))
    }

    /// Reruns the mutation callback after each suspended read against the supplied epoch.
    /// Only the final pass contributes the result paired with the resolved mutation.
    ///
    /// # Errors
    /// Propagates pass setup, I/O or resolution failures and rejects a missing callback result.
    pub(super) fn resolve<F, R>(
        &mut self,
        profile: &MountedProfile,
        epoch: &CommittedEpoch,
        coordinator: &MutationCoordinatorState,
        ticket: u64,
        crypto: &mut dyn CryptographicOperation,
        mut mutate: F,
    ) -> Result<(MutationResolution, R)>
    where
        F: for<'storage, 'epoch, 'crypto> FnMut(
            &mut MutationResolvePass<'storage, 'epoch, 'crypto>,
        ) -> Result<R>,
    {
        let mut operation = MutationResolveOperation::new(profile);
        let mut event = StorageEvent::Admitted;
        let mut cache = MetadataCache::default();
        loop {
            let mut ready = operation.accept(event)?;
            let mut output = None;
            let result = {
                let mut pass = ready.begin_pass(
                    coordinator.mutation_context(cache.access(epoch))?,
                    Ext4Timestamp::from_seconds(2),
                    crypto,
                )?;
                mutate(&mut pass).and_then(|value| {
                    output = Some(value);
                    pass.resolve(ticket, coordinator)
                })
            };
            match ready.finish(result) {
                MutationResolveTransition::SubmitLower { request, suspended } => {
                    event = StorageEvent::StorageCompleted(self.complete(request)?);
                    operation = suspended;
                }
                MutationResolveTransition::Complete(result) => {
                    return Ok((result?, output.ok_or(Error::DeviceIo)?));
                }
            }
        }
    }
}

/// One mount owns current publication, coordinator, and storage independently.
pub(super) struct Fixture {
    pub(super) disk: Disk,
    pub(super) profile: MountedProfile,
    pub(super) epoch: CommittedEpoch,
    pub(super) coordinator: MutationCoordinatorState,
    pub(super) cache: MetadataCache,
    /// Operation-owned provider; plaintext tests reject unexpected cipher execution.
    pub(super) crypto: Box<dyn CryptographicOperation>,
    pub(super) a: FileNodeId,
    pub(super) b: FileNodeId,
}

impl Fixture {
    /// Replaces mount-local state with independently recovered storage state.
    /// # Errors
    /// Returns mount recovery or cache allocation failure.
    pub(super) fn remount(&mut self) -> Result<()> {
        let (profile, epoch, coordinator, _mmp) =
            self.disk.mount(MountAccess::ReadWrite)?.into_parts();
        self.profile = profile;
        self.cache = MetadataCache::try_new(&epoch)?;
        self.epoch = epoch;
        self.coordinator = coordinator;
        Ok(())
    }
    /// Publishes mount-local key state without passing any request to the disk executor.
    /// # Errors
    /// Returns stale authority or allocation failure before publication.
    pub(super) fn publish_keys(&mut self, change: ResolvedKeyChange) -> Result<()> {
        let ticket = change.observed_resources().ticket();
        self.epoch = change
            .reserve(self.coordinator.grant_intent(ticket), &self.coordinator)?
            .publish(&mut self.coordinator, &self.epoch)?;
        self.cache.publish(&self.epoch);
        Ok(())
    }

    /// Takes the resource intents of a resolved mutation.
    /// # Errors
    /// Returns a conflict with a later publication.
    pub(super) fn reserve(&mut self, resolved: ResolvedMutation) -> Result<ReservedMutation> {
        let ticket = resolved.observed_resources().ticket();
        resolved.reserve(self.coordinator.grant_intent(ticket), &self.coordinator)
    }

    /// Prepares the file data writes of a mutation that no logged image may block.
    /// # Errors
    /// Returns preparation failure, or `DeviceIo` if the data first needs a checkpoint.
    pub(super) fn prepare_writes(
        &mut self,
        reserved: ReservedMutation,
        receiver: Option<&RetainedLinkIdentity>,
    ) -> Result<(StorageRequestSequence<WrittenMutation>, DataWriteLease)> {
        match reserved.prepare_writes(
            receiver,
            &mut self.coordinator,
            &self.epoch,
            &mut self.cache,
        )? {
            WriteAdmission::Prepared { sequence, lease } => Ok((sequence, lease)),
            WriteAdmission::AwaitCheckpoint(_) => Err(Error::DeviceIo),
        }
    }

    /// Publishes a mutation whose data writes have finished, committing a full transaction first.
    /// # Errors
    /// Returns acceptance failure or a failed commit of the preceding mutations.
    pub(super) fn join(
        &mut self,
        mut written: WrittenMutation,
        mut lease: DataWriteLease,
    ) -> Result<Option<RetainedNode>> {
        loop {
            match written.accept(lease, &mut self.coordinator, &self.epoch)? {
                Acceptance::Accepted(accepted) => {
                    self.epoch = accepted.epoch;
                    self.cache.publish(&self.epoch);
                    return Ok(accepted.retained);
                }
                Acceptance::Full {
                    mutation,
                    lease: held,
                } => {
                    written = mutation;
                    lease = held;
                    self.commit()?;
                }
            }
        }
    }

    /// Writes the data of a reserved mutation and publishes it in memory only.
    /// # Errors
    /// Returns preparation, storage or acceptance failure.
    pub(super) fn accept(
        &mut self,
        mut reserved: ReservedMutation,
        receiver: Option<&RetainedLinkIdentity>,
    ) -> Result<Option<RetainedNode>> {
        loop {
            match reserved.prepare_writes(
                receiver,
                &mut self.coordinator,
                &self.epoch,
                &mut self.cache,
            )? {
                WriteAdmission::Prepared { sequence, lease } => {
                    let written = self.disk.sequence(sequence)?;
                    return self.join(written, lease);
                }
                WriteAdmission::AwaitCheckpoint(waiting) => {
                    self.checkpoint()?;
                    reserved = waiting;
                }
            }
        }
    }

    /// Accepts an ordinary mutation and moves it to its home blocks.
    /// # Errors
    /// Returns acceptance, commit or checkpoint failure.
    pub(super) fn apply(&mut self, reserved: ReservedMutation) -> Result<()> {
        self.accept(reserved, None)?;
        self.checkpoint()
    }

    /// Starts the next transaction of the running mutations.
    /// # Errors
    /// Returns preparation failure, or `DeviceIo` if no commit is due.
    pub(super) fn start_commit(
        &mut self,
    ) -> Result<StorageRequestSequence<JournalPayloadDurability>> {
        let goal = JournalGoal::Committed(self.epoch.sequence());
        match self.coordinator.advance_journal(goal, &self.epoch)? {
            JournalWork::Commit(transaction) => Ok(transaction),
            _ => Err(Error::DeviceIo),
        }
    }

    /// Starts moving the committed images home.
    /// # Errors
    /// Returns preparation failure, or `DeviceIo` if running mutations need a commit first.
    pub(super) fn start_checkpoint(
        &mut self,
    ) -> Result<StorageRequestSequence<HomeBlockDurability>> {
        let goal = JournalGoal::Checkpointed(self.epoch.sequence());
        match self.coordinator.advance_journal(goal, &self.epoch)? {
            JournalWork::Checkpoint(checkpoint) => Ok(checkpoint),
            _ => Err(Error::DeviceIo),
        }
    }

    /// Makes every accepted mutation survive a crash.
    /// # Errors
    /// Returns a failed journal step.
    pub(super) fn commit(&mut self) -> Result<()> {
        self.reach(JournalGoal::Committed(self.epoch.sequence()))
    }

    /// Moves every accepted mutation to its home blocks.
    /// # Errors
    /// Returns a failed journal step.
    pub(super) fn checkpoint(&mut self) -> Result<()> {
        self.reach(JournalGoal::Checkpointed(self.epoch.sequence()))
    }

    /// Performs every journal step that a goal needs.
    /// # Errors
    /// Returns preparation, storage or publication failure.
    fn reach(&mut self, goal: JournalGoal) -> Result<()> {
        loop {
            match self.coordinator.advance_journal(goal, &self.epoch)? {
                JournalWork::Reached => return Ok(()),
                JournalWork::Busy => return Err(Error::ClusterReferenceConflict),
                JournalWork::Commit(transaction) => {
                    self.disk.log(transaction)?.publish(&mut self.coordinator)?
                }
                JournalWork::Checkpoint(checkpoint) => {
                    let publication = self.disk.write_homes(checkpoint)?;
                    self.epoch = publication
                        .publish(&mut self.coordinator, &self.epoch)
                        .map_err(|(error, _publication)| error)?;
                    self.cache.publish(&self.epoch);
                }
            }
        }
    }

    /// Reads through the production completion-driven boundary without staging a mutation.
    /// # Errors
    /// Returns read admission, storage, or requested-domain failures.
    pub(super) fn read<F, R>(&mut self, mut read: F) -> Result<R>
    where
        F: for<'pass, 'storage, 'epoch> FnMut(
            &mut EpochReadPass<'pass, 'storage, 'epoch>,
        ) -> Result<R>,
    {
        let mut operation = EpochReadOperation::new(&self.profile);
        let mut event = StorageEvent::Admitted;
        loop {
            match operation.run(
                event,
                self.coordinator
                    .read_context(self.cache.access(&self.epoch))?,
                self.crypto.as_mut(),
                |pass| read(pass),
            ) {
                ReadTransition::SubmitLower { request, suspended } => {
                    event = StorageEvent::StorageCompleted(self.disk.complete(request)?);
                    operation = suspended;
                }
                ReadTransition::Complete(result) => return result,
            }
        }
    }

    /// Mounts the bundled disk and commits the one-byte files `concurrent-a` and `concurrent-b`.
    ///
    /// # Errors
    /// Propagates mount, file creation, write, commit and fixture allocation failures.
    pub(super) fn new() -> Result<Self> {
        Self::from_disk(Disk::fixture())
    }

    /// Mounts and populates an independently selected disk image.
    /// # Errors
    /// Returns fixture mount, namespace, payload or commit failure.
    pub(super) fn from_disk(mut disk: Disk) -> Result<Self> {
        let (profile, epoch, mut coordinator, _mmp) =
            disk.mount(MountAccess::ReadWrite)?.into_parts();
        let ticket = coordinator.admit_mutation()?;
        let (resolved, (a, b)) = disk.resolve_change(
            &profile,
            &epoch,
            &coordinator,
            ticket,
            &mut PlainCrypto,
            |pass| {
                let root = pass.directory(DirectoryNodeId::ROOT)?;
                let metadata = NewFileMetadata::new(
                    Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000)),
                    Ext4Permissions::new(0o644)?,
                );
                let a = pass.create_file(root, &Ext4Name::new(b"concurrent-a")?, metadata)?;
                let b = pass.create_file(root, &Ext4Name::new(b"concurrent-b")?, metadata)?;
                pass.write_file_range(a, FileOffset::ZERO, b"a")?;
                pass.write_file_range(b, FileOffset::ZERO, b"b")?;
                Ok((a.id(), b.id()))
            },
        )?;
        let mut fixture = Self {
            disk,
            profile,
            cache: MetadataCache::try_new(&epoch)?,
            epoch,
            coordinator,
            crypto: Box::try_new(PlainCrypto).map_err(|_| Error::OutOfMemory)?,
            a,
            b,
        };
        let reserved = fixture.reserve(resolved)?;
        fixture.apply(reserved)?;
        Ok(fixture)
    }

    /// Runs an ordinary mutation on the fixture and moves it to its home blocks.
    ///
    /// # Errors
    /// Returns admission, resolution, reservation or journal errors without retrying a write.
    pub(super) fn mutate<F, R>(&mut self, mutate: F) -> Result<R>
    where
        F: for<'storage, 'epoch, 'crypto> FnMut(
            &mut MutationResolvePass<'storage, 'epoch, 'crypto>,
        ) -> Result<R>,
    {
        let output = self.edit(mutate)?;
        self.checkpoint()?;
        Ok(output)
    }

    /// Runs an ordinary mutation that only joins the running transaction.
    ///
    /// # Errors
    /// Returns admission, resolution, reservation or acceptance errors.
    pub(super) fn edit<F, R>(&mut self, mutate: F) -> Result<R>
    where
        F: for<'storage, 'epoch, 'crypto> FnMut(
            &mut MutationResolvePass<'storage, 'epoch, 'crypto>,
        ) -> Result<R>,
    {
        let ticket = self.coordinator.admit_mutation()?;
        let (resolved, output) = self.disk.resolve(
            &self.profile,
            &self.epoch,
            &self.coordinator,
            ticket,
            self.crypto.as_mut(),
            mutate,
        )?;
        if let MutationResolution::Changed(resolved) = resolved {
            let reserved = self.reserve(resolved)?;
            self.accept(reserved, None)?;
        }
        Ok(output)
    }

    /// Completes preceding reads but returns the one-byte payload request still outstanding.
    /// The caller controls when the suspended read receives that completion.
    ///
    /// # Errors
    /// Propagates read or fixture failures and returns `DeviceIo` on premature completion.
    pub(super) fn suspend_payload(
        &mut self,
        file: FileNodeId,
        output: &mut [u8; 1],
    ) -> Result<(EpochReadOperation, StorageRequest)> {
        let mut read = EpochReadOperation::new(&self.profile);
        let mut event = StorageEvent::Admitted;
        loop {
            match read.run(
                event,
                self.coordinator
                    .read_context(self.cache.access(&self.epoch))?,
                self.crypto.as_mut(),
                |pass| pass.read_file(file, FileOffset::ZERO, output),
            ) {
                ReadTransition::SubmitLower { request, suspended } if request.byte_count() == 1 => {
                    return Ok((suspended, request));
                }
                ReadTransition::SubmitLower { request, suspended } => {
                    event = StorageEvent::StorageCompleted(self.disk.complete(request)?);
                    read = suspended;
                }
                ReadTransition::Complete(result) => {
                    result?;
                    return Err(Error::DeviceIo);
                }
            }
        }
    }
}

/// Independent owner shared by namespace fixtures.
pub(super) fn namespace_owner() -> Ext4Owner {
    Ext4Owner::new(Ext4Uid::from_u32(1000), Ext4Gid::from_u32(1000))
}

/// Independent reflected CRC32C for fixture field encoding.
pub(super) fn fixture_crc32c(mut state: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        state ^= u32::from(*byte);
        for _ in 0..8 {
            state = (state >> 1) ^ (0x82f6_3b78 & 0_u32.wrapping_sub(state & 1));
        }
    }
    state
}

/// Reads a little-endian fixture field independently of the production parser.
/// # Errors
/// An overflowing field end yields `ArithmeticOverflow` and a missing four-byte range yields
/// `DeviceRange`. The fixed-array conversion maps a width mismatch to `TruncatedStructure`.
pub(super) fn fixture_u32(image: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or(Error::ArithmeticOverflow)?;
    Ok(u32::from_le_bytes(
        image
            .get(offset..end)
            .ok_or(Error::DeviceRange)?
            .try_into()
            .map_err(|_| Error::TruncatedStructure)?,
    ))
}

/// Computes a group-zero inode offset using this fixture's 4 KiB blocks and 256-byte records.
/// The caller must check the resulting range before indexing the image.
/// # Errors
/// Propagates failure to read the table pointer and rejects a zero inode or offset arithmetic
/// overflow. It does not check the inode number against the group size.
pub(super) fn fixture_inode_offset(disk: &Disk, node: NodeId) -> Result<usize> {
    let table = usize::try_from(fixture_u32(&disk.filesystem, 4104)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let slot = usize::try_from(
        node.inode()
            .as_u32()
            .checked_sub(1)
            .ok_or(Error::InvalidInode)?,
    )
    .map_err(|_| Error::ArithmeticOverflow)?;
    table
        .checked_mul(4096)
        .and_then(|base| {
            slot.checked_mul(256)
                .and_then(|delta| base.checked_add(delta))
        })
        .ok_or(Error::ArithmeticOverflow)
}
