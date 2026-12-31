//! Portable random-read measurement over an externally generated ext4 image.
//!
//! The test is ignored by default. `EXT4_RANDOM_READ_IMAGE` names a clean image with an
//! internal journal and `EXT4_RANDOM_READ_FILE` a root-directory regular file. When
//! `EXT4_RANDOM_READ_ORACLE` names a host copy of that file, its size and sampled contents
//! must match. Every sample checks its EOF-clipped length even without a host copy.
//! Each run reports lower requests, resolve passes and the sum of read durations for
//! a fixed pseudo-random sequence. Offset selection and verification are untimed.

#![feature(allocator_ext)]
#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated failures"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while setup propagates through `?`"
)]

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::{num::NonZeroU64, time::Duration};
use ext4_core::*;
use std::time::Instant;

/// Host stand-in for lower storage; it counts requests and bytes without caching anything.
struct Image {
    /// Complete filesystem bytes.
    bytes: Vec<u8>,
    /// Submitted lower read requests.
    reads: u64,
    /// Bytes transferred by those requests.
    read_bytes: u64,
}

impl Image {
    /// Completes one read against the in-memory image.
    /// # Errors
    /// Rejects writes, flushes, external journal access and out-of-range transfers.
    fn complete(&mut self, mut request: StorageRequest) -> Result<StorageCompletion> {
        if request.target() != StorageTarget::Filesystem {
            return Err(Error::DeviceIo);
        }
        let StorageRequest::Read { offset, buffer, .. } = &mut request else {
            return Err(Error::DeviceIo);
        };
        let start = usize::try_from(offset.get()).map_err(|_| Error::DeviceRange)?;
        let end = start.checked_add(buffer.len()).ok_or(Error::DeviceRange)?;
        let source = self.bytes.get(start..end).ok_or(Error::DeviceRange)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the checked image range is constructed with the exact request buffer length"
        )]
        buffer.copy_from_slice(source);
        self.reads = self.reads.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        self.read_bytes = self
            .read_bytes
            .checked_add(u64::try_from(buffer.len()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
        let length = request.byte_count();
        Ok(StorageCompletion::success(
            CompletedStorageTransfer::from_request(request),
            length,
        ))
    }
}

/// Plaintext images never invoke a cipher.
#[derive(Debug)]
struct NoCrypto;

impl CryptographicOperation for NoCrypto {
    fn fill_random(&mut self, _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
    }
    fn hkdf_sha512(&mut self, _: &[u8], _: &[u8], _: &mut [u8]) -> Result<()> {
        Err(Error::CryptographicFailure)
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
    fn sha256(&mut self, _: &[u8]) -> Result<[u8; 32]> {
        Err(Error::CryptographicFailure)
    }
    fn sha512(&mut self, _: &[u8]) -> Result<[u8; 64]> {
        Err(Error::CryptographicFailure)
    }
}

/// Read-only mounted state for the measurement.
struct Mounted {
    /// Lower storage and its counters.
    image: Image,
    /// Mounted read profile.
    profile: MountedProfile,
    /// Current committed epoch.
    epoch: CommittedEpoch,
    /// Session authority.
    coordinator: MutationCoordinatorState,
    /// Production metadata cache.
    cache: MetadataCache,
}

impl Mounted {
    /// Mounts the image read-only without loading its journal.
    /// # Errors
    /// Propagates probe, mount and cache allocation failures.
    fn mount(bytes: Vec<u8>) -> Result<Self> {
        let mut image = Image {
            bytes,
            reads: 0,
            read_bytes: 0,
        };
        let length = u64::try_from(image.bytes.len()).map_err(|_| Error::DeviceRange)?;
        let mut probe = Box::try_new(MountProbeOperation::new(DeviceLength::from_bytes(length)))
            .map_err(|_| Error::OutOfMemory)?
            .advance(StorageEvent::Admitted);
        let prepared = loop {
            probe = match probe {
                MountProbeTransition::SubmitLower { request, suspended } => {
                    suspended.advance(StorageEvent::StorageCompleted(image.complete(request)?))
                }
                MountProbeTransition::Complete(result) => break result?,
            };
        };
        let now = MmpTime::new(0, 0);
        let mut step = Box::try_new(prepared.start(
            FscryptKeySet::empty(),
            MountAccess::ReadOnly {
                recovery: ReadOnlyRecovery::NoLoad,
            },
            DeviceWriteAccess::ReadOnly,
            MmpOwner::new([0x65; 16])?,
            now,
        )?)
        .map_err(|_| Error::OutOfMemory)?
        .advance(MountEvent::Admitted, now);
        let mounted = loop {
            step = match step {
                MountTransition::SubmitLower { request, suspended }
                | MountTransition::SubmitOwnership { request, suspended } => {
                    suspended.advance(MountEvent::StorageCompleted(image.complete(request)?), now)
                }
                MountTransition::WaitForTimer { suspended, .. } => {
                    suspended.advance(MountEvent::TimerElapsed, now)
                }
                MountTransition::Complete(result) => {
                    break result.map_err(|failure| failure.reason)?;
                }
                MountTransition::DiscoverExternalJournal { .. } => {
                    return Err(Error::UnsupportedJournal);
                }
            };
        };
        let (profile, epoch, coordinator, _mmp) = mounted.into_parts();
        let cache = MetadataCache::try_new(&epoch)?;
        image.reads = 0;
        image.read_bytes = 0;
        Ok(Self {
            image,
            profile,
            epoch,
            coordinator,
            cache,
        })
    }

    /// Runs one read operation to completion, returning its result and pass count.
    /// # Errors
    /// Returns admission, storage or requested-domain failures.
    fn read<F, R>(&mut self, mut read: F) -> Result<(R, u64)>
    where
        F: for<'pass, 'storage, 'epoch> FnMut(
            &mut EpochReadPass<'pass, 'storage, 'epoch>,
        ) -> Result<R>,
    {
        let mut operation = EpochReadOperation::new(&self.profile);
        let mut event = StorageEvent::Admitted;
        let mut passes = 0_u64;
        loop {
            passes = passes.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            match operation.run(
                event,
                self.coordinator
                    .read_context(self.cache.access(&self.epoch))?,
                &mut NoCrypto,
                |pass| read(pass),
            ) {
                ReadTransition::SubmitLower {
                    request,
                    mut suspended,
                } => {
                    // Service the entire admitted group in memory before the next
                    // pass. Every transfer is counted, including peers. The elapsed
                    // time does not model concurrent device service.
                    for _ in 0..suspended.reserve_peers(512) {
                        let (peer, transfer) = suspended.issue_peer(512).ok_or(Error::DeviceIo)?;
                        suspended.join_peer(peer, self.image.complete(transfer)?);
                    }
                    event = StorageEvent::StorageCompleted(self.image.complete(request)?);
                    operation = suspended;
                }
                ReadTransition::Complete(result) => return Ok((result?, passes)),
            }
        }
    }
}

/// Deterministic `SplitMix64` sequence, independent of the host.
struct Sequence(u64);

impl Sequence {
    /// Returns the next 64-bit value.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

/// Reads one environment variable, or `None` when it is absent.
fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Parses an optional numeric environment variable.
/// # Errors
/// Rejects a value that is present but not a decimal integer.
fn number(name: &str, default: u64) -> Result<u64> {
    variable(name).map_or(Ok(default), |value| {
        value.parse().map_err(|_| Error::DeviceRange)
    })
}

/// Every aligned start strictly before EOF is eligible, even for a partial last read.
fn aligned_slots(size: u64, alignment: NonZeroU64) -> Result<NonZeroU64> {
    NonZeroU64::new(size.div_ceil(alignment.get())).ok_or(Error::DeviceRange)
}

#[test]
fn aligned_starts_stop_before_eof() -> Result<()> {
    let alignment = NonZeroU64::new(4096).ok_or(Error::DeviceRange)?;
    assert_eq!(aligned_slots(0, alignment), Err(Error::DeviceRange));
    assert_eq!(aligned_slots(1024, alignment)?.get(), 1);
    assert_eq!(aligned_slots(4096, alignment)?.get(), 1);
    assert_eq!(aligned_slots(4097, alignment)?.get(), 2);
    assert_eq!(aligned_slots(u64::MAX, NonZeroU64::MIN)?.get(), u64::MAX);
    Ok(())
}

/// The expected range comes from the inode and request, independently of the returned count.
fn verify_sample(
    size: u64,
    offset: u64,
    output: &[u8],
    read: ReadBytes,
    oracle: Option<&[u8]>,
) -> Result<()> {
    let remaining = size.checked_sub(offset).ok_or(Error::DeviceRange)?;
    let width = u64::try_from(output.len()).map_err(|_| Error::ArithmeticOverflow)?;
    let expected = usize::try_from(remaining.min(width)).map_err(|_| Error::ArithmeticOverflow)?;
    assert_eq!(
        read.as_usize(),
        expected,
        "unexpected read length at offset {offset}"
    );
    if let Some(oracle) = oracle {
        let start = usize::try_from(offset).map_err(|_| Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(expected)
            .ok_or(Error::ArithmeticOverflow)?;
        assert_eq!(
            output.get(..expected).ok_or(Error::DeviceRange)?,
            oracle.get(start..end).ok_or(Error::DeviceRange)?,
            "content mismatch at offset {offset}"
        );
    }
    Ok(())
}

#[test]
fn eof_clips_only_the_expected_suffix() -> Result<()> {
    verify_sample(5, 3, b"deXX", ReadBytes::from_usize(2), Some(b"abcde"))?;
    verify_sample(5, 5, b"XXXX", ReadBytes::from_usize(0), None)
}

#[test]
#[should_panic(expected = "unexpected read length")]
fn matching_prefix_does_not_excuse_a_short_read() {
    assert_eq!(
        verify_sample(5, 1, b"bcXX", ReadBytes::from_usize(2), Some(b"abcde")),
        Ok(())
    );
}

#[test]
#[ignore = "requires EXT4_RANDOM_READ_IMAGE and EXT4_RANDOM_READ_FILE"]
fn random_reads_over_an_external_image() -> Result<()> {
    let image = variable("EXT4_RANDOM_READ_IMAGE").ok_or(Error::DeviceRange)?;
    let name = variable("EXT4_RANDOM_READ_FILE").ok_or(Error::DeviceRange)?;
    let oracle = std::env::var_os("EXT4_RANDOM_READ_ORACLE")
        .map(std::fs::read)
        .transpose()
        .map_err(|_| Error::DeviceIo)?;
    let count = number("EXT4_RANDOM_READ_COUNT", 20_000)?;
    let width = usize::try_from(number("EXT4_RANDOM_READ_BYTES", 4096)?)
        .map_err(|_| Error::ArithmeticOverflow)?;
    let alignment =
        NonZeroU64::new(number("EXT4_RANDOM_READ_ALIGN", 4096)?).unwrap_or(NonZeroU64::MIN);

    let mut mounted = Mounted::mount(std::fs::read(image).map_err(|_| Error::DeviceIo)?)?;
    let name = Ext4Name::new(name.as_bytes())?;
    let (lookup, _) = mounted.read(|pass| pass.lookup_child(DirectoryNodeId::ROOT, &name))?;
    let ChildLookup::Found(child) = lookup else {
        return Err(Error::DeviceRange);
    };
    let NodeId::File(file) = *child.node() else {
        return Err(Error::DeviceRange);
    };
    let (size, _) = mounted.read(|pass| Ok(pass.load_file(file)?.size()))?;
    if let Some(bytes) = &oracle {
        assert_eq!(
            u64::try_from(bytes.len()).map_err(|_| Error::ArithmeticOverflow)?,
            size.bytes(),
            "oracle size differs from the inode size"
        );
    }
    let slots = aligned_slots(size.bytes(), alignment)?;

    let mut out = vec![0_u8; width];
    let mut sequence = Sequence(0x0123_4567_89ab_cdef);
    let mut passes = 0_u64;
    let mut returned = 0_u64;
    let lower_before = mounted.image.reads;
    let bytes_before = mounted.image.read_bytes;
    let mut elapsed = Duration::ZERO;
    for _ in 0..count {
        let slot = sequence.next() % slots;
        let offset = slot
            .checked_mul(alignment.get())
            .ok_or(Error::ArithmeticOverflow)?;
        let started = Instant::now();
        let (read, used) =
            mounted.read(|pass| pass.read_file(file, FileOffset::from_bytes(offset), &mut out))?;
        elapsed = elapsed
            .checked_add(started.elapsed())
            .ok_or(Error::ArithmeticOverflow)?;
        passes = passes.checked_add(used).ok_or(Error::ArithmeticOverflow)?;
        verify_sample(size.bytes(), offset, &out, read, oracle.as_deref())?;
        returned = returned
            .checked_add(u64::try_from(read.as_usize()).map_err(|_| Error::ArithmeticOverflow)?)
            .ok_or(Error::ArithmeticOverflow)?;
    }
    let lower = mounted
        .image
        .reads
        .checked_sub(lower_before)
        .ok_or(Error::ArithmeticOverflow)?;
    let bytes = mounted
        .image
        .read_bytes
        .checked_sub(bytes_before)
        .ok_or(Error::ArithmeticOverflow)?;
    let per_read = elapsed
        .checked_div(u32::try_from(count).map_err(|_| Error::ArithmeticOverflow)?)
        .ok_or(Error::ArithmeticOverflow)?;
    let amplification_milli = bytes
        .checked_mul(1000)
        .and_then(|scaled| scaled.checked_div(returned))
        .ok_or(Error::ArithmeticOverflow)?;
    println!(
        "reads={count} returned_bytes={returned} amplification_milli={amplification_milli} width={width} lower_requests={lower} lower_bytes={bytes} passes={passes} elapsed={elapsed:?} per_read={per_read:?}"
    );
    Ok(())
}
