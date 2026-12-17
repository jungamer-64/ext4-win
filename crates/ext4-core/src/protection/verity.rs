//! fs-verity descriptor and Merkle tree domain.

use alloc::vec::Vec;

use crate::disk::block::BlockSize;
use crate::disk_format::inode::FileSize;
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use crate::protection::crypto::CryptographicOperation;

/// Serialized Linux `struct fsverity_descriptor` size without signature bytes.
pub const FSVERITY_DESCRIPTOR_BYTES: usize = 256;
/// Minimum fs-verity Merkle/data block size.
pub const FSVERITY_MIN_BLOCK_BYTES: u32 = 1024;
/// Maximum block size representable by the descriptor's log2 field in this domain.
pub const FSVERITY_MAX_BLOCK_BYTES: u32 = 65_536;
/// ext4 stores verity metadata after padding file data to a 64 KiB boundary.
pub const EXT4_VERITY_METADATA_ALIGNMENT_BYTES: u64 = 65_536;

/// Linux fs-verity descriptor version.
const FSVERITY_DESCRIPTOR_VERSION: u8 = 1;
/// Linux fs-verity SHA-256 algorithm id.
const FSVERITY_HASH_ALG_SHA256: u8 = 1;
/// Linux fs-verity SHA-512 algorithm id.
const FSVERITY_HASH_ALG_SHA512: u8 = 2;
/// Maximum fs-verity digest bytes stored in descriptor fields.
const FSVERITY_MAX_DIGEST_BYTES: usize = 64;
/// Maximum fs-verity salt bytes stored in descriptor fields.
const FSVERITY_MAX_SALT_BYTES: usize = 32;
/// Maximum builtin signature bytes accepted by Linux fs-verity UAPI.
pub const FSVERITY_MAX_SIGNATURE_BYTES: usize = 16_128;
/// Offset of descriptor version.
const DESCRIPTOR_VERSION_OFFSET: usize = 0;
/// Offset of descriptor hash algorithm.
const DESCRIPTOR_HASH_ALGORITHM_OFFSET: usize = 1;
/// Offset of descriptor log2 block size.
const DESCRIPTOR_LOG_BLOCKSIZE_OFFSET: usize = 2;
/// Offset of descriptor salt size.
const DESCRIPTOR_SALT_SIZE_OFFSET: usize = 3;
/// Offset of the appended signature byte count in the on-disk descriptor.
const DESCRIPTOR_SIGNATURE_SIZE_OFFSET: usize = 4;
/// Offset of descriptor data size.
const DESCRIPTOR_DATA_SIZE_OFFSET: usize = 8;
/// Offset of descriptor root hash bytes.
const DESCRIPTOR_ROOT_HASH_OFFSET: usize = 16;
/// Offset of descriptor salt bytes.
const DESCRIPTOR_SALT_OFFSET: usize = 80;
/// Offset of descriptor trailing reserved bytes.
const DESCRIPTOR_RESERVED_OFFSET: usize = 112;
/// Size of descriptor trailing reserved bytes.
const DESCRIPTOR_RESERVED_BYTES: usize = 144;

/// ext4 post-EOF fs-verity metadata layout for one inode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ext4VerityMetadataLayout {
    /// Byte offset where the Merkle tree starts in the inode payload stream.
    merkle_tree_offset: u64,
    /// Serialized Merkle tree byte count.
    merkle_tree_bytes: u64,
    /// Byte offset where the descriptor plus optional signature starts.
    descriptor_offset: u64,
    /// Descriptor plus optional signature byte count.
    descriptor_bytes: u32,
    /// Byte offset of the little-endian descriptor-size tail.
    descriptor_size_offset: u64,
    /// First byte after all ext4 verity metadata.
    metadata_end: u64,
}

use crate::disk::endian::{DiskOffset, put_le_u32};
impl Ext4VerityMetadataLayout {
    /// Extends the serialized Merkle tree into the ext4 post-EOF verity metadata image.
    /// # Errors
    ///
    /// Returns allocation errors, inconsistent layout offsets or out-of-range metadata slices.
    pub(crate) fn encode_image(self, mut image: Vec<u8>, descriptor: &[u8]) -> Result<Vec<u8>> {
        let metadata_bytes = usize::try_from(
            self.metadata_end()
                .checked_sub(self.merkle_tree_offset())
                .ok_or(Error::InvalidVerityMetadata)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        // Only the alignment gap, descriptor slot and size tail need initialization.
        let suffix = metadata_bytes
            .checked_sub(image.len())
            .ok_or(Error::InvalidVerityMetadata)?;
        image
            .try_reserve_exact(suffix)
            .map_err(|_| Error::OutOfMemory)?;
        for _ in 0..suffix {
            image.try_push(0)?;
        }
        let descriptor_offset = usize::try_from(
            self.descriptor_offset()
                .checked_sub(self.merkle_tree_offset())
                .ok_or(Error::InvalidVerityMetadata)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        let descriptor_end = descriptor_offset
            .checked_add(descriptor.len())
            .ok_or(Error::ArithmeticOverflow)?;
        memory::copy_exact(
            image
                .get_mut(descriptor_offset..descriptor_end)
                .ok_or(Error::InvalidVerityMetadata)?,
            descriptor,
        )?;
        let tail_offset = usize::try_from(
            self.descriptor_size_offset()
                .checked_sub(self.merkle_tree_offset())
                .ok_or(Error::InvalidVerityMetadata)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?;
        put_le_u32(
            &mut image,
            DiskOffset::new(tail_offset),
            u32::try_from(descriptor.len()).map_err(|_| Error::ArithmeticOverflow)?,
        )?;
        Ok(image)
    }

    /// Computes the ext4 post-EOF fs-verity metadata layout.
    ///
    /// # Errors
    /// Returns an error when sizes overflow or descriptor bytes cannot contain
    /// the fixed Linux `fsverity_descriptor`.
    pub fn new(
        file_size: FileSize,
        filesystem_block_size: BlockSize,
        merkle_tree_bytes: u64,
        descriptor_bytes: u32,
    ) -> Result<Self> {
        let descriptor_bytes_u64 = validated_descriptor_bytes(descriptor_bytes)?;
        let merkle_tree_offset =
            align_up_u64(file_size.bytes(), EXT4_VERITY_METADATA_ALIGNMENT_BYTES)?;
        let tree_end = merkle_tree_offset
            .checked_add(merkle_tree_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let descriptor_offset = align_up_u64(tree_end, u64::from(filesystem_block_size.bytes()))?;
        let descriptor_end = descriptor_offset
            .checked_add(descriptor_bytes_u64)
            .ok_or(Error::ArithmeticOverflow)?;
        let descriptor_size_offset = align_up_u64(
            descriptor_end
                .checked_add(4)
                .ok_or(Error::ArithmeticOverflow)?,
            u64::from(filesystem_block_size.bytes()),
        )?
        .checked_sub(4)
        .ok_or(Error::ArithmeticOverflow)?;
        let metadata_end = descriptor_size_offset
            .checked_add(4)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(Self {
            merkle_tree_offset,
            merkle_tree_bytes,
            descriptor_offset,
            descriptor_bytes,
            descriptor_size_offset,
            metadata_end,
        })
    }

    /// Computes the descriptor offset when only the ext4 metadata end and
    /// descriptor-size tail are known.
    ///
    /// # Errors
    /// Returns an error when the descriptor cannot contain a Linux
    /// `fsverity_descriptor` or the slot arithmetic underflows.
    pub fn descriptor_offset_from_metadata_end(
        filesystem_block_size: BlockSize,
        metadata_end: u64,
        descriptor_bytes: u32,
    ) -> Result<u64> {
        let descriptor_bytes_u64 = validated_descriptor_bytes(descriptor_bytes)?;
        let slot_bytes = align_up_u64(
            descriptor_bytes_u64
                .checked_add(4)
                .ok_or(Error::ArithmeticOverflow)?,
            u64::from(filesystem_block_size.bytes()),
        )?;
        metadata_end
            .checked_sub(slot_bytes)
            .ok_or(Error::InvalidVerityMetadata)
    }

    /// Reconstructs and validates the ext4 metadata layout after the descriptor
    /// has been parsed.
    ///
    /// # Errors
    /// Rejects a descriptor whose data size differs from the file size or a layout whose end
    /// differs from `metadata_end`. Tree sizing and checked layout arithmetic can also fail.
    pub fn from_metadata_end(
        file_size: FileSize,
        filesystem_block_size: BlockSize,
        metadata_end: u64,
        descriptor_bytes: u32,
        descriptor: &FsverityDescriptor,
    ) -> Result<Self> {
        if descriptor.data_size() != file_size.bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        let merkle_tree_bytes = FsverityMerkleTree::stored_tree_bytes_for_descriptor(descriptor)?;
        let layout = Self::new(
            file_size,
            filesystem_block_size,
            merkle_tree_bytes,
            descriptor_bytes,
        )?;
        if layout.metadata_end != metadata_end {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(layout)
    }

    /// Merkle tree byte offset.
    #[must_use]
    pub const fn merkle_tree_offset(self) -> u64 {
        self.merkle_tree_offset
    }

    /// Merkle tree byte count.
    #[must_use]
    pub const fn merkle_tree_bytes(self) -> u64 {
        self.merkle_tree_bytes
    }

    /// Descriptor byte offset.
    #[must_use]
    pub const fn descriptor_offset(self) -> u64 {
        self.descriptor_offset
    }

    /// Descriptor-size tail byte offset.
    #[must_use]
    pub const fn descriptor_size_offset(self) -> u64 {
        self.descriptor_size_offset
    }

    /// First byte after all verity metadata.
    #[must_use]
    pub const fn metadata_end(self) -> u64 {
        self.metadata_end
    }
}

/// fs-verity hash algorithm accepted by this driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsverityHashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl FsverityHashAlgorithm {
    /// Parses a Linux fs-verity hash algorithm id.
    /// # Errors
    ///
    /// Returns an error when the algorithm id is not SHA-256 or SHA-512.
    pub(crate) const fn parse_u8(value: u8) -> Result<Self> {
        match value {
            FSVERITY_HASH_ALG_SHA256 => Ok(Self::Sha256),
            FSVERITY_HASH_ALG_SHA512 => Ok(Self::Sha512),
            _ => Err(Error::InvalidVerityMetadata),
        }
    }

    /// Parses a Linux fs-verity hash algorithm id widened by an ioctl payload.
    ///
    /// # Errors
    /// Returns an error when the algorithm id is not in the supported fs-verity
    /// SHA-256/SHA-512 domain.
    pub const fn parse_u32(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Sha512),
            _ => Err(Error::InvalidVerityMetadata),
        }
    }

    /// Returns the Linux fs-verity hash algorithm id.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Sha256 => FSVERITY_HASH_ALG_SHA256,
            Self::Sha512 => FSVERITY_HASH_ALG_SHA512,
        }
    }

    /// Returns digest length in bytes.
    #[must_use]
    pub const fn digest_bytes(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    /// Returns the hash compression-function input size in bytes.
    const fn compression_input_bytes(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }
}

/// Power-of-two fs-verity Merkle/data block size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FsverityBlockSize {
    /// Block size in bytes.
    bytes: u32,
    /// Base-2 logarithm stored in the descriptor.
    log2: u8,
}

impl FsverityBlockSize {
    /// Creates a validated fs-verity block size.
    ///
    /// # Errors
    /// Returns an error when the block size is not a supported power of two.
    pub fn new(bytes: u32) -> Result<Self> {
        if !bytes.is_power_of_two()
            || !(FSVERITY_MIN_BLOCK_BYTES..=FSVERITY_MAX_BLOCK_BYTES).contains(&bytes)
        {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(Self {
            bytes,
            log2: u8::try_from(bytes.trailing_zeros()).map_err(|_| Error::ArithmeticOverflow)?,
        })
    }

    /// Creates a block size from the descriptor log2 field.
    ///
    /// # Errors
    /// Returns an error when the log2 value is outside this domain.
    pub fn from_log2(log2: u8) -> Result<Self> {
        let bytes = 1_u32
            .checked_shl(u32::from(log2))
            .ok_or(Error::InvalidVerityMetadata)?;
        Self::new(bytes)
    }

    /// Returns the block size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    /// Returns the block size as a host `usize`.
    ///
    /// # Errors
    /// Returns an error when the block size is not representable as `usize`.
    pub fn to_usize(self) -> Result<usize> {
        usize::try_from(self.bytes).map_err(|_| Error::ArithmeticOverflow)
    }

    /// Returns the descriptor log2 value.
    #[must_use]
    pub const fn log2(self) -> u8 {
        self.log2
    }
}

/// fs-verity salt bytes used before every data or tree block hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsveritySalt {
    /// Salt bytes.
    bytes: Vec<u8>,
}

impl FsveritySalt {
    /// Creates a validated fs-verity salt.
    ///
    /// # Errors
    /// Rejects a salt wider than the descriptor field and propagates failure to copy its bytes.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > FSVERITY_MAX_SALT_BYTES {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(Self {
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Creates an empty fs-verity salt.
    #[must_use]
    pub fn empty() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Returns raw salt bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns true when no salt is present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Copies this salt without using infallible allocation.
    /// # Errors
    ///
    /// Returns an error when copying the salt bytes cannot allocate.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            bytes: memory::copied_slice(&self.bytes)?,
        })
    }
}

/// Optional builtin fs-verity signature bytes stored after the descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsveritySignature {
    /// Signature bytes.
    bytes: Vec<u8>,
}

impl FsveritySignature {
    /// Creates validated signature bytes.
    ///
    /// # Errors
    /// Rejects a signature beyond the fs-verity limit and propagates failure to copy its bytes.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > FSVERITY_MAX_SIGNATURE_BYTES {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(Self {
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Creates an empty signature.
    #[must_use]
    pub fn empty() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Signature bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes this signature into raw bytes.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
}

/// Parameters for generating fs-verity metadata for a regular file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsverityEnable {
    /// Hash algorithm.
    algorithm: FsverityHashAlgorithm,
    /// Data and Merkle tree block size.
    block_size: FsverityBlockSize,
    /// Merkle tree salt.
    salt: FsveritySalt,
    /// Optional builtin signature bytes.
    signature: FsveritySignature,
}

impl FsverityEnable {
    /// Creates an fs-verity enable request from validated components.
    #[must_use]
    pub fn new(
        algorithm: FsverityHashAlgorithm,
        block_size: FsverityBlockSize,
        salt: FsveritySalt,
        signature: FsveritySignature,
    ) -> Self {
        Self {
            algorithm,
            block_size,
            salt,
            signature,
        }
    }

    /// Hash algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> FsverityHashAlgorithm {
        self.algorithm
    }

    /// Data and Merkle tree block size.
    #[must_use]
    pub const fn block_size(&self) -> FsverityBlockSize {
        self.block_size
    }

    /// Merkle tree salt.
    #[must_use]
    pub const fn salt(&self) -> &FsveritySalt {
        &self.salt
    }

    /// Optional builtin signature.
    #[must_use]
    pub const fn signature(&self) -> &FsveritySignature {
        &self.signature
    }
}

/// fs-verity digest bytes tied to their hash algorithm.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsverityDigest {
    /// Algorithm that produced this digest.
    algorithm: FsverityHashAlgorithm,
    /// Digest bytes.
    bytes: Vec<u8>,
}

impl FsverityDigest {
    /// Creates a digest after checking the length required by the algorithm.
    ///
    /// # Errors
    /// Returns an error when the digest length does not match the algorithm.
    pub fn new(algorithm: FsverityHashAlgorithm, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != algorithm.digest_bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(Self { algorithm, bytes })
    }

    /// Algorithm that produced this digest.
    #[must_use]
    pub const fn algorithm(&self) -> FsverityHashAlgorithm {
        self.algorithm
    }

    /// Raw digest bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Root hash field stored in an fs-verity descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FsverityRootHash {
    /// Fixed descriptor field; unused suffix bytes are zero.
    bytes: [u8; FSVERITY_MAX_DIGEST_BYTES],
}

impl FsverityRootHash {
    /// Copies a validated digest into the root field and zeroes the unused suffix.
    ///
    /// # Errors
    /// Returns `InvalidVerityMetadata` if the digest exceeds the fixed field, and propagates
    /// an inconsistent copy length. The digest constructor already checked the algorithm.
    pub fn from_digest(digest: &FsverityDigest) -> Result<Self> {
        let mut bytes = [0_u8; FSVERITY_MAX_DIGEST_BYTES];
        let target = bytes
            .get_mut(..digest.bytes().len())
            .ok_or(Error::InvalidVerityMetadata)?;
        memory::copy_exact(target, digest.bytes())?;
        Ok(Self { bytes })
    }

    /// Creates an all-zero root hash for an empty file.
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            bytes: [0_u8; FSVERITY_MAX_DIGEST_BYTES],
        }
    }

    /// Parses and validates the fixed descriptor root-hash field.
    /// # Errors
    ///
    /// Returns an error when bytes beyond the selected algorithm digest length are nonzero.
    fn parse(
        algorithm: FsverityHashAlgorithm,
        bytes: [u8; FSVERITY_MAX_DIGEST_BYTES],
    ) -> Result<Self> {
        let digest_bytes = algorithm.digest_bytes();
        if bytes
            .get(digest_bytes..)
            .ok_or(Error::InvalidVerityMetadata)?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(Self { bytes })
    }

    /// Returns the fixed 64-byte descriptor field.
    #[must_use]
    pub const fn descriptor_bytes(self) -> [u8; FSVERITY_MAX_DIGEST_BYTES] {
        self.bytes
    }

    /// Returns the digest-length prefix for the given algorithm.
    ///
    /// # Errors
    /// Returns an error when the root hash does not contain the requested
    /// algorithm's digest length.
    pub fn digest_bytes(&self, algorithm: FsverityHashAlgorithm) -> Result<&[u8]> {
        self.bytes
            .get(..algorithm.digest_bytes())
            .ok_or(Error::InvalidVerityMetadata)
    }
}

/// Validated Merkle parameters from an fs-verity descriptor.
///
/// Parsing validates the optional signature's framing. Merkle verification authenticates content
/// against this root; signature trust and authorization are separate caller policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsverityDescriptor {
    /// Hash algorithm.
    algorithm: FsverityHashAlgorithm,
    /// Merkle/data block size.
    block_size: FsverityBlockSize,
    /// Size of the file data covered by the Merkle tree.
    data_size: u64,
    /// Root hash of the Merkle tree.
    root_hash: FsverityRootHash,
    /// Salt used by the Merkle tree.
    salt: FsveritySalt,
}

impl FsverityDescriptor {
    /// Creates a descriptor from validated components.
    ///
    /// # Errors
    /// Requires a root field wide enough for the selected digest. The salt has already been
    /// validated independently of the hash algorithm.
    pub fn new(
        algorithm: FsverityHashAlgorithm,
        block_size: FsverityBlockSize,
        data_size: u64,
        root_hash: FsverityRootHash,
        salt: FsveritySalt,
    ) -> Result<Self> {
        let _root_prefix = root_hash.digest_bytes(algorithm)?;
        Ok(Self {
            algorithm,
            block_size,
            data_size,
            root_hash,
            salt,
        })
    }

    /// Parses Merkle parameters and checks that the declared signature fits the supplied
    /// image. The descriptor retains neither the signature bytes nor a trust decision.
    ///
    /// # Errors
    /// Rejects unsupported fixed fields, invalid lengths, nonzero padding in the root or salt,
    /// and nonzero reserved bytes. Copying the validated salt can also fail.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < FSVERITY_DESCRIPTOR_BYTES {
            return Err(Error::TruncatedStructure);
        }
        let length = u32::try_from(bytes.len()).map_err(|_| Error::InvalidVerityMetadata)?;
        let _validated_length = validated_descriptor_bytes(length)?;
        if byte(bytes, DESCRIPTOR_VERSION_OFFSET)? != FSVERITY_DESCRIPTOR_VERSION {
            return Err(Error::InvalidVerityMetadata);
        }
        let algorithm =
            FsverityHashAlgorithm::parse_u8(byte(bytes, DESCRIPTOR_HASH_ALGORITHM_OFFSET)?)?;
        let block_size =
            FsverityBlockSize::from_log2(byte(bytes, DESCRIPTOR_LOG_BLOCKSIZE_OFFSET)?)?;
        let salt_size = usize::from(byte(bytes, DESCRIPTOR_SALT_SIZE_OFFSET)?);
        if salt_size > FSVERITY_MAX_SALT_BYTES {
            return Err(Error::InvalidVerityMetadata);
        }
        let signature_bytes = usize::try_from(le_u32(bytes, DESCRIPTOR_SIGNATURE_SIZE_OFFSET)?)
            .map_err(|_| Error::InvalidVerityMetadata)?;
        if signature_bytes > FSVERITY_MAX_SIGNATURE_BYTES
            || signature_bytes
                > bytes
                    .len()
                    .checked_sub(FSVERITY_DESCRIPTOR_BYTES)
                    .ok_or(Error::InvalidVerityMetadata)?
        {
            return Err(Error::InvalidVerityMetadata);
        }
        let data_size = le_u64(bytes, DESCRIPTOR_DATA_SIZE_OFFSET)?;
        let root_hash =
            FsverityRootHash::parse(algorithm, fixed(bytes, DESCRIPTOR_ROOT_HASH_OFFSET)?)?;
        let salt = parse_salt(bytes, salt_size)?;
        if fixed::<DESCRIPTOR_RESERVED_BYTES>(bytes, DESCRIPTOR_RESERVED_OFFSET)?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::InvalidVerityMetadata);
        }
        Self::new(algorithm, block_size, data_size, root_hash, salt)
    }

    /// Serializes the on-disk descriptor and appended signature with their exact byte count.
    ///
    /// # Errors
    /// Reports length overflow or failure to allocate the combined descriptor and signature,
    /// represent a field or copy it at the prescribed offset.
    pub fn to_bytes(&self, signature: &FsveritySignature) -> Result<Vec<u8>> {
        let length = FSVERITY_DESCRIPTOR_BYTES
            .checked_add(signature.bytes().len())
            .ok_or(Error::ArithmeticOverflow)?;
        let mut bytes = memory::repeated_vec(0_u8, length)?;
        set_byte(
            &mut bytes,
            DESCRIPTOR_VERSION_OFFSET,
            FSVERITY_DESCRIPTOR_VERSION,
        )?;
        set_byte(
            &mut bytes,
            DESCRIPTOR_HASH_ALGORITHM_OFFSET,
            self.algorithm.id(),
        )?;
        set_byte(
            &mut bytes,
            DESCRIPTOR_LOG_BLOCKSIZE_OFFSET,
            self.block_size.log2(),
        )?;
        set_byte(
            &mut bytes,
            DESCRIPTOR_SALT_SIZE_OFFSET,
            u8::try_from(self.salt.bytes().len()).map_err(|_| Error::InvalidVerityMetadata)?,
        )?;
        put_le_u64(&mut bytes, DESCRIPTOR_DATA_SIZE_OFFSET, self.data_size)?;
        copy_into(
            &mut bytes,
            DESCRIPTOR_SIGNATURE_SIZE_OFFSET,
            &u32::try_from(signature.bytes().len())
                .map_err(|_| Error::InvalidVerityMetadata)?
                .to_le_bytes(),
        )?;
        copy_into(
            &mut bytes,
            DESCRIPTOR_ROOT_HASH_OFFSET,
            &self.root_hash.descriptor_bytes(),
        )?;
        copy_into(&mut bytes, DESCRIPTOR_SALT_OFFSET, self.salt.bytes())?;
        copy_into(&mut bytes, FSVERITY_DESCRIPTOR_BYTES, signature.bytes())?;
        Ok(bytes)
    }

    /// Hash algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> FsverityHashAlgorithm {
        self.algorithm
    }

    /// Merkle/data block size.
    #[must_use]
    pub const fn block_size(&self) -> FsverityBlockSize {
        self.block_size
    }

    /// Covered file data size.
    #[must_use]
    pub const fn data_size(&self) -> u64 {
        self.data_size
    }

    /// Hashes one zero-padded data or Merkle block using this descriptor's algorithm and salt.
    /// # Errors
    ///
    /// Rejects a block of the wrong size. Propagates failures preparing salted input
    /// or running the hash provider.
    fn hash_block(
        &self,
        block: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FsverityVerificationDigest> {
        if block.len() != self.block_size.to_usize()? {
            return Err(Error::InvalidVerityMetadata);
        }
        hash_block(self.algorithm, &self.salt, block, crypto)
    }

    /// Returns the descriptor root digest in the selected algorithm width.
    /// # Errors
    ///
    /// Returns an error when the root field is inconsistent with the descriptor algorithm.
    fn root_digest_bytes(&self) -> Result<&[u8]> {
        self.root_hash.digest_bytes(self.algorithm)
    }
}

/// One stored Merkle level, ordered from the data-adjacent leaf toward the root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FsverityMerkleLevel {
    /// First serialized tree block occupied by this level.
    start_block: u64,
    /// Number of child digests represented by the level.
    child_hashes: u64,
    /// Number of serialized tree blocks occupied by the level.
    blocks: u64,
}

/// Checked scalar dimensions shared by size calculation and proof layout.
#[derive(Debug)]
struct FsverityTreeDimensions {
    /// Width of a serialized Merkle block.
    block_bytes: u64,
    /// Number of digest slots per Merkle block.
    hashes_per_block: u64,
    /// Number of data blocks covered by the descriptor.
    data_blocks: u64,
}

impl FsverityTreeDimensions {
    /// Visits each leaf-to-root level without retaining a level table.
    /// # Errors
    /// Rejects invalid digest packing and propagates checked sizing or visitor errors.
    fn visit_descriptor_levels(
        descriptor: &FsverityDescriptor,
        mut visit: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<Self> {
        let block_bytes = u64::from(descriptor.block_size().bytes());
        let digest_bytes = u64::try_from(descriptor.algorithm().digest_bytes())
            .map_err(|_| Error::ArithmeticOverflow)?;
        let hashes_per_block = block_bytes
            .checked_div(digest_bytes)
            .ok_or(Error::InvalidVerityMetadata)?;
        if hashes_per_block < 2 {
            return Err(Error::InvalidVerityMetadata);
        }

        let data_blocks = round_up_div_u64(descriptor.data_size(), block_bytes)?;
        let mut child_hashes = data_blocks;
        while child_hashes > 1 {
            let blocks = round_up_div_u64(child_hashes, hashes_per_block)?;
            visit(child_hashes, blocks)?;
            child_hashes = blocks;
        }
        Ok(Self {
            block_bytes,
            hashes_per_block,
            data_blocks,
        })
    }

    /// Converts the total number of stored tree blocks to bytes.
    /// # Errors
    /// Returns an error when the serialized byte count overflows.
    fn tree_bytes(&self, tree_blocks: u64) -> Result<u64> {
        tree_blocks
            .checked_mul(self.block_bytes)
            .ok_or(Error::ArithmeticOverflow)
    }
}

/// Descriptor-derived table retained by read verification.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FsverityTreeGeometry {
    /// Stored rows in leaf-to-root order, empty for zero levels or one implicit level.
    levels: Vec<FsverityMerkleLevel>,
    /// Number of digest slots in one Merkle block.
    hashes_per_block: u64,
    /// Number of data blocks covered by the descriptor.
    data_blocks: u64,
    /// Total serialized tree bytes.
    tree_bytes: u64,
}

impl FsverityTreeGeometry {
    /// Computes the one canonical Merkle topology for a descriptor.
    ///
    /// # Errors
    /// A Merkle block must hold at least two digests. Checked level sizing, tree offsets
    /// and storage for the level descriptions can fail.
    fn from_descriptor(descriptor: &FsverityDescriptor) -> Result<Self> {
        let mut levels = Vec::new();
        let dimensions =
            FsverityTreeDimensions::visit_descriptor_levels(descriptor, |child_hashes, blocks| {
                if levels.is_empty() && blocks == 1 {
                    // This first level is also terminal; its row follows from the dimensions.
                    return Ok(());
                }
                levels.try_push(FsverityMerkleLevel {
                    start_block: 0,
                    child_hashes,
                    blocks,
                })
            })?;

        let mut tree_blocks = 0_u64;
        for level in levels.iter_mut().rev() {
            level.start_block = tree_blocks;
            tree_blocks = tree_blocks
                .checked_add(level.blocks)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        if tree_blocks == 0 && dimensions.data_blocks > 1 {
            tree_blocks = 1;
        }
        Ok(Self {
            levels,
            hashes_per_block: dimensions.hashes_per_block,
            data_blocks: dimensions.data_blocks,
            tree_bytes: dimensions.tree_bytes(tree_blocks)?,
        })
    }

    /// An empty row table denotes one implicit level only for data spanning multiple blocks.
    fn has_implicit_level(&self) -> bool {
        self.levels.is_empty() && self.data_blocks > 1
    }

    /// Counts levels in proof order, including an implicit sole level.
    fn level_count(&self) -> usize {
        if self.has_implicit_level() {
            1
        } else {
            self.levels.len()
        }
    }

    /// Returns the checked level row at a proof index.
    fn level_at(&self, index: usize) -> Option<FsverityMerkleLevel> {
        if index == 0 && self.has_implicit_level() {
            Some(FsverityMerkleLevel {
                start_block: 0,
                child_hashes: self.data_blocks,
                blocks: 1,
            })
        } else {
            self.levels.get(index).copied()
        }
    }
}

/// Relative location of the next Merkle proof block selected by verification state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FsverityMerkleBlockLocation {
    /// Byte offset from the beginning of the serialized Merkle tree.
    tree_byte_offset: u64,
}

impl FsverityMerkleBlockLocation {
    /// Byte offset from the beginning of the serialized Merkle tree.
    #[must_use]
    pub(crate) const fn tree_byte_offset(self) -> u64 {
        self.tree_byte_offset
    }
}

/// Descriptor and canonical geometry used to authenticate requested data blocks independently.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FsverityVerifier {
    /// Root, hash parameters, and covered data size.
    descriptor: FsverityDescriptor,
    /// Canonical Merkle topology.
    geometry: FsverityTreeGeometry,
}

impl FsverityVerifier {
    /// Creates a verifier without reading or retaining stored Merkle blocks.
    ///
    /// # Errors
    /// Rejects invalid digest packing and propagates arithmetic or allocation failure when
    /// building the descriptor's level table.
    pub(crate) fn new(descriptor: FsverityDescriptor) -> Result<Self> {
        let geometry = FsverityTreeGeometry::from_descriptor(&descriptor)?;
        Ok(Self {
            descriptor,
            geometry,
        })
    }

    /// Merkle/data block size.
    #[must_use]
    pub(crate) const fn block_size(&self) -> FsverityBlockSize {
        self.descriptor.block_size()
    }

    /// Covered file data size.
    #[must_use]
    pub(crate) const fn data_size(&self) -> u64 {
        self.descriptor.data_size()
    }

    /// Total serialized Merkle tree bytes.
    #[must_use]
    pub(crate) const fn tree_bytes(&self) -> u64 {
        self.geometry.tree_bytes
    }

    /// Begins authentication of one zero-padded data block.
    ///
    /// # Errors
    /// Returns an error when the block index is outside the covered data, the block has the wrong
    /// size, or hashing fails.
    pub(crate) fn begin_data_block(
        &self,
        data_block: u64,
        bytes: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FsverityDataBlockVerification<'_>> {
        if data_block >= self.geometry.data_blocks {
            return Err(Error::InvalidVerityMetadata);
        }
        Ok(FsverityDataBlockVerification {
            verifier: self,
            child_index: data_block,
            next_level: 0,
            digest: self.descriptor.hash_block(bytes, crypto)?,
        })
    }
}

/// A verifier-local digest retained in the provider's exact output width.
enum FsverityVerificationDigest {
    /// The fixed result of SHA-256.
    Sha256([u8; 32]),
    /// The fixed result of SHA-512.
    Sha512([u8; 64]),
}

impl FsverityVerificationDigest {
    /// Borrows exactly the bytes authenticated by the next proof slot or descriptor root.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(bytes) => bytes,
            Self::Sha512(bytes) => bytes,
        }
    }
}

/// Leaf-to-root state machine authenticating one data block before it can be published.
pub(crate) struct FsverityDataBlockVerification<'verifier> {
    /// Descriptor and canonical topology.
    verifier: &'verifier FsverityVerifier,
    /// Child index selected in the next Merkle level.
    child_index: u64,
    /// Next leaf-to-root level to authenticate.
    next_level: usize,
    /// Digest of the data or Merkle block authenticated by the next level.
    digest: FsverityVerificationDigest,
}

impl FsverityDataBlockVerification<'_> {
    /// Locates the next proof block without advancing state.
    ///
    /// # Errors
    /// Returns an error when the state contradicts descriptor-derived geometry.
    pub(crate) fn next_merkle_block(&self) -> Result<Option<FsverityMerkleBlockLocation>> {
        let Some(ref level) = self.verifier.geometry.level_at(self.next_level) else {
            return Ok(None);
        };
        let (block_index, _digest_offset) = self.location_within_level(level, self.child_index)?;
        let tree_block = level
            .start_block
            .checked_add(block_index)
            .ok_or(Error::ArithmeticOverflow)?;
        let tree_byte_offset = tree_block
            .checked_mul(u64::from(self.verifier.block_size().bytes()))
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(Some(FsverityMerkleBlockLocation { tree_byte_offset }))
    }

    /// Authenticates the next proof block and advances exactly one level toward the root.
    ///
    /// # Errors
    /// Requires another level and a complete slot containing the expected child digest.
    /// Position arithmetic, block-size validation and hashing the parent block can also fail.
    pub(crate) fn verify_merkle_block(
        &mut self,
        block: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        let Some(ref level) = self.verifier.geometry.level_at(self.next_level) else {
            return Err(Error::InvalidVerityMetadata);
        };
        let (block_index, digest_offset) = self.location_within_level(level, self.child_index)?;
        let digest_end = digest_offset
            .checked_add(self.verifier.descriptor.algorithm().digest_bytes())
            .ok_or(Error::ArithmeticOverflow)?;
        if block
            .get(digest_offset..digest_end)
            .ok_or(Error::InvalidVerityMetadata)?
            != self.digest.bytes()
        {
            return Err(Error::VerityMismatch);
        }
        self.digest = self.verifier.descriptor.hash_block(block, crypto)?;
        self.child_index = block_index;
        self.next_level = self
            .next_level
            .checked_add(1)
            .ok_or(Error::ArithmeticOverflow)?;
        Ok(())
    }

    /// Requires a complete proof and authenticates its final digest against the descriptor root.
    ///
    /// # Errors
    /// Returns an error when one or more levels were skipped or the computed root differs.
    pub(crate) fn finish(self) -> Result<()> {
        if self.next_level != self.verifier.geometry.level_count() {
            return Err(Error::InvalidVerityMetadata);
        }
        if self.digest.bytes() == self.verifier.descriptor.root_digest_bytes()? {
            Ok(())
        } else {
            Err(Error::VerityMismatch)
        }
    }

    /// Selects a Merkle block and digest slot within one validated level.
    ///
    /// # Errors
    /// Returns an error when the child is outside the level or offset arithmetic overflows.
    fn location_within_level(
        &self,
        level: &FsverityMerkleLevel,
        child_index: u64,
    ) -> Result<(u64, usize)> {
        if child_index >= level.child_hashes {
            return Err(Error::InvalidVerityMetadata);
        }
        let block_index = child_index
            .checked_div(self.verifier.geometry.hashes_per_block)
            .ok_or(Error::InvalidVerityMetadata)?;
        if block_index >= level.blocks {
            return Err(Error::InvalidVerityMetadata);
        }
        let digest_slot = child_index
            .checked_rem(self.verifier.geometry.hashes_per_block)
            .ok_or(Error::InvalidVerityMetadata)?;
        let digest_offset = digest_slot
            .checked_mul(
                u64::try_from(self.verifier.descriptor.algorithm().digest_bytes())
                    .map_err(|_| Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
        Ok((
            block_index,
            usize::try_from(digest_offset).map_err(|_| Error::ArithmeticOverflow)?,
        ))
    }
}

/// Merkle tree metadata in ext4 storage order, root level before leaf level.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsverityMerkleTree {
    /// Hash algorithm.
    algorithm: FsverityHashAlgorithm,
    /// Merkle/data block size.
    block_size: FsverityBlockSize,
    /// Root hash produced by the tree.
    root_hash: FsverityRootHash,
    /// Serialized tree blocks in ext4 root-to-leaf order.
    blocks: Vec<u8>,
}

impl FsverityMerkleTree {
    /// Builds the Merkle tree over plaintext. Empty data uses a zero root; a single data block
    /// supplies the root directly. Serialized levels run from the root toward the leaves.
    ///
    /// # Errors
    /// Propagates invalid geometry or digest layout, arithmetic overflow, hash-provider errors
    /// and allocation failures while preparing blocks, parent digests or serialized levels.
    pub fn build(
        data: &[u8],
        algorithm: FsverityHashAlgorithm,
        block_size: FsverityBlockSize,
        salt: &FsveritySalt,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Self> {
        if data.is_empty() {
            return Ok(Self {
                algorithm,
                block_size,
                root_hash: FsverityRootHash::zero(),
                blocks: Vec::new(),
            });
        }

        match algorithm {
            FsverityHashAlgorithm::Sha256 => Self::build_nonempty(
                data,
                algorithm,
                block_size,
                salt,
                crypto,
                |crypto, input| crypto.sha256(input),
            ),
            FsverityHashAlgorithm::Sha512 => Self::build_nonempty(
                data,
                algorithm,
                block_size,
                salt,
                crypto,
                |crypto, input| crypto.sha512(input),
            ),
        }
    }

    /// Builds nonempty data using the selected provider's fixed digest width.
    /// # Errors
    /// Reports inconsistent width, geometry, provider, or allocation failures.
    fn build_nonempty<const DIGEST_BYTES: usize>(
        data: &[u8],
        algorithm: FsverityHashAlgorithm,
        block_size: FsverityBlockSize,
        salt: &FsveritySalt,
        crypto: &mut dyn CryptographicOperation,
        digest: MerkleBuildProvider<DIGEST_BYTES>,
    ) -> Result<Self> {
        let block_bytes = block_size.to_usize()?;
        if DIGEST_BYTES != algorithm.digest_bytes() {
            return Err(Error::InvalidVerityMetadata);
        }
        let mut hasher = MerkleBuildHasher {
            algorithm,
            salt,
            salted_input: Vec::new(),
            digest,
        };
        let mut hashes = hash_data_blocks(data, block_bytes, &mut hasher, crypto)?;
        let mut levels = Vec::new();
        while hashes.len() > 1 {
            let (level_blocks, parent_hashes) =
                hash_level(&hashes, block_bytes, &mut hasher, crypto)?;
            levels.try_push(level_blocks)?;
            hashes = parent_hashes;
        }
        drop(hasher);
        let root = hashes.pop().ok_or(Error::InvalidVerityMetadata)?;
        let root_digest = FsverityDigest::new(algorithm, memory::copied_slice(&root)?)?;
        crate::order::reverse_checked(&mut levels)?;
        let blocks = flatten_merkle_levels(levels)?;
        let root_hash = FsverityRootHash::from_digest(&root_digest)?;
        Ok(Self {
            algorithm: root_digest.algorithm(),
            block_size,
            root_hash,
            blocks,
        })
    }

    /// Returns the serialized Merkle tree byte count implied by a descriptor.
    ///
    /// # Errors
    /// Propagates invalid digest packing and overflow while sizing levels or the stored tree.
    pub fn stored_tree_bytes_for_descriptor(descriptor: &FsverityDescriptor) -> Result<u64> {
        let mut tree_blocks = 0_u64;
        let dimensions =
            FsverityTreeDimensions::visit_descriptor_levels(descriptor, |_, blocks| {
                tree_blocks = tree_blocks
                    .checked_add(blocks)
                    .ok_or(Error::ArithmeticOverflow)?;
                Ok(())
            })?;
        dimensions.tree_bytes(tree_blocks)
    }

    /// Root hash produced by this tree.
    #[must_use]
    pub const fn root_hash(&self) -> FsverityRootHash {
        self.root_hash
    }

    /// Serialized tree bytes in ext4 root-to-leaf order.
    #[must_use]
    pub fn blocks(&self) -> &[u8] {
        &self.blocks
    }

    /// Transfers the serialized tree to the post-EOF metadata writer.
    pub(crate) fn into_blocks(self) -> Vec<u8> {
        self.blocks
    }
}

/// Joins the checked levels in storage order without copying a compact single level.
/// # Errors
/// Returns length or allocation failures while copying into a new buffer.
fn flatten_merkle_levels(mut levels: Vec<Vec<u8>>) -> Result<Vec<u8>> {
    if let [level] = levels.as_mut_slice()
        && level.capacity() == level.len()
    {
        return Ok(core::mem::take(level));
    }
    let mut blocks = Vec::new();
    for level in levels {
        blocks.try_extend_from_slice(&level)?;
    }
    Ok(blocks)
}

/// Validates descriptor-plus-signature byte count and widens it for layout arithmetic.
///
/// # Errors
/// Returns an error when the fixed descriptor is truncated or the signature exceeds the Linux
/// UAPI limit.
fn validated_descriptor_bytes(descriptor_bytes: u32) -> Result<u64> {
    let descriptor_bytes_usize =
        usize::try_from(descriptor_bytes).map_err(|_| Error::ArithmeticOverflow)?;
    let maximum_descriptor_bytes = FSVERITY_DESCRIPTOR_BYTES
        .checked_add(FSVERITY_MAX_SIGNATURE_BYTES)
        .ok_or(Error::ArithmeticOverflow)?;
    if !(FSVERITY_DESCRIPTOR_BYTES..=maximum_descriptor_bytes).contains(&descriptor_bytes_usize) {
        return Err(Error::InvalidVerityMetadata);
    }
    Ok(u64::from(descriptor_bytes))
}

/// Parses salt and requires unused descriptor salt bytes to be zero.
/// # Errors
///
/// Rejects an invalid or truncated salt range and nonzero bytes in its unused tail.
/// Computing the bounds and copying the validated salt can also fail.
fn parse_salt(bytes: &[u8], salt_size: usize) -> Result<FsveritySalt> {
    let salt_end = DESCRIPTOR_SALT_OFFSET
        .checked_add(salt_size)
        .ok_or(Error::ArithmeticOverflow)?;
    let salt = bytes
        .get(DESCRIPTOR_SALT_OFFSET..salt_end)
        .ok_or(Error::TruncatedStructure)?;
    let salt_field_end = DESCRIPTOR_SALT_OFFSET
        .checked_add(FSVERITY_MAX_SALT_BYTES)
        .ok_or(Error::ArithmeticOverflow)?;
    if bytes
        .get(salt_end..salt_field_end)
        .ok_or(Error::TruncatedStructure)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::InvalidVerityMetadata);
    }
    FsveritySalt::new(salt)
}

/// Aligns an offset upward to a positive byte boundary.
/// # Errors
///
/// Returns an error when `alignment` is zero or rounding `value` up overflows.
fn align_up_u64(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 {
        return Err(Error::ArithmeticOverflow);
    }
    let remainder = value
        .checked_rem(alignment)
        .ok_or(Error::ArithmeticOverflow)?;
    if remainder == 0 {
        return Ok(value);
    }
    let delta = alignment
        .checked_sub(remainder)
        .ok_or(Error::ArithmeticOverflow)?;
    value.checked_add(delta).ok_or(Error::ArithmeticOverflow)
}

/// Divides and rounds up without accepting a zero divisor.
/// # Errors
///
/// Returns an error when `divisor` is zero or rounded addition overflows.
fn round_up_div_u64(value: u64, divisor: u64) -> Result<u64> {
    if divisor == 0 {
        return Err(Error::ArithmeticOverflow);
    }
    let delta = divisor.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
    let adjusted = value.checked_add(delta).ok_or(Error::ArithmeticOverflow)?;
    adjusted
        .checked_div(divisor)
        .ok_or(Error::ArithmeticOverflow)
}

/// Provider operation whose result is already in this build's selected width.
type MerkleBuildProvider<const DIGEST_BYTES: usize> =
    fn(&mut dyn CryptographicOperation, &[u8]) -> Result<[u8; DIGEST_BYTES]>;

/// Build-local hash input staging shared by data and Merkle levels.
struct MerkleBuildHasher<'salt, const DIGEST_BYTES: usize> {
    /// Algorithm fixed for this tree.
    algorithm: FsverityHashAlgorithm,
    /// Salt fixed for this tree.
    salt: &'salt FsveritySalt,
    /// Empty until the first salted hash. The padded prefix then stays unchanged.
    salted_input: Vec<u8>,
    /// The provider method paired with the checked digest width.
    digest: MerkleBuildProvider<DIGEST_BYTES>,
}

impl<const DIGEST_BYTES: usize> MerkleBuildHasher<'_, DIGEST_BYTES> {
    /// Hashes one fully initialized build block with an exact, reusable salted input.
    /// # Errors
    /// Returns checked input-layout, allocation, or provider failures.
    fn hash(
        &mut self,
        block: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<[u8; DIGEST_BYTES]> {
        let input = if self.salt.is_empty() {
            block
        } else {
            let prefix = self.algorithm.compression_input_bytes();
            if self.salted_input.is_empty() {
                let salt = self.salt.bytes();
                let padding = prefix
                    .checked_sub(salt.len())
                    .ok_or(Error::InvalidVerityMetadata)?;
                let length = prefix
                    .checked_add(block.len())
                    .ok_or(Error::ArithmeticOverflow)?;
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(length)
                    .map_err(|_| Error::OutOfMemory)?;
                bytes.try_extend_from_slice(salt)?;
                for _ in 0..padding {
                    bytes.try_push(0)?;
                }
                bytes.try_extend_from_slice(block)?;
                self.salted_input = bytes;
            } else {
                // Every build block has the same width, including the padded EOF block.
                memory::copy_exact(
                    self.salted_input
                        .get_mut(prefix..)
                        .ok_or(Error::InvalidVerityMetadata)?,
                    block,
                )?;
            }
            self.salted_input.as_slice()
        };
        (self.digest)(crypto, input)
    }
}

/// Retains a hash after provider success, reserving just one row for a proved singleton.
/// # Errors
/// Propagates a digest-table length overflow or allocation failure.
fn push_build_digest<const DIGEST_BYTES: usize>(
    hashes: &mut Vec<[u8; DIGEST_BYTES]>,
    digest: [u8; DIGEST_BYTES],
    singleton: bool,
) -> Result<()> {
    if singleton && hashes.is_empty() {
        hashes
            .try_reserve_exact(1)
            .map_err(|_| Error::OutOfMemory)?;
    }
    hashes.try_push(digest)
}

/// Hashes complete data blocks directly and zero-pads only a short final block.
/// # Errors
///
/// Rejects a zero block width or inconsistent chunk range. Propagates failures preparing
/// the final block, hashing or retaining the digests.
fn hash_data_blocks<const DIGEST_BYTES: usize>(
    data: &[u8],
    block_bytes: usize,
    hasher: &mut MerkleBuildHasher<'_, DIGEST_BYTES>,
    crypto: &mut dyn CryptographicOperation,
) -> Result<Vec<[u8; DIGEST_BYTES]>> {
    if block_bytes == 0 {
        return Err(Error::InvalidVerityMetadata);
    }
    let mut hashes = Vec::new();
    let mut remaining = data;
    while !remaining.is_empty() {
        let chunk_bytes = core::cmp::min(remaining.len(), block_bytes);
        let (chunk, tail) = remaining
            .split_at_checked(chunk_bytes)
            .ok_or(Error::InvalidVerityMetadata)?;
        let mut padded;
        let block = if chunk.len() == block_bytes {
            chunk
        } else {
            padded = memory::repeated_vec(0_u8, block_bytes)?;
            memory::copy_exact(
                padded
                    .get_mut(..chunk.len())
                    .ok_or(Error::InvalidVerityMetadata)?,
                chunk,
            )?;
            padded.as_slice()
        };
        push_build_digest(
            &mut hashes,
            hasher.hash(block, crypto)?,
            data.len() <= block_bytes,
        )?;
        remaining = tail;
    }
    Ok(hashes)
}

/// Hashes one Merkle level into parent hashes.
/// # Errors
///
/// Rejects a block too small for a digest or an invalid slot. Building the padded
/// blocks, hashing them and retaining either output can fail.
fn hash_level<const DIGEST_BYTES: usize>(
    hashes: &[[u8; DIGEST_BYTES]],
    block_bytes: usize,
    hasher: &mut MerkleBuildHasher<'_, DIGEST_BYTES>,
    crypto: &mut dyn CryptographicOperation,
) -> Result<(Vec<u8>, Vec<[u8; DIGEST_BYTES]>)> {
    let digest_bytes = DIGEST_BYTES;
    let hashes_per_block = block_bytes
        .checked_div(digest_bytes)
        .ok_or(Error::ArithmeticOverflow)?;
    if hashes_per_block == 0 {
        return Err(Error::InvalidVerityMetadata);
    }
    let mut level_blocks = Vec::new();
    let mut parent_hashes = Vec::new();
    let singleton = hashes.len() <= hashes_per_block;
    let mut block = Vec::new();
    let mut remaining = hashes;
    while !remaining.is_empty() {
        let group_len = core::cmp::min(remaining.len(), hashes_per_block);
        let (hash_group, tail) = remaining
            .split_at_checked(group_len)
            .ok_or(Error::InvalidVerityMetadata)?;
        if block.is_empty() {
            block = memory::repeated_vec(0_u8, block_bytes)?;
        } else {
            // The last group may leave digest slots from the previous group untouched.
            block.fill(0);
        }
        for (index, hash) in hash_group.iter().enumerate() {
            let offset = index
                .checked_mul(digest_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            copy_into(&mut block, offset, hash)?;
        }
        push_build_digest(&mut parent_hashes, hasher.hash(&block, crypto)?, singleton)?;
        // A compact sole block is already the complete serialized level.
        if singleton && block.capacity() == block.len() {
            return Ok((block, parent_hashes));
        }
        level_blocks.try_extend_from_slice(&block)?;
        remaining = tail;
    }
    drop(block);
    Ok((level_blocks, parent_hashes))
}

/// Hashes one verifier data or Merkle block with padded salt.
/// # Errors
///
/// Reports salt padding, input buffer growth, or provider failures.
fn hash_block(
    algorithm: FsverityHashAlgorithm,
    salt: &FsveritySalt,
    block: &[u8],
    crypto: &mut dyn CryptographicOperation,
) -> Result<FsverityVerificationDigest> {
    let mut salted;
    let input = if salt.is_empty() {
        block
    } else {
        let padded_salt_bytes = algorithm.compression_input_bytes();
        let length = padded_salt_bytes
            .checked_add(block.len())
            .ok_or(Error::ArithmeticOverflow)?;
        salted = Vec::new();
        salted
            .try_reserve_exact(length)
            .map_err(|_| Error::OutOfMemory)?;
        for _ in 0..padded_salt_bytes {
            salted.try_push(0)?;
        }
        memory::copy_exact(
            salted
                .get_mut(..salt.bytes().len())
                .ok_or(Error::InvalidVerityMetadata)?,
            salt.bytes(),
        )?;
        salted.try_extend_from_slice(block)?;
        salted.as_slice()
    };
    match algorithm {
        FsverityHashAlgorithm::Sha256 => {
            crypto.sha256(input).map(FsverityVerificationDigest::Sha256)
        }
        FsverityHashAlgorithm::Sha512 => {
            crypto.sha512(input).map(FsverityVerificationDigest::Sha512)
        }
    }
}

/// Reads one byte from a checked offset.
/// # Errors
///
/// Returns an error when `offset` is outside the serialized fs-verity structure.
fn byte(bytes: &[u8], offset: usize) -> Result<u8> {
    bytes.get(offset).copied().ok_or(Error::TruncatedStructure)
}

/// Reads a little-endian `u32` at a checked offset.
/// # Errors
///
/// Returns an error when the four-byte fs-verity field is not fully present at `offset`.
fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(fixed(bytes, offset)?))
}

/// Reads a little-endian `u64` at a checked offset.
/// # Errors
///
/// Returns an error when the eight-byte fs-verity field is not fully present at `offset`.
fn le_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(fixed(bytes, offset)?))
}

/// Writes a little-endian `u64` at a checked offset.
/// # Errors
///
/// Returns an error when the eight-byte field cannot be written at `offset`.
fn put_le_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<()> {
    copy_into(bytes, offset, &value.to_le_bytes())
}

/// Writes one byte at a checked offset.
/// # Errors
///
/// Returns an error when `offset` is outside the destination structure.
fn set_byte(bytes: &mut [u8], offset: usize, value: u8) -> Result<()> {
    let target = bytes.get_mut(offset).ok_or(Error::TruncatedStructure)?;
    *target = value;
    Ok(())
}

/// Copies a fixed byte array from a checked offset.
/// # Errors
///
/// Returns an error when the fixed-width field overflows or is outside the source structure.
fn fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset.checked_add(N).ok_or(Error::ArithmeticOverflow)?;
    let slice = bytes.get(offset..end).ok_or(Error::TruncatedStructure)?;
    let mut output = [0_u8; N];
    memory::copy_exact(&mut output, slice)?;
    Ok(output)
}

/// Copies source bytes into a checked destination offset.
/// # Errors
///
/// Returns an error when the destination range overflows or is outside the target structure.
fn copy_into(target: &mut [u8], offset: usize, source: &[u8]) -> Result<()> {
    let end = offset
        .checked_add(source.len())
        .ok_or(Error::ArithmeticOverflow)?;
    memory::copy_exact(
        target
            .get_mut(offset..end)
            .ok_or(Error::TruncatedStructure)?,
        source,
    )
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
    use super::super::TestCryptographicOperation;
    use super::*;

    /// Salt used by fs-verity vector tests.
    const VECTOR_SALT: [u8; 3] = [1, 2, 3];
    /// Expected SHA-256 root hash for `hello world`, 1024-byte block, salt 010203.
    const SMALL_SHA256_ROOT: [u8; 32] = [
        0x79, 0x75, 0x77, 0xb8, 0xb6, 0xdc, 0x80, 0x3f, 0xca, 0xb3, 0x6d, 0x85, 0x17, 0x03, 0xee,
        0x04, 0x5b, 0xe0, 0x1a, 0x28, 0x68, 0x30, 0x40, 0x13, 0x80, 0xc6, 0x96, 0xee, 0x9b, 0x58,
        0x98, 0x84,
    ];
    /// Expected SHA-256 root hash for the multi-block vector.
    const LARGE_SHA256_ROOT: [u8; 32] = [
        0xf9, 0x23, 0xae, 0x67, 0x3b, 0x4f, 0xb5, 0x21, 0xc4, 0x5a, 0xb4, 0xc2, 0xfe, 0xea, 0x57,
        0x8e, 0xbd, 0x6a, 0xcf, 0x44, 0x9c, 0x5f, 0xe5, 0xa1, 0x0c, 0x7f, 0x3e, 0x80, 0x36, 0x36,
        0x98, 0xef,
    ];
    /// First two leaf hashes in the multi-block tree.
    const LARGE_TREE_FIRST_64: [u8; 64] = [
        0x39, 0x10, 0xb8, 0xaf, 0x79, 0xe8, 0x2b, 0xb3, 0xee, 0xd8, 0xc0, 0x75, 0xbd, 0x86, 0xa0,
        0xf7, 0x16, 0xb5, 0x0e, 0x04, 0x49, 0xb5, 0x62, 0x05, 0x30, 0xf6, 0xdf, 0xca, 0xa1, 0x3a,
        0xc2, 0x5b, 0x39, 0x10, 0xb8, 0xaf, 0x79, 0xe8, 0x2b, 0xb3, 0xee, 0xd8, 0xc0, 0x75, 0xbd,
        0x86, 0xa0, 0xf7, 0x16, 0xb5, 0x0e, 0x04, 0x49, 0xb5, 0x62, 0x05, 0x30, 0xf6, 0xdf, 0xca,
        0xa1, 0x3a, 0xc2, 0x5b,
    ];

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => {
                    let unexpected_error: Option<()> = None;
                    assert!(
                        unexpected_error.is_some(),
                        "unexpected verity error: {error:?}"
                    );
                    return;
                }
            }
        };
    }

    macro_rules! some {
        ($option:expr) => {
            match $option {
                Some(value) => value,
                None => {
                    let missing_value: Option<()> = None;
                    assert!(missing_value.is_some(), "missing verity test value");
                    return;
                }
            }
        };
    }

    #[test]
    fn ext4_verity_metadata_layout_places_descriptor_size_tail() {
        let layout = must!(Ext4VerityMetadataLayout::new(
            FileSize::from_bytes(1),
            must!(BlockSize::from_superblock_log(2)),
            8192,
            must!(
                u32::try_from(FSVERITY_DESCRIPTOR_BYTES + 16)
                    .map_err(|_| Error::ArithmeticOverflow)
            ),
        ));

        assert_eq!(layout.merkle_tree_offset(), 65_536);
        assert_eq!(layout.merkle_tree_bytes(), 8192);
        assert_eq!(layout.descriptor_offset(), 73_728);
        assert_eq!(layout.descriptor_bytes, 272);
        assert_eq!(layout.descriptor_size_offset(), 77_820);
        assert_eq!(layout.metadata_end(), 77_824);
    }

    #[test]
    fn ext4_verity_metadata_layout_rejects_bad_descriptor_and_overflow() {
        let oversized_descriptor = must!(
            FSVERITY_DESCRIPTOR_BYTES
                .checked_add(FSVERITY_MAX_SIGNATURE_BYTES)
                .and_then(|bytes| bytes.checked_add(1))
                .ok_or(Error::ArithmeticOverflow)
        );
        let oversized_descriptor =
            must!(u32::try_from(oversized_descriptor).map_err(|_| Error::ArithmeticOverflow));

        assert_eq!(
            Ext4VerityMetadataLayout::new(
                FileSize::from_bytes(0),
                must!(BlockSize::from_superblock_log(0)),
                0,
                must!(
                    u32::try_from(FSVERITY_DESCRIPTOR_BYTES - 1)
                        .map_err(|_| Error::ArithmeticOverflow)
                ),
            ),
            Err(Error::InvalidVerityMetadata)
        );
        assert_eq!(
            Ext4VerityMetadataLayout::new(
                FileSize::from_bytes(0),
                must!(BlockSize::from_superblock_log(0)),
                0,
                oversized_descriptor,
            ),
            Err(Error::InvalidVerityMetadata)
        );
        assert_eq!(
            Ext4VerityMetadataLayout::new(
                FileSize::from_bytes(u64::MAX),
                must!(BlockSize::from_superblock_log(0)),
                0,
                must!(
                    u32::try_from(FSVERITY_DESCRIPTOR_BYTES).map_err(|_| Error::ArithmeticOverflow)
                ),
            ),
            Err(Error::ArithmeticOverflow)
        );
    }

    #[test]
    fn stored_tree_size_matches_canonical_levels_across_fanout_boundaries() -> Result<()> {
        for (width, filesystem_log) in [(1024, 0), (4096, 2), (65_536, 6)] {
            let block = FsverityBlockSize::new(width)?;
            let filesystem = BlockSize::from_superblock_log(filesystem_log)?;
            let bytes = u64::from(width);
            for (algorithm, digest_bytes) in [
                (FsverityHashAlgorithm::Sha256, 32),
                (FsverityHashAlgorithm::Sha512, 64),
            ] {
                let descriptor = |size| {
                    FsverityDescriptor::new(
                        algorithm,
                        block,
                        size,
                        FsverityRootHash::zero(),
                        FsveritySalt::empty(),
                    )
                };
                let fanout = bytes
                    .checked_div(digest_bytes)
                    .ok_or(Error::ArithmeticOverflow)?;
                let first_edge = bytes.checked_mul(fanout).ok_or(Error::ArithmeticOverflow)?;
                let second_edge = first_edge
                    .checked_mul(fanout)
                    .ok_or(Error::ArithmeticOverflow)?;
                let plus =
                    |size: u64, extra| size.checked_add(extra).ok_or(Error::ArithmeticOverflow);
                for (size, blocks) in [
                    (0, 0),
                    (1, 0),
                    (bytes, 0),
                    (plus(bytes, 1)?, 1),
                    (first_edge, 1),
                    (plus(first_edge, 1)?, 3),
                    (second_edge, plus(fanout, 1)?),
                    (plus(second_edge, 1)?, plus(fanout, 4)?),
                ] {
                    let descriptor = descriptor(size)?;
                    let expected = bytes.checked_mul(blocks).ok_or(Error::ArithmeticOverflow)?;
                    let geometry = FsverityTreeGeometry::from_descriptor(&descriptor)?;
                    assert_eq!(
                        FsverityMerkleTree::stored_tree_bytes_for_descriptor(&descriptor)?,
                        expected
                    );
                    assert_eq!(geometry.tree_bytes, expected);
                    assert_eq!(geometry.level_at(geometry.level_count()), None);
                    if blocks == 0 {
                        assert_eq!(geometry.level_count(), 0);
                        assert_eq!(geometry.levels.capacity(), 0);
                    } else if blocks == 1 {
                        let children = if size == first_edge { fanout } else { 2 };
                        assert_eq!(geometry.level_count(), 1);
                        assert_eq!(geometry.levels.capacity(), 0);
                        assert_eq!(
                            geometry.level_at(0),
                            Some(FsverityMerkleLevel {
                                start_block: 0,
                                child_hashes: children,
                                blocks: 1,
                            })
                        );
                    } else {
                        assert!(geometry.level_count() > 1);
                        assert_eq!(geometry.level_count(), geometry.levels.len());
                        for (index, level) in geometry.levels.iter().enumerate() {
                            assert_eq!(geometry.level_at(index), Some(*level));
                        }
                    }
                    if size == plus(first_edge, 1)? {
                        assert_eq!(
                            geometry.levels,
                            [
                                FsverityMerkleLevel {
                                    start_block: 1,
                                    child_hashes: plus(fanout, 1)?,
                                    blocks: 2,
                                },
                                FsverityMerkleLevel {
                                    start_block: 0,
                                    child_hashes: 2,
                                    blocks: 1,
                                },
                            ],
                        );
                    }
                    let file = FileSize::from_bytes(size);
                    let layout = Ext4VerityMetadataLayout::new(file, filesystem, expected, 256)?;
                    assert_eq!(
                        Ext4VerityMetadataLayout::from_metadata_end(
                            file,
                            filesystem,
                            layout.metadata_end(),
                            256,
                            &descriptor,
                        )?,
                        layout
                    );
                }

                // Preserve the original checked rounding boundary rather than accepting
                // an extra byte just below u64::MAX with a different ceiling formula.
                let padding = bytes.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
                let largest = u64::MAX
                    .checked_sub(padding)
                    .ok_or(Error::ArithmeticOverflow)?;
                let last = descriptor(largest)?;
                assert_eq!(
                    FsverityMerkleTree::stored_tree_bytes_for_descriptor(&last)?,
                    FsverityTreeGeometry::from_descriptor(&last)?.tree_bytes
                );
                let too_large = descriptor(plus(largest, 1)?)?;
                assert_eq!(
                    FsverityMerkleTree::stored_tree_bytes_for_descriptor(&too_large),
                    Err(Error::ArithmeticOverflow)
                );
                assert_eq!(
                    FsverityTreeGeometry::from_descriptor(&too_large),
                    Err(Error::ArithmeticOverflow)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn fsverity_descriptor_round_trips_supported_layout() {
        let descriptor = must!(small_descriptor());
        let bytes = must!(descriptor.to_bytes(&FsveritySignature::empty()));

        assert_eq!(FsverityDescriptor::parse(&bytes), Ok(descriptor));
    }

    #[test]
    fn descriptor_signature_framing_matches_disk_vector() -> Result<()> {
        let wire: [u8; 260] = core::array::from_fn(|offset| match offset {
            0 | 1 => 1,
            2 => 10,
            3 => 3,
            4 => 4,
            8 => 11,
            16..48 => SMALL_SHA256_ROOT
                .get(offset.saturating_sub(16))
                .copied()
                .unwrap_or(0),
            80..=82 => u8::try_from(offset.saturating_sub(79)).unwrap_or(0),
            256 => 0x30,
            257 => 2,
            258 => 5,
            _ => 0,
        });
        let descriptor = FsverityDescriptor::parse(&wire)?;
        assert_eq!(descriptor.data_size(), 11);
        assert_eq!(descriptor.root_digest_bytes()?, SMALL_SHA256_ROOT);
        let signature = FsveritySignature::new(&[0x30, 2, 5, 0])?;
        assert_eq!(descriptor.to_bytes(&signature)?, wire);
        let mut oversized = wire;
        copy_into(
            &mut oversized,
            DESCRIPTOR_SIGNATURE_SIZE_OFFSET,
            &5_u32.to_le_bytes(),
        )?;
        assert_eq!(
            FsverityDescriptor::parse(&oversized),
            Err(Error::InvalidVerityMetadata)
        );
        assert_eq!(
            FsverityDescriptor::parse(&[0; 255]),
            Err(Error::TruncatedStructure)
        );
        Ok(())
    }

    #[test]
    fn fsverity_descriptor_rejects_reserved_and_unused_salt_bytes() {
        let mut unused_salt =
            must!(must!(small_descriptor()).to_bytes(&FsveritySignature::empty()));
        must!(set_byte(
            &mut unused_salt,
            some!(DESCRIPTOR_SALT_OFFSET.checked_add(4)),
            9,
        ));
        assert_eq!(
            FsverityDescriptor::parse(&unused_salt),
            Err(Error::InvalidVerityMetadata)
        );

        let mut trailing_reserved =
            must!(must!(small_descriptor()).to_bytes(&FsveritySignature::empty()));
        must!(set_byte(
            &mut trailing_reserved,
            DESCRIPTOR_RESERVED_OFFSET,
            1
        ));
        assert_eq!(
            FsverityDescriptor::parse(&trailing_reserved),
            Err(Error::InvalidVerityMetadata)
        );
    }

    #[test]
    fn fsverity_descriptor_rejects_unsupported_algorithm_and_block_size() {
        let mut algorithm = must!(must!(small_descriptor()).to_bytes(&FsveritySignature::empty()));
        must!(set_byte(
            &mut algorithm,
            DESCRIPTOR_HASH_ALGORITHM_OFFSET,
            99
        ));
        assert_eq!(
            FsverityDescriptor::parse(&algorithm),
            Err(Error::InvalidVerityMetadata)
        );

        let mut block_size = must!(must!(small_descriptor()).to_bytes(&FsveritySignature::empty()));
        must!(set_byte(
            &mut block_size,
            DESCRIPTOR_LOG_BLOCKSIZE_OFFSET,
            9
        ));
        assert_eq!(
            FsverityDescriptor::parse(&block_size),
            Err(Error::InvalidVerityMetadata)
        );
    }

    #[test]
    fn fsverity_merkle_tree_matches_sha256_single_block_vector() {
        let mut crypto = TestCryptographicOperation;
        let block_size = must!(FsverityBlockSize::new(1024));
        let salt = must!(FsveritySalt::new(&VECTOR_SALT));
        let tree = must!(FsverityMerkleTree::build(
            b"hello world",
            FsverityHashAlgorithm::Sha256,
            block_size,
            &salt,
            &mut crypto,
        ));

        assert_eq!(
            must!(tree.root_hash().digest_bytes(FsverityHashAlgorithm::Sha256)),
            &SMALL_SHA256_ROOT
        );
        assert!(tree.blocks().is_empty());
    }

    #[test]
    fn fsverity_merkle_tree_matches_sha256_multi_block_vector() {
        let mut crypto = TestCryptographicOperation;
        let block_size = must!(FsverityBlockSize::new(1024));
        let salt = must!(FsveritySalt::new(&VECTOR_SALT));
        let data = must!(repeating_data(3500));
        let tree = must!(FsverityMerkleTree::build(
            &data,
            FsverityHashAlgorithm::Sha256,
            block_size,
            &salt,
            &mut crypto
        ));

        assert_eq!(
            must!(tree.root_hash().digest_bytes(FsverityHashAlgorithm::Sha256)),
            &LARGE_SHA256_ROOT
        );
        assert_eq!(tree.blocks().len(), 1024);
        assert_eq!(
            some!(tree.blocks().get(..LARGE_TREE_FIRST_64.len())),
            &LARGE_TREE_FIRST_64
        );
    }

    #[test]
    fn fsverity_verifier_authenticates_only_one_requested_block_path() {
        let mut crypto = TestCryptographicOperation;
        let block_size = must!(FsverityBlockSize::new(1024));
        let block_bytes = must!(block_size.to_usize());
        let salt = must!(FsveritySalt::new(&VECTOR_SALT));
        let data_bytes = must!(
            block_bytes
                .checked_mul(130)
                .and_then(|bytes| bytes.checked_sub(17))
                .ok_or(Error::ArithmeticOverflow)
        );
        let data = must!(repeating_data(data_bytes));
        let tree = must!(FsverityMerkleTree::build(
            &data,
            FsverityHashAlgorithm::Sha256,
            block_size,
            &salt,
            &mut crypto
        ));
        let descriptor = must!(FsverityDescriptor::new(
            FsverityHashAlgorithm::Sha256,
            block_size,
            must!(u64::try_from(data.len()).map_err(|_| Error::ArithmeticOverflow)),
            tree.root_hash(),
            must!(salt.try_clone())
        ));
        let verifier = must!(FsverityVerifier::new(descriptor));
        assert_eq!(
            must!(u64::try_from(tree.blocks().len()).map_err(|_| Error::ArithmeticOverflow)),
            verifier.tree_bytes()
        );

        let data_block_index = 129_u64;
        let block_start =
            must!(usize::try_from(data_block_index).map_err(|_| Error::ArithmeticOverflow))
                .checked_mul(block_bytes)
                .ok_or(Error::ArithmeticOverflow);
        let block_start = must!(block_start);
        let mut data_block = must!(memory::repeated_vec(0_u8, block_bytes));
        let tail = some!(data.get(block_start..));
        let destination = some!(data_block.get_mut(..tail.len()));
        must!(memory::copy_exact(destination, tail));

        let mut verification =
            must!(verifier.begin_data_block(data_block_index, &data_block, &mut crypto));
        let first = some!(must!(verification.next_merkle_block()));
        assert_eq!(first.tree_byte_offset(), 5120);
        while let Some(location) = must!(verification.next_merkle_block()) {
            let start = must!(
                usize::try_from(location.tree_byte_offset()).map_err(|_| Error::ArithmeticOverflow)
            );
            let end = must!(
                start
                    .checked_add(block_bytes)
                    .ok_or(Error::ArithmeticOverflow)
            );
            must!(
                verification.verify_merkle_block(some!(tree.blocks().get(start..end)), &mut crypto)
            );
        }
        assert_eq!(verification.finish(), Ok(()));

        let incomplete =
            must!(verifier.begin_data_block(data_block_index, &data_block, &mut crypto));
        assert_eq!(incomplete.finish(), Err(Error::InvalidVerityMetadata));

        *some!(data_block.get_mut(0)) ^= 0x80;
        let mut corrupted =
            must!(verifier.begin_data_block(data_block_index, &data_block, &mut crypto));
        let location = some!(must!(corrupted.next_merkle_block()));
        let start = must!(
            usize::try_from(location.tree_byte_offset()).map_err(|_| Error::ArithmeticOverflow)
        );
        let end = must!(
            start
                .checked_add(block_bytes)
                .ok_or(Error::ArithmeticOverflow)
        );
        assert_eq!(
            corrupted.verify_merkle_block(some!(tree.blocks().get(start..end)), &mut crypto),
            Err(Error::VerityMismatch)
        );
    }

    #[test]
    fn fsverity_single_group_hashes_full_blocks_and_only_pads_the_tail() -> Result<()> {
        let mut crypto = TestCryptographicOperation;
        let block_size = FsverityBlockSize::new(1024)?;
        let full_block = repeating_data(1024)?;
        let mut data = full_block.clone();
        data.try_extend_from_slice(b"tail")?;
        let mut tail = memory::repeated_vec(0_u8, 1024)?;
        copy_into(&mut tail, 0, b"tail")?;
        let unsalted = FsveritySalt::empty();
        let max_salt = FsveritySalt::new(&[0xa5; FSVERITY_MAX_SALT_BYTES])?;

        for algorithm in [FsverityHashAlgorithm::Sha256, FsverityHashAlgorithm::Sha512] {
            for salt in [&unsalted, &max_salt] {
                let tree =
                    FsverityMerkleTree::build(&data, algorithm, block_size, salt, &mut crypto)?;
                let mut parent = memory::repeated_vec(0_u8, 1024)?;
                let full = hash_block(algorithm, salt, &full_block, &mut crypto)?;
                let last = hash_block(algorithm, salt, &tail, &mut crypto)?;
                copy_into(&mut parent, 0, full.bytes())?;
                copy_into(&mut parent, full.bytes().len(), last.bytes())?;
                assert_eq!(tree.blocks(), parent);
                assert_eq!(
                    tree.root_hash().digest_bytes(algorithm)?,
                    hash_block(algorithm, salt, &parent, &mut crypto)?.bytes()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn fsverity_build_preserves_max_salt_and_unsalted_vectors() -> Result<()> {
        use sha2::{Digest as _, Sha256};

        let mut data = repeating_data(40 * 1024 - 17)?;
        for (index, byte) in data.iter_mut().enumerate() {
            *byte ^= u8::try_from(index / 1024).map_err(|_| Error::ArithmeticOverflow)?;
        }
        let block_size = FsverityBlockSize::new(1024)?;
        let max_salt = FsveritySalt::new(&[0xa5; FSVERITY_MAX_SALT_BYTES])?;
        let plain = FsveritySalt::empty();
        let mut crypto = TestCryptographicOperation;
        // SHA-256 fingerprints cover each root digest followed by every stored block.
        for (algorithm, salt, tree_len, expected) in [
            (
                FsverityHashAlgorithm::Sha256,
                &max_salt,
                3072,
                [
                    0xcb, 0x2b, 0xa2, 0x56, 0xd1, 0xe9, 0xcf, 0x47, 0x92, 0xf2, 0x9c, 0xa7, 0xbb,
                    0x97, 0xbb, 0xc2, 0x3e, 0xcf, 0xc7, 0x16, 0xe4, 0x9a, 0xe6, 0x0c, 0x9b, 0x7b,
                    0x69, 0xee, 0x57, 0xc4, 0xbc, 0x77,
                ],
            ),
            (
                FsverityHashAlgorithm::Sha256,
                &plain,
                3072,
                [
                    0xf7, 0x21, 0x2b, 0x58, 0xe4, 0xbb, 0xb7, 0x24, 0x45, 0x2e, 0x34, 0x38, 0xc7,
                    0x54, 0x5b, 0x30, 0x09, 0x76, 0x82, 0x70, 0xc4, 0xac, 0x41, 0x7c, 0x6d, 0xf7,
                    0xee, 0x30, 0x3c, 0xdf, 0xf5, 0x72,
                ],
            ),
            (
                FsverityHashAlgorithm::Sha512,
                &max_salt,
                4096,
                [
                    0x22, 0x32, 0xbd, 0xd8, 0xa3, 0x8d, 0x5b, 0xe0, 0x86, 0xbb, 0x57, 0x6e, 0x2f,
                    0x76, 0x73, 0x0f, 0xa1, 0x0c, 0x02, 0x64, 0xf5, 0xb7, 0xa9, 0xa8, 0xde, 0x43,
                    0x05, 0x7b, 0x76, 0xf8, 0x54, 0xd8,
                ],
            ),
            (
                FsverityHashAlgorithm::Sha512,
                &plain,
                4096,
                [
                    0xb0, 0x55, 0x14, 0xc8, 0x94, 0x12, 0xc7, 0x14, 0x36, 0x0c, 0xfd, 0xbb, 0xb4,
                    0xf9, 0x28, 0x7f, 0x83, 0x90, 0x77, 0xfc, 0x1e, 0xd3, 0x36, 0x92, 0x65, 0x3d,
                    0x9b, 0xf3, 0xdb, 0xa4, 0x14, 0x72,
                ],
            ),
        ] {
            let tree = FsverityMerkleTree::build(&data, algorithm, block_size, salt, &mut crypto)?;
            let root = tree.root_hash();
            let fingerprint: [u8; 32] = Sha256::new()
                .chain_update(root.digest_bytes(algorithm)?)
                .chain_update(tree.blocks())
                .finalize()
                .into();
            assert_eq!(tree.blocks().len(), tree_len);
            assert_eq!(fingerprint, expected);
            // Forty data blocks leave eight digests in the last leaf for either algorithm.
            let populated = algorithm
                .digest_bytes()
                .checked_mul(8)
                .ok_or(Error::ArithmeticOverflow)?;
            let tail = tree
                .blocks()
                .last_chunk::<1024>()
                .and_then(|leaf| leaf.get(populated..))
                .ok_or(Error::InvalidVerityMetadata)?;
            assert!(tail.iter().all(|byte| *byte == 0));
        }

        let empty = FsverityMerkleTree::build(
            &[],
            FsverityHashAlgorithm::Sha512,
            block_size,
            &max_salt,
            &mut crypto,
        )?;
        assert_eq!(empty.root_hash(), FsverityRootHash::zero());
        assert!(empty.blocks().is_empty());
        Ok(())
    }

    #[test]
    fn flatten_verity_levels_reuses_only_a_compact_single_level() -> Result<()> {
        let mut level = memory::repeated_vec(0x42_u8, 1024)?;
        while level.len() < level.capacity() {
            level.try_push(0x42)?;
        }
        let original = level.as_ptr();
        let len = level.len();
        let stored = flatten_merkle_levels(alloc::vec![level])?;
        assert_eq!(stored.as_ptr(), original);
        assert_eq!(stored.len(), len);
        assert_eq!(stored.capacity(), len);
        assert!(stored.iter().all(|byte| *byte == 0x42));

        let mut oversized = memory::repeated_vec(0x55_u8, 1024)?;
        oversized
            .try_reserve_exact(oversized.len())
            .map_err(|_| Error::OutOfMemory)?;
        let original = oversized.as_ptr();
        let mut copied = Vec::new();
        copied.try_extend_from_slice(&oversized)?;
        let stored = flatten_merkle_levels(alloc::vec![oversized])?;
        assert_ne!(stored.as_ptr(), original);
        assert_eq!(stored, copied);
        assert_eq!(stored.capacity(), copied.capacity());
        Ok(())
    }

    #[test]
    fn fsverity_empty_file_has_zero_root_and_no_tree_blocks() {
        let mut crypto = TestCryptographicOperation;
        let block_size = must!(FsverityBlockSize::new(1024));
        let salt = FsveritySalt::empty();
        let tree = must!(FsverityMerkleTree::build(
            &[],
            FsverityHashAlgorithm::Sha512,
            block_size,
            &salt,
            &mut crypto
        ));

        assert_eq!(tree.root_hash(), FsverityRootHash::zero());
        assert!(tree.blocks().is_empty());
    }

    #[test]
    fn fsverity_requested_block_verifier_walks_only_its_authentication_path() {
        let mut crypto = TestCryptographicOperation;
        let block_size = must!(FsverityBlockSize::new(1024));
        let salt = must!(FsveritySalt::new(&VECTOR_SALT));
        let data = must!(repeating_data(40 * 1024));

        for algorithm in [FsverityHashAlgorithm::Sha256, FsverityHashAlgorithm::Sha512] {
            let tree = must!(FsverityMerkleTree::build(
                &data,
                algorithm,
                block_size,
                &salt,
                &mut crypto
            ));
            let descriptor = must!(FsverityDescriptor::new(
                algorithm,
                block_size,
                u64::try_from(data.len()).unwrap_or(u64::MAX),
                tree.root_hash(),
                salt.clone(),
            ));
            let verifier = must!(FsverityVerifier::new(descriptor));

            assert_eq!(
                verifier.tree_bytes(),
                u64::try_from(tree.blocks().len()).unwrap_or(u64::MAX)
            );
            for data_block in [0_u64, 17, 39] {
                assert_eq!(
                    verify_stored_data_block(
                        &verifier,
                        &data,
                        tree.blocks(),
                        data_block,
                        &mut crypto
                    ),
                    Ok(())
                );
            }
        }
    }

    /// Reference provider checking the exact padded data, leaf and root inputs for one read.
    struct ReadProofHashes<'a> {
        /// Descriptor algorithm expected for all three provider calls.
        algorithm: FsverityHashAlgorithm,
        /// Original salt, empty for the unpadded variant.
        salt: &'a [u8],
        /// Independent data, leaf and root blocks in proof traversal order.
        blocks: [&'a [u8]; 3],
        /// Number of admitted provider calls.
        next: usize,
    }

    impl ReadProofHashes<'_> {
        /// Checks algorithm, padding and block bytes before accepting a provider call.
        /// # Errors
        /// Rejects a missing provider input or impossible test dimensions.
        fn check(&mut self, algorithm: FsverityHashAlgorithm, input: &[u8]) -> Result<()> {
            assert_eq!(algorithm, self.algorithm);
            let expected = self
                .blocks
                .get(self.next)
                .ok_or(Error::CryptographicFailure)?;
            let prefix = if self.salt.is_empty() {
                0
            } else {
                match algorithm {
                    FsverityHashAlgorithm::Sha256 => 64,
                    FsverityHashAlgorithm::Sha512 => 128,
                }
            };
            let (salt, block) = input
                .split_at_checked(prefix)
                .ok_or(Error::CryptographicFailure)?;
            assert_eq!(salt.get(..self.salt.len()), Some(self.salt));
            assert!(
                salt.get(self.salt.len()..)
                    .is_some_and(|padding| padding.iter().all(|byte| *byte == 0))
            );
            assert_eq!(block, *expected);
            self.next = self.next.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            Ok(())
        }
    }

    impl CryptographicOperation for ReadProofHashes<'_> {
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

        fn sha256(&mut self, input: &[u8]) -> Result<[u8; 32]> {
            self.check(FsverityHashAlgorithm::Sha256, input)?;
            TestCryptographicOperation.sha256(input)
        }

        fn sha512(&mut self, input: &[u8]) -> Result<[u8; 64]> {
            self.check(FsverityHashAlgorithm::Sha512, input)?;
            TestCryptographicOperation.sha512(input)
        }
    }

    #[test]
    fn fsverity_read_proofs_cover_padded_eof_with_or_without_salt() -> Result<()> {
        let block_size = FsverityBlockSize::new(1024)?;
        let mut padded = repeating_data(40 * 1024)?;
        for (index, byte) in padded.iter_mut().enumerate() {
            *byte ^= u8::try_from(index / 1024).map_err(|_| Error::ArithmeticOverflow)?;
        }
        let data_size = padded
            .len()
            .checked_sub(17)
            .ok_or(Error::ArithmeticOverflow)?;
        padded
            .get_mut(data_size..)
            .ok_or(Error::InvalidVerityMetadata)?
            .fill(0);
        let unpadded = padded
            .get(..data_size)
            .ok_or(Error::InvalidVerityMetadata)?;
        let salted = FsveritySalt::new(&[0xa5; FSVERITY_MAX_SALT_BYTES])?;
        let plain = FsveritySalt::empty();
        let mut crypto = TestCryptographicOperation;
        for (algorithm, fanout) in [
            (FsverityHashAlgorithm::Sha256, 32),
            (FsverityHashAlgorithm::Sha512, 16),
        ] {
            for salt in [&salted, &plain] {
                let tree =
                    FsverityMerkleTree::build(unpadded, algorithm, block_size, salt, &mut crypto)?;
                let verifier = FsverityVerifier::new(FsverityDescriptor::new(
                    algorithm,
                    block_size,
                    u64::try_from(data_size).map_err(|_| Error::ArithmeticOverflow)?,
                    tree.root_hash(),
                    salt.try_clone()?,
                )?)?;
                for data_block in [0_usize, 17, 39] {
                    let data = padded
                        .as_chunks::<1024>()
                        .0
                        .get(data_block)
                        .ok_or(Error::InvalidVerityMetadata)?;
                    let leaf_index = data_block
                        .checked_div(fanout)
                        .ok_or(Error::ArithmeticOverflow)?
                        .checked_add(1)
                        .ok_or(Error::ArithmeticOverflow)?;
                    let blocks = tree.blocks().as_chunks::<1024>().0;
                    let top = blocks.first().ok_or(Error::InvalidVerityMetadata)?;
                    let leaf = blocks.get(leaf_index).ok_or(Error::InvalidVerityMetadata)?;
                    let mut proof = ReadProofHashes {
                        algorithm,
                        salt: salt.bytes(),
                        blocks: [data, leaf, top],
                        next: 0,
                    };
                    verify_stored_data_block(
                        &verifier,
                        &padded,
                        tree.blocks(),
                        u64::try_from(data_block).map_err(|_| Error::ArithmeticOverflow)?,
                        &mut proof,
                    )?;
                    assert_eq!(proof.next, 3);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fsverity_requested_block_verifier_rejects_every_proof_layer_corruption() {
        let mut crypto = TestCryptographicOperation;
        let algorithm = FsverityHashAlgorithm::Sha512;
        let block_size = must!(FsverityBlockSize::new(1024));
        let salt = must!(FsveritySalt::new(&VECTOR_SALT));
        let data = must!(repeating_data(40 * 1024));
        let tree = must!(FsverityMerkleTree::build(
            &data,
            algorithm,
            block_size,
            &salt,
            &mut crypto
        ));
        let descriptor = must!(FsverityDescriptor::new(
            algorithm,
            block_size,
            u64::try_from(data.len()).unwrap_or(u64::MAX),
            tree.root_hash(),
            salt.clone(),
        ));
        let verifier = must!(FsverityVerifier::new(descriptor));

        let mut corrupt_data = data.clone();
        *some!(corrupt_data.get_mut(0)) ^= 0x80;
        assert_eq!(
            verify_stored_data_block(&verifier, &corrupt_data, tree.blocks(), 0, &mut crypto),
            Err(Error::VerityMismatch)
        );

        let mut corrupt_leaf = tree.blocks().to_vec();
        *some!(corrupt_leaf.get_mut(1024)) ^= 0x80;
        assert_eq!(
            verify_stored_data_block(&verifier, &data, &corrupt_leaf, 0, &mut crypto),
            Err(Error::VerityMismatch)
        );

        let mut corrupt_parent = tree.blocks().to_vec();
        *some!(corrupt_parent.get_mut(900)) ^= 0x80;
        assert_eq!(
            verify_stored_data_block(&verifier, &data, &corrupt_parent, 0, &mut crypto),
            Err(Error::VerityMismatch)
        );

        let wrong_root = must!(FsverityDescriptor::new(
            algorithm,
            block_size,
            u64::try_from(data.len()).unwrap_or(u64::MAX),
            FsverityRootHash::zero(),
            salt,
        ));
        let wrong_root_verifier = must!(FsverityVerifier::new(wrong_root));
        assert_eq!(
            verify_stored_data_block(&wrong_root_verifier, &data, tree.blocks(), 0, &mut crypto),
            Err(Error::VerityMismatch)
        );
    }

    /// Authenticates one stored data block through only the proof blocks selected by the verifier.
    /// # Errors
    ///
    /// Returns an error when the selected data/proof range is absent or authentication fails.
    fn verify_stored_data_block(
        verifier: &FsverityVerifier,
        data: &[u8],
        tree: &[u8],
        data_block: u64,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        let block_bytes = verifier.block_size().to_usize()?;
        let start = usize::try_from(data_block)
            .map_err(|_| Error::ArithmeticOverflow)?
            .checked_mul(block_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(block_bytes)
            .ok_or(Error::ArithmeticOverflow)?;
        let mut verification = verifier.begin_data_block(
            data_block,
            data.get(start..end).ok_or(Error::InvalidVerityMetadata)?,
            crypto,
        )?;
        while let Some(location) = verification.next_merkle_block()? {
            let proof_start = usize::try_from(location.tree_byte_offset())
                .map_err(|_| Error::ArithmeticOverflow)?;
            let proof_end = proof_start
                .checked_add(block_bytes)
                .ok_or(Error::ArithmeticOverflow)?;
            verification.verify_merkle_block(
                tree.get(proof_start..proof_end)
                    .ok_or(Error::InvalidVerityMetadata)?,
                crypto,
            )?;
        }
        verification.finish()
    }

    /// Builds the single-block vector descriptor.
    /// # Errors
    ///
    /// Returns an error when the fixed digest, block size, root hash, salt, or descriptor fields are
    /// rejected by their domain constructors.
    fn small_descriptor() -> Result<FsverityDescriptor> {
        let digest =
            FsverityDigest::new(FsverityHashAlgorithm::Sha256, SMALL_SHA256_ROOT.to_vec())?;
        FsverityDescriptor::new(
            FsverityHashAlgorithm::Sha256,
            FsverityBlockSize::new(1024)?,
            11,
            FsverityRootHash::from_digest(&digest)?,
            FsveritySalt::new(&VECTOR_SALT)?,
        )
    }

    /// Builds deterministic multi-block test data.
    /// # Errors
    ///
    /// The checked byte conversion would report `ArithmeticOverflow` outside `u8`; reducing
    /// the index modulo 256 keeps every generated value in range.
    fn repeating_data(len: usize) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        for index in 0..len {
            data.push(u8::try_from(index % 256).map_err(|_| Error::ArithmeticOverflow)?);
        }
        Ok(data)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fixture errors propagate"
)]
mod image_tests {
    use super::*;
    use crate::protection::TestCryptographicOperation;
    use crate::{FsverityBlockSize, FsverityHashAlgorithm, FsveritySalt, FsveritySignature};

    /// # Errors
    /// Returns fixture allocation, layout or serialization errors.
    /// # Panics
    /// Fails if the tree, alignment, signed descriptor, padding or size tail changes.
    #[test]
    fn verity_metadata_extends_empty_and_multilevel_trees_in_wire_order() -> Result<()> {
        let algorithm = FsverityHashAlgorithm::Sha256;
        let block = FsverityBlockSize::new(1024)?;
        let filesystem = BlockSize::from_superblock_log(2)?;
        let signature = FsveritySignature::new(&memory::repeated_vec(0x5a, 4096)?)?;
        let unsigned = FsveritySignature::empty();
        // Empty, single data block, one tree level and two tree levels. A signed
        // descriptor spans two filesystem blocks independently of the tree size.
        for (size, stored, slot, total, signature) in [
            (0, 0, 0, 4096, &unsigned),
            (513, 0, 0, 8192, &signature),
            (1025, 1024, 4096, 8192, &unsigned),
            (40 * 1024, 3072, 4096, 12288, &signature),
        ] {
            let salt = FsveritySalt::empty();
            let data = memory::repeated_vec(0x42, size)?;
            let tree = FsverityMerkleTree::build(
                &data,
                algorithm,
                block,
                &salt,
                &mut TestCryptographicOperation,
            )?;
            assert_eq!(tree.blocks().len(), stored);
            let size = u64::try_from(size).map_err(|_| Error::ArithmeticOverflow)?;
            let descriptor =
                FsverityDescriptor::new(algorithm, block, size, tree.root_hash(), salt)?
                    .to_bytes(signature)?;
            let length = u32::try_from(descriptor.len()).map_err(|_| Error::ArithmeticOverflow)?;
            let layout = Ext4VerityMetadataLayout::new(
                FileSize::from_bytes(size),
                filesystem,
                u64::try_from(stored).map_err(|_| Error::ArithmeticOverflow)?,
                length,
            )?;
            let mut expected = memory::repeated_vec(0_u8, total)?;
            let (prefix, tail) = expected
                .split_at_mut_checked(slot)
                .ok_or(Error::DeviceRange)?;
            memory::copy_exact(
                prefix.get_mut(..stored).ok_or(Error::DeviceRange)?,
                tree.blocks(),
            )?;
            memory::copy_exact(
                tail.get_mut(..descriptor.len()).ok_or(Error::DeviceRange)?,
                &descriptor,
            )?;
            memory::copy_exact(
                tail.last_chunk_mut::<4>().ok_or(Error::DeviceRange)?,
                &length.to_le_bytes(),
            )?;

            let mut blocks = tree.into_blocks();
            if stored == 1024 {
                blocks
                    .try_reserve_exact(total.checked_sub(stored).ok_or(Error::DeviceRange)?)
                    .map_err(|_| Error::OutOfMemory)?;
            }
            let reusable = (blocks.capacity() >= total).then_some(blocks.as_ptr());
            let actual = layout.encode_image(blocks, &descriptor)?;
            assert_eq!(actual, expected);
            if let Some(pointer) = reusable {
                assert_eq!(actual.as_ptr(), pointer);
            }
        }
        Ok(())
    }
}
