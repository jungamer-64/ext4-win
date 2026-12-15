//! fscrypt v2 policy, context, and mount-key domain.

use alloc::vec::Vec;
use core::fmt;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use crate::protection::crypto::CryptographicOperation;

/// Serialized fscrypt v2 policy size.
#[cfg(test)]
pub const FSCRYPT_POLICY_V2_BYTES: usize = 24;
/// Serialized fscrypt v2 context size.
pub const FSCRYPT_CONTEXT_V2_BYTES: usize = 40;

/// Prefix used for reversible no-key filename display names.
const FSCRYPT_NOKEY_NAME_PREFIX: &[u8] = b"_fscrypt_";
/// fscrypt v2 policy version byte.
#[cfg(test)]
const FSCRYPT_POLICY_V2: u8 = 2;
/// fscrypt v2 context version byte.
const FSCRYPT_CONTEXT_V2: u8 = 2;
/// fscrypt AES-256-XTS mode number.
const FSCRYPT_MODE_AES_256_XTS: u8 = 1;
/// fscrypt AES-256-CBC-CTS filename mode number.
const FSCRYPT_MODE_AES_256_CTS: u8 = 4;
/// Mask selecting the fscrypt filename padding policy.
const FSCRYPT_POLICY_FLAGS_PAD_MASK: u8 = 0x03;
/// All fscrypt policy flags accepted by the first v2 AES domain.
const FSCRYPT_SUPPORTED_POLICY_FLAGS: u8 = FSCRYPT_POLICY_FLAGS_PAD_MASK;
/// Minimum raw key length for AES-256 fscrypt policies.
const FSCRYPT_AES_256_MIN_MASTER_KEY_BYTES: usize = 32;
/// Maximum raw key length accepted by fscrypt for software keys.
const FSCRYPT_MAX_RAW_KEY_BYTES: usize = 64;
/// Length of fscrypt v2 key identifiers.
const FSCRYPT_KEY_IDENTIFIER_BYTES: usize = 16;
/// Length of per-file fscrypt nonces.
const FSCRYPT_FILE_NONCE_BYTES: usize = 16;
/// AES-256-XTS key bytes derived for file contents.
const FSCRYPT_AES_256_XTS_KEY_BYTES: usize = 64;
/// AES-256-CBC-CTS key bytes derived for filenames.
const FSCRYPT_AES_256_CBC_CTS_KEY_BYTES: usize = 32;
/// Prefix used by Linux fscrypt before the HKDF context byte.
const FSCRYPT_HKDF_INFO_PREFIX: &[u8; 8] = b"fscrypt\0";
/// Offset of the version field in a v2 policy or context.
const FSCRYPT_VERSION_OFFSET: usize = 0;
/// Offset of the contents-mode field in a v2 policy or context.
const FSCRYPT_CONTENTS_MODE_OFFSET: usize = 1;
/// Offset of the filenames-mode field in a v2 policy or context.
const FSCRYPT_FILENAMES_MODE_OFFSET: usize = 2;
/// Offset of the flags field in a v2 policy or context.
const FSCRYPT_FLAGS_OFFSET: usize = 3;
/// Offset of the log2 data-unit-size field in a v2 policy or context.
const FSCRYPT_LOG2_DATA_UNIT_SIZE_OFFSET: usize = 4;
/// Offset of the reserved field in a v2 policy or context.
const FSCRYPT_RESERVED_OFFSET: usize = 5;
/// Offset of the master-key identifier in a v2 policy or context.
const FSCRYPT_MASTER_KEY_IDENTIFIER_OFFSET: usize = 8;
/// Offset of the per-file nonce in a v2 context.
const FSCRYPT_NONCE_OFFSET: usize = 24;
/// URL-safe base64 alphabet used for no-key display names.
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Filesystem-wide fscrypt v2 raw-key identifier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FscryptKeyIdentifier([u8; FSCRYPT_KEY_IDENTIFIER_BYTES]);

/// Mount-local fscrypt master-key presence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FscryptKeyPresence {
    /// The key is installed in this mount context.
    Present,
    /// The key is absent from this mount context.
    Absent,
}

impl FscryptKeyIdentifier {
    /// Creates a key identifier from the 16-byte fscrypt v2 key id.
    #[must_use]
    pub const fn new(bytes: [u8; FSCRYPT_KEY_IDENTIFIER_BYTES]) -> Self {
        Self(bytes)
    }

    /// Derives the fscrypt v2 identifier for a raw software master key.
    ///
    /// # Errors
    /// Returns an error when the raw key length is outside the supported AES-256 fscrypt v2 range
    /// or the operation-owned crypto provider cannot complete HKDF-SHA512.
    pub fn for_raw_master_key(
        bytes: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Self> {
        validate_raw_master_key(bytes)?;
        let mut identifier = [0_u8; FSCRYPT_KEY_IDENTIFIER_BYTES];
        fscrypt_hkdf_expand(
            crypto,
            bytes,
            FscryptHkdfContext::RawKeyIdentifier,
            None,
            &mut identifier,
        )?;
        Ok(Self(identifier))
    }

    /// Returns the raw key identifier bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; FSCRYPT_KEY_IDENTIFIER_BYTES] {
        self.0
    }
}

/// Per-file fscrypt nonce stored in the encryption context xattr.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FscryptFileNonce([u8; FSCRYPT_FILE_NONCE_BYTES]);

impl FscryptFileNonce {
    /// Creates a per-file nonce from the 16-byte on-disk value.
    #[must_use]
    pub const fn new(bytes: [u8; FSCRYPT_FILE_NONCE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the raw nonce bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; FSCRYPT_FILE_NONCE_BYTES] {
        self.0
    }
}

/// fscrypt contents encryption mode accepted by this driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FscryptContentsMode {
    /// AES-256-XTS for regular file contents.
    Aes256Xts,
}

impl FscryptContentsMode {
    /// Parses a serialized fscrypt contents-mode byte.
    /// # Errors
    ///
    /// Returns an error when the contents mode is not the supported AES-256-XTS profile.
    fn parse(value: u8) -> Result<Self> {
        match value {
            FSCRYPT_MODE_AES_256_XTS => Ok(Self::Aes256Xts),
            _ => Err(Error::InvalidEncryptionContext),
        }
    }

    /// Returns the Linux fscrypt mode number.
    #[must_use]
    pub const fn mode_number(self) -> u8 {
        match self {
            Self::Aes256Xts => FSCRYPT_MODE_AES_256_XTS,
        }
    }
}

/// fscrypt filenames encryption mode accepted by this driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FscryptFilenamesMode {
    /// AES-256-CBC-CTS for directory entry names.
    Aes256CbcCts,
}

impl FscryptFilenamesMode {
    /// Parses a serialized fscrypt filenames-mode byte.
    /// # Errors
    ///
    /// Returns an error when the filenames mode is not the supported AES-256-CBC-CTS profile.
    fn parse(value: u8) -> Result<Self> {
        match value {
            FSCRYPT_MODE_AES_256_CTS => Ok(Self::Aes256CbcCts),
            _ => Err(Error::InvalidEncryptionContext),
        }
    }

    /// Returns the Linux fscrypt mode number.
    #[must_use]
    pub const fn mode_number(self) -> u8 {
        match self {
            Self::Aes256CbcCts => FSCRYPT_MODE_AES_256_CTS,
        }
    }
}

/// fscrypt filename padding encoded in policy flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FscryptFilenamePadding {
    /// Pad encrypted names to a 4-byte boundary.
    Pad4,
    /// Pad encrypted names to an 8-byte boundary.
    Pad8,
    /// Pad encrypted names to a 16-byte boundary.
    Pad16,
    /// Pad encrypted names to a 32-byte boundary.
    Pad32,
}

impl FscryptFilenamePadding {
    /// Parses a supported v2 policy flags byte.
    /// # Errors
    ///
    /// Returns an error when unsupported policy flag bits are set.
    fn parse(flags: u8) -> Result<Self> {
        if flags & !FSCRYPT_SUPPORTED_POLICY_FLAGS != 0 {
            return Err(Error::InvalidEncryptionContext);
        }
        match flags & FSCRYPT_POLICY_FLAGS_PAD_MASK {
            0x00 => Ok(Self::Pad4),
            0x01 => Ok(Self::Pad8),
            0x02 => Ok(Self::Pad16),
            0x03 => Ok(Self::Pad32),
            _ => Err(Error::InvalidEncryptionContext),
        }
    }

    /// Returns the serialized flags bits for this padding policy.
    #[must_use]
    pub const fn flags(self) -> u8 {
        match self {
            Self::Pad4 => 0x00,
            Self::Pad8 => 0x01,
            Self::Pad16 => 0x02,
            Self::Pad32 => 0x03,
        }
    }

    /// Returns the plaintext filename length-hiding alignment in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Pad4 => 4,
            Self::Pad8 => 8,
            Self::Pad16 => 16,
            Self::Pad32 => 32,
        }
    }
}

/// fscrypt contents data-unit size accepted by this driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FscryptDataUnitSize {
    /// Use the ext4 filesystem block size.
    FilesystemBlock,
}

impl FscryptDataUnitSize {
    /// Parses the v2 policy data-unit-size byte.
    /// # Errors
    ///
    /// Returns an error when the data-unit size is not the filesystem-block default.
    fn parse(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::FilesystemBlock),
            _ => Err(Error::InvalidEncryptionContext),
        }
    }

    /// Returns the serialized log2 data-unit-size byte.
    #[must_use]
    pub const fn log2_value(self) -> u8 {
        match self {
            Self::FilesystemBlock => 0,
        }
    }
}

/// Validated fscrypt v2 policy in the supported AES configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FscryptPolicyV2 {
    /// Contents encryption mode.
    contents_mode: FscryptContentsMode,
    /// Filenames encryption mode.
    filenames_mode: FscryptFilenamesMode,
    /// Filename padding policy.
    filename_padding: FscryptFilenamePadding,
    /// Contents data-unit size.
    data_unit_size: FscryptDataUnitSize,
    /// Master-key identifier.
    master_key_identifier: FscryptKeyIdentifier,
}

impl FscryptPolicyV2 {
    /// Parses a Linux `struct fscrypt_policy_v2` byte image.
    ///
    /// # Errors
    /// Returns an error when the image is not exactly v2 AES-256-XTS plus
    /// AES-256-CBC-CTS with only supported flags.
    #[cfg(test)]
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        require_exact_len(bytes, FSCRYPT_POLICY_V2_BYTES)?;
        parse_policy_fields(bytes, FSCRYPT_POLICY_V2)
    }

    /// Serializes this policy as Linux `struct fscrypt_policy_v2` bytes.
    /// # Errors
    ///
    /// Returns an error if the fixed-size policy image cannot contain one of its fields.
    #[cfg(test)]
    pub fn to_bytes(self) -> Result<[u8; FSCRYPT_POLICY_V2_BYTES]> {
        let mut bytes = [0_u8; FSCRYPT_POLICY_V2_BYTES];
        write_policy_fields(&mut bytes, FSCRYPT_POLICY_V2, self)?;
        Ok(bytes)
    }

    /// Contents encryption mode.
    #[must_use]
    pub const fn contents_mode(self) -> FscryptContentsMode {
        self.contents_mode
    }

    /// Filenames encryption mode.
    #[must_use]
    pub const fn filenames_mode(self) -> FscryptFilenamesMode {
        self.filenames_mode
    }

    /// Filename padding policy.
    #[must_use]
    pub const fn filename_padding(self) -> FscryptFilenamePadding {
        self.filename_padding
    }

    /// Contents data-unit size.
    #[must_use]
    pub const fn data_unit_size(self) -> FscryptDataUnitSize {
        self.data_unit_size
    }

    /// Master-key identifier selected by this policy.
    #[must_use]
    pub const fn master_key_identifier(self) -> FscryptKeyIdentifier {
        self.master_key_identifier
    }
}

/// Validated on-disk fscrypt v2 context in the supported AES configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FscryptContextV2 {
    /// Policy fields inherited by this inode.
    policy: FscryptPolicyV2,
    /// Per-file nonce.
    nonce: FscryptFileNonce,
}

impl FscryptContextV2 {
    /// Creates a per-inode v2 context from an inherited policy and new nonce.
    #[must_use]
    pub const fn new(policy: FscryptPolicyV2, nonce: FscryptFileNonce) -> Self {
        Self { policy, nonce }
    }

    /// Parses a Linux `struct fscrypt_context_v2` byte image.
    ///
    /// # Errors
    /// Returns an error when the image is not exactly a supported fscrypt v2
    /// context.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        require_exact_len(bytes, FSCRYPT_CONTEXT_V2_BYTES)?;
        let policy = parse_policy_fields(bytes, FSCRYPT_CONTEXT_V2)?;
        let nonce = FscryptFileNonce::new(fixed(bytes, FSCRYPT_NONCE_OFFSET)?);
        Ok(Self { policy, nonce })
    }

    /// Serializes this context as Linux `struct fscrypt_context_v2` bytes.
    /// # Errors
    ///
    /// Returns an error if the fixed-size context image cannot contain one of its fields.
    pub fn to_bytes(self) -> Result<[u8; FSCRYPT_CONTEXT_V2_BYTES]> {
        let mut bytes = [0_u8; FSCRYPT_CONTEXT_V2_BYTES];
        write_policy_fields(&mut bytes, FSCRYPT_CONTEXT_V2, self.policy)?;
        let nonce_end = FSCRYPT_NONCE_OFFSET
            .checked_add(FSCRYPT_FILE_NONCE_BYTES)
            .ok_or(Error::ArithmeticOverflow)?;
        memory::copy_exact(
            bytes
                .get_mut(FSCRYPT_NONCE_OFFSET..nonce_end)
                .ok_or(Error::InvalidEncryptionContext)?,
            &self.nonce.bytes(),
        )?;
        Ok(bytes)
    }

    /// Policy fields from this context.
    #[must_use]
    pub const fn policy(self) -> FscryptPolicyV2 {
        self.policy
    }

    /// Per-file nonce from this context.
    #[must_use]
    pub const fn nonce(self) -> FscryptFileNonce {
        self.nonce
    }
}

/// A bounded ciphertext identity with the complete route needed for keyless lookup.
/// Display bytes contain little-endian primary/secondary words followed by the ciphertext
/// under `_fscrypt_`, or its complete SHA-256 under `_fscrypt_.`, all base64url without padding.
/// The reversible limit reserves eight route bytes while keeping every display within 255 bytes.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct FscryptNoKeyName {
    /// Primary and secondary route, supplied by the owning directory's index profile.
    hash: crate::disk_format::directory_hash::DirectoryHash,
    /// Complete ciphertext or its strong identity when reversible display would exceed 255 bytes.
    identity: CiphertextIdentity,
}

/// Ciphertext identity selected solely by the bounded display-name capacity.
#[derive(Debug, Eq, PartialEq)]
enum CiphertextIdentity {
    /// Entire ciphertext retained for reversible display.
    Complete(crate::Ext4Name),
    /// SHA-256 of the complete ciphertext for names outside reversible display capacity.
    Digest([u8; 32]),
}

impl FscryptNoKeyName {
    /// Projects a complete route and ciphertext identity within the visible component bound.
    /// The hint preserves stored keyed routing or a computed unkeyed route for abbreviated names.
    /// Complete ciphertext can be rehashed under the current unkeyed index profile.
    /// # Errors
    /// Rejects an invalid ciphertext length or reserved route. Up to 176 bytes are copied
    /// as a complete name, which can fail allocation; longer names require a SHA-256 digest.
    pub(crate) fn from_ciphertext(
        ciphertext: &[u8],
        hash: crate::disk_format::directory_hash::DirectoryHash,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Self> {
        validate_ciphertext_filename_len(ciphertext.len())?;
        let hash =
            crate::disk_format::directory_hash::DirectoryHash::from_stored(hash.major, hash.minor)?;
        let identity = if ciphertext.len() <= 176 {
            CiphertextIdentity::Complete(crate::Ext4Name::from_disk(ciphertext)?)
        } else {
            CiphertextIdentity::Digest(crypto.sha256(ciphertext)?)
        };
        Ok(Self { hash, identity })
    }

    /// Parses a complete or digest-form no-key name. A name without either prefix returns
    /// `None` rather than a decoding error.
    /// # Errors
    /// Rejects noncanonical base64url, invalid route fields, a digest frame other than 40
    /// bytes or an invalid complete ciphertext name. Decoding or owning a name can fail to
    /// allocate.
    pub(crate) fn from_display(display: &[u8]) -> Result<Option<Self>> {
        let (encoded, digest) = if let Some(encoded) = display.strip_prefix(b"_fscrypt_.") {
            (encoded, true)
        } else if let Some(encoded) = display.strip_prefix(FSCRYPT_NOKEY_NAME_PREFIX) {
            (encoded, false)
        } else {
            return Ok(None);
        };
        let wire = base64url_decode_nopad(encoded)?;
        let hash = crate::disk_format::directory_hash::DirectoryHash::from_stored(
            u32::from_le_bytes(fixed(&wire, 0).map_err(|_| Error::InvalidName)?),
            u32::from_le_bytes(fixed(&wire, 4).map_err(|_| Error::InvalidName)?),
        )
        .map_err(|_| Error::InvalidName)?;
        let identity = if digest {
            require_exact_len(&wire, 40).map_err(|_| Error::InvalidName)?;
            CiphertextIdentity::Digest(fixed(&wire, 8).map_err(|_| Error::InvalidName)?)
        } else {
            let ciphertext = wire.get(8..).ok_or(Error::InvalidName)?;
            validate_ciphertext_filename_len(ciphertext.len())?;
            if ciphertext.len() > 176 {
                return Err(Error::InvalidName);
            }
            CiphertextIdentity::Complete(crate::Ext4Name::from_disk(ciphertext)?)
        };
        Ok(Some(Self { hash, identity }))
    }

    /// Encodes the full route and identity with a fixed upper bound of 255 visible bytes.
    /// # Errors
    /// Returns allocation, field encoding or base64 failure.
    pub(crate) fn display_bytes(&self) -> Result<Vec<u8>> {
        let mut wire = [0; 184];
        put_bytes(&mut wire, 0, &self.hash.major.to_le_bytes())?;
        put_bytes(&mut wire, 4, &self.hash.minor.to_le_bytes())?;
        let (prefix, length) = match &self.identity {
            CiphertextIdentity::Complete(name) => {
                put_bytes(&mut wire, 8, name.bytes())?;
                (
                    FSCRYPT_NOKEY_NAME_PREFIX,
                    8_usize
                        .checked_add(name.bytes().len())
                        .ok_or(Error::ArithmeticOverflow)?,
                )
            }
            CiphertextIdentity::Digest(digest) => {
                put_bytes(&mut wire, 8, digest)?;
                (b"_fscrypt_.".as_slice(), 40)
            }
        };
        let mut display = Vec::new();
        display
            .try_reserve_exact(
                prefix
                    .len()
                    .checked_add(base64url_nopad_len(length)?)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .map_err(|_| Error::OutOfMemory)?;
        display.try_extend_from_slice(prefix)?;
        base64url_encode_nopad(wire.get(..length).ok_or(Error::InvalidName)?, &mut display)?;
        Ok(display)
    }

    /// Complete routing hint, independent of whether the ciphertext identity is abbreviated.
    pub(crate) const fn hash(&self) -> crate::disk_format::directory_hash::DirectoryHash {
        self.hash
    }

    /// Returns the complete ciphertext when bounded display can retain it.
    pub(crate) const fn direct(&self) -> Option<&crate::Ext4Name> {
        match &self.identity {
            CiphertextIdentity::Complete(name) => Some(name),
            CiphertextIdentity::Digest(_) => None,
        }
    }

    /// Verifies the complete ciphertext identity independently of the routing hint.
    /// # Errors
    /// Only a digest comparison against ciphertext longer than 176 bytes invokes the hash
    /// provider and can propagate its error. Other comparisons return a boolean directly.
    pub(crate) fn matches(
        &self,
        ciphertext: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<bool> {
        match &self.identity {
            CiphertextIdentity::Complete(name) => Ok(name.bytes() == ciphertext),
            CiphertextIdentity::Digest(digest) => {
                Ok(ciphertext.len() > 176 && crypto.sha256(ciphertext)? == *digest)
            }
        }
    }
}

/// Raw fscrypt master key material supplied at the mount boundary.
///
/// Owned key bytes are erased on drop. Callers retain erasure responsibility for the raw input
/// storage borrowed during construction.
#[derive(Eq, PartialEq)]
pub struct FscryptMasterKey {
    /// Stable fscrypt v2 identifier derived from the raw key.
    identifier: FscryptKeyIdentifier,
    /// Raw key bytes before per-file derivation.
    bytes: Vec<u8>,
}

impl FscryptMasterKey {
    /// Copies this key using an explicit fallible allocation boundary.
    /// # Errors
    ///
    /// Returns an error when key-byte storage cannot be allocated.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            identifier: self.identifier,
            bytes: memory::copied_slice(&self.bytes)?,
        })
    }

    /// Creates a mount-scoped fscrypt master key from raw software key bytes.
    ///
    /// # Errors
    /// Returns an error when key validation, identifier derivation, or owned key allocation fails.
    pub fn from_raw(bytes: &[u8], crypto: &mut dyn CryptographicOperation) -> Result<Self> {
        let identifier = FscryptKeyIdentifier::for_raw_master_key(bytes, crypto)?;
        Ok(Self {
            identifier,
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Stable fscrypt v2 identifier.
    #[must_use]
    pub const fn identifier(&self) -> FscryptKeyIdentifier {
        self.identifier
    }

    /// Derives the AES-256-XTS per-file contents key for a regular file.
    ///
    /// # Errors
    /// Returns an error when operation-owned HKDF-SHA512 execution fails.
    fn derive_contents_key(
        &self,
        nonce: FscryptFileNonce,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptContentsKey> {
        let mut key = FscryptContentsKey {
            bytes: [0_u8; FSCRYPT_AES_256_XTS_KEY_BYTES],
        };
        fscrypt_hkdf_expand(
            crypto,
            &self.bytes,
            FscryptHkdfContext::FileEncryption,
            Some(&nonce.bytes()),
            &mut key.bytes,
        )?;
        Ok(key)
    }

    /// Derives the directory's SipHash key in the format-defined v2 HKDF namespace.
    /// # Errors
    /// Returns operation-owned HKDF-SHA512 failure.
    fn derive_directory_hash_key(
        &self,
        nonce: FscryptFileNonce,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptDirectoryHashKey> {
        let mut key = FscryptDirectoryHashKey { bytes: [0; 16] };
        fscrypt_hkdf_expand(
            crypto,
            &self.bytes,
            FscryptHkdfContext::DirectoryHash,
            Some(&nonce.bytes()),
            &mut key.bytes,
        )?;
        Ok(key)
    }

    /// Derives the AES-256-CBC-CS3 per-file filename key for a directory.
    ///
    /// # Errors
    /// Returns an error when operation-owned HKDF-SHA512 execution fails.
    fn derive_filenames_key(
        &self,
        nonce: FscryptFileNonce,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptFilenamesKey> {
        let mut key = FscryptFilenamesKey {
            bytes: [0_u8; FSCRYPT_AES_256_CBC_CTS_KEY_BYTES],
        };
        fscrypt_hkdf_expand(
            crypto,
            &self.bytes,
            FscryptHkdfContext::FileEncryption,
            Some(&nonce.bytes()),
            &mut key.bytes,
        )?;
        Ok(key)
    }
}

impl Drop for FscryptMasterKey {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}

impl fmt::Debug for FscryptMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FscryptMasterKey")
            .field("identifier", &self.identifier)
            .field("key_bytes", &self.bytes.len())
            .finish()
    }
}

/// Unique mount-scoped fscrypt master-key set.
#[derive(Debug, Eq, PartialEq)]
pub struct FscryptKeySet {
    /// Keys retained in insertion order.
    keys: Vec<FscryptMasterKey>,
}

impl FscryptKeySet {
    /// Binds a selected inode context to its matching key in this immutable snapshot.
    /// # Errors
    /// Returns missing-key when the context's identifier is absent.
    pub(crate) fn unlock(&self, context: FscryptContextV2) -> Result<FscryptInodeKey<'_>> {
        let master = self
            .get(context.policy().master_key_identifier())
            .ok_or(Error::MissingEncryptionKey)?;
        Ok(FscryptInodeKey { context, master })
    }

    /// Creates an empty fscrypt key set.
    #[must_use]
    pub const fn empty() -> Self {
        Self { keys: Vec::new() }
    }

    /// Creates a unique key set from mount-supplied keys.
    ///
    /// # Errors
    /// Rejects repeated v2 identifiers and propagates storage growth errors as the keys are
    /// inserted into the new set.
    pub fn from_keys(keys: Vec<FscryptMasterKey>) -> Result<Self> {
        let mut set = Self::empty();
        for key in keys {
            set.insert(key)?;
        }
        Ok(set)
    }

    /// Copies this key set using explicit fallible key-byte allocations.
    /// # Errors
    ///
    /// Returns an error when any destination allocation fails.
    pub fn try_clone(&self) -> Result<Self> {
        let mut keys = Vec::new();
        keys.try_reserve_exact(self.keys.len())
            .map_err(|_| Error::OutOfMemory)?;
        for key in &self.keys {
            keys.try_push(key.try_clone()?)?;
        }
        Ok(Self { keys })
    }

    /// Returns true when no fscrypt keys are available.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Adds one mount-scoped key while preserving identifier uniqueness.
    ///
    /// # Errors
    /// A duplicate identifier yields `InvalidEncryptionContext` before insertion. Appending a
    /// new key can fail to grow the key list.
    pub fn insert(&mut self, key: FscryptMasterKey) -> Result<()> {
        if self.contains(key.identifier()) {
            return Err(Error::InvalidEncryptionContext);
        }
        self.keys.try_push(key)
    }

    /// Removes a key in place, preserving the insertion order of the remaining keys.
    /// # Errors
    ///
    /// A missing identifier returns `None`. `InvalidWriteRange` means the checked removal
    /// could not use the index found in that same key list.
    pub fn remove(&mut self, identifier: FscryptKeyIdentifier) -> Result<Option<FscryptMasterKey>> {
        let Some(index) = self
            .keys
            .iter()
            .position(|key| key.identifier() == identifier)
        else {
            return Ok(None);
        };
        self.keys.try_remove_at(index).map(Some)
    }

    /// Returns whether a key with the identifier is present.
    #[must_use]
    pub fn contains(&self, identifier: FscryptKeyIdentifier) -> bool {
        self.get(identifier).is_some()
    }

    /// Returns keys in stable insertion order.
    #[must_use]
    pub fn keys(&self) -> &[FscryptMasterKey] {
        &self.keys
    }

    /// Looks up a key by v2 identifier.
    #[must_use]
    pub fn get(&self, identifier: FscryptKeyIdentifier) -> Option<&FscryptMasterKey> {
        self.keys.iter().find(|key| key.identifier() == identifier)
    }
}

/// A selected inode's context paired with its matching mount-key snapshot borrow.
/// Selection of committed or staged inode storage belongs to the caller; this value
/// fixes the nonce, policy and master-key relation for every cryptographic use.
#[derive(Debug)]
pub(crate) struct FscryptInodeKey<'keys> {
    /// Validated context from the selected inode image.
    context: FscryptContextV2,
    /// Matching key borrowed from the operation's immutable mount snapshot.
    master: &'keys FscryptMasterKey,
}

impl FscryptInodeKey<'_> {
    /// Policy inherited by children or compared at namespace boundaries.
    pub(crate) const fn policy(&self) -> FscryptPolicyV2 {
        self.context.policy()
    }

    /// Derives the contents key for this selected inode's nonce.
    /// # Errors
    /// Returns cryptographic-provider or key-derivation failure.
    pub(crate) fn contents_key(
        &self,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptContentsKey> {
        self.master
            .derive_contents_key(self.context.nonce(), crypto)
    }

    /// Owns the filename key so a prepared lookup can decrypt candidates without borrowing a mount.
    /// # Errors
    /// Returns operation-owned key derivation failure.
    pub(crate) fn filenames_key(
        &self,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptFilenamesKey> {
        self.master
            .derive_filenames_key(self.context.nonce(), crypto)
    }

    /// Owns the independent keyed-hash capability for this directory's plaintext comparisons.
    /// # Errors
    /// Returns operation-owned key derivation failure.
    pub(crate) fn directory_hash_key(
        &self,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<FscryptDirectoryHashKey> {
        self.master
            .derive_directory_hash_key(self.context.nonce(), crypto)
    }

    /// Encodes a plaintext component using this directory's nonce and padding policy.
    /// # Errors
    /// Returns invalid component, allocation, key-derivation or cryptographic-provider failure.
    pub(crate) fn encrypt_name(
        &self,
        name: &crate::Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<crate::Ext4Name> {
        let key = self.filenames_key(crypto)?;
        crate::Ext4Name::from_disk(&key.encrypt_filename(
            name.bytes(),
            self.policy().filename_padding(),
            crypto,
        )?)
    }

    /// Decodes one on-disk component using this directory's nonce.
    /// # Errors
    /// Returns invalid plaintext, allocation, key-derivation or cryptographic-provider failure.
    pub(crate) fn decrypt_name(
        &self,
        name: &crate::Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<crate::Ext4Name> {
        let key = self.filenames_key(crypto)?;
        crate::Ext4Name::new(&key.decrypt_filename(name.bytes(), crypto)?)
    }
}

/// Derived AES-256-XTS key bytes for fscrypt contents encryption.
#[derive(Eq, PartialEq)]
pub struct FscryptContentsKey {
    /// Raw AES-256-XTS key bytes.
    bytes: [u8; FSCRYPT_AES_256_XTS_KEY_BYTES],
}

impl FscryptContentsKey {
    /// Encrypts one fscrypt contents data unit in place.
    ///
    /// # Errors
    /// Rejects a data unit shorter than one AES block, then propagates XTS encryption errors
    /// from the supplied provider.
    pub(crate) fn encrypt_block(
        &self,
        logical_block: u64,
        block: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        if block.len() < 16 {
            return Err(Error::InvalidWriteRange);
        }
        crypto.encrypt_aes_256_xts(&self.bytes, logical_block, block)
    }

    /// Decrypts one fscrypt contents data unit in place.
    ///
    /// # Errors
    /// Rejects a data unit shorter than one AES block, then propagates XTS decryption errors
    /// from the supplied provider.
    pub(crate) fn decrypt_block(
        &self,
        logical_block: u64,
        block: &mut [u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<()> {
        if block.len() < 16 {
            return Err(Error::InvalidWriteRange);
        }
        crypto.decrypt_aes_256_xts(&self.bytes, logical_block, block)
    }
}

impl Drop for FscryptContentsKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for FscryptContentsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FscryptContentsKey")
            .field("key_bytes", &self.bytes.len())
            .finish()
    }
}

/// Derived AES-256-CBC-CTS key bytes for fscrypt filename encryption.
#[derive(Eq, PartialEq)]
pub struct FscryptFilenamesKey {
    /// Raw AES-256-CBC-CTS key bytes.
    bytes: [u8; FSCRYPT_AES_256_CBC_CTS_KEY_BYTES],
}

impl FscryptFilenamesKey {
    /// Encrypts a plaintext filename using fscrypt AES-256-CBC-CS3.
    ///
    /// # Errors
    /// Requires 1 to 255 plaintext bytes. Padding arithmetic, allocation or the supplied
    /// provider's CBC-CS3 encryption can fail.
    pub(crate) fn encrypt_filename(
        &self,
        plaintext: &[u8],
        padding: FscryptFilenamePadding,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Vec<u8>> {
        let padded_len = padded_filename_len(plaintext.len(), padding)?;
        let mut ciphertext = memory::repeated_vec(0_u8, padded_len)?;
        memory::copy_exact(
            ciphertext
                .get_mut(..plaintext.len())
                .ok_or(Error::InvalidName)?,
            plaintext,
        )?;
        crypto.encrypt_aes_256_cbc_cs3(&self.bytes, &mut ciphertext)?;
        Ok(ciphertext)
    }

    /// Decrypts a ciphertext filename using fscrypt AES-256-CBC-CS3.
    ///
    /// # Errors
    /// Requires 16 to 255 bytes of ciphertext. Scratch allocation or provider decryption can
    /// fail. After stripping trailing zeros, the name must be nonempty and contain no NUL.
    pub(crate) fn decrypt_filename(
        &self,
        ciphertext: &[u8],
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < 16 || ciphertext.len() > 255 {
            return Err(Error::InvalidName);
        }
        let mut plaintext = memory::copied_slice(ciphertext)?;
        crypto.decrypt_aes_256_cbc_cs3(&self.bytes, &mut plaintext)?;
        let Some(last) = plaintext.iter().rposition(|byte| *byte != 0) else {
            return Err(Error::InvalidName);
        };
        let len = last.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        if plaintext.get(..len).ok_or(Error::InvalidName)?.contains(&0) {
            return Err(Error::InvalidName);
        }
        plaintext.truncate(len);
        Ok(plaintext)
    }
}

impl Drop for FscryptFilenamesKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for FscryptFilenamesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FscryptFilenamesKey")
            .field("key_bytes", &self.bytes.len())
            .finish()
    }
}

/// Operation-owned keyed hashing of normalized plaintext; it grants no filename encryption authority.
/// SipHash-2-4 evaluates bytes directly, independently of Rust's `Hash` framing or host endianness.
#[derive(Eq, PartialEq)]
pub(crate) struct FscryptDirectoryHashKey {
    /// Derived secret hash key, erased when this operation-local capability is dropped.
    bytes: [u8; 16],
}
impl FscryptDirectoryHashKey {
    /// Computes the format's high-word primary and low-word secondary hash from comparison bytes.
    pub(crate) fn hash(
        &self,
        comparison: &[u8],
    ) -> crate::disk_format::directory_hash::DirectoryHash {
        let value = siphasher::sip::SipHasher24::new_with_key(&self.bytes).hash(comparison);
        let [a, b, c, d, e, f, g, h] = value.to_le_bytes();
        crate::disk_format::directory_hash::DirectoryHash::from_algorithm(
            u32::from_le_bytes([e, f, g, h]),
            u32::from_le_bytes([a, b, c, d]),
        )
    }
}
impl Drop for FscryptDirectoryHashKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
impl fmt::Debug for FscryptDirectoryHashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FscryptDirectoryHashKey")
            .finish_non_exhaustive()
    }
}

/// HKDF output namespaces used by fscrypt v2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FscryptHkdfContext {
    /// `HKDF_CONTEXT_KEY_IDENTIFIER_FOR_RAW_KEY`.
    RawKeyIdentifier,
    /// `HKDF_CONTEXT_PER_FILE_ENC_KEY`.
    FileEncryption,
    /// Keyed directory-name hashing uses an independent HKDF output namespace.
    DirectoryHash,
}

impl FscryptHkdfContext {
    /// Returns the Linux fscrypt HKDF context byte.
    const fn value(self) -> u8 {
        match self {
            Self::RawKeyIdentifier => 1,
            Self::FileEncryption => 2,
            Self::DirectoryHash => 5,
        }
    }
}

/// Validates the supported raw master-key size range.
/// # Errors
///
/// Returns an error when the raw key is shorter than the AES-256 minimum or longer than fscrypt
/// accepts.
fn validate_raw_master_key(bytes: &[u8]) -> Result<()> {
    if bytes.len() < FSCRYPT_AES_256_MIN_MASTER_KEY_BYTES || bytes.len() > FSCRYPT_MAX_RAW_KEY_BYTES
    {
        return Err(Error::InvalidEncryptionContext);
    }
    Ok(())
}

/// Validates the on-disk ciphertext filename length.
/// # Errors
///
/// Returns an error when ciphertext cannot contain one AES block or exceeds one ext4 component.
fn validate_ciphertext_filename_len(len: usize) -> Result<()> {
    if !(16..=255).contains(&len) {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// Returns the unpadded base64url length for `len` source bytes.
/// # Errors
///
/// Returns an error when base64 output-length arithmetic overflows.
fn base64url_nopad_len(len: usize) -> Result<usize> {
    let full_groups = len.checked_div(3).ok_or(Error::ArithmeticOverflow)?;
    let full_chars = full_groups
        .checked_mul(4)
        .ok_or(Error::ArithmeticOverflow)?;
    match len % 3 {
        0 => Ok(full_chars),
        1 => full_chars.checked_add(2).ok_or(Error::ArithmeticOverflow),
        2 => full_chars.checked_add(3).ok_or(Error::ArithmeticOverflow),
        _ => Err(Error::ArithmeticOverflow),
    }
}

/// Encodes bytes with URL-safe base64 and no padding.
/// # Errors
///
/// Propagates chunk or alphabet indexing errors and failure to append encoded bytes.
fn base64url_encode_nopad(bytes: &[u8], output: &mut Vec<u8>) -> Result<()> {
    let mut remaining = bytes;
    while remaining.len() >= 3 {
        let chunk = remaining.get(..3).ok_or(Error::InvalidName)?;
        let b0 = *chunk.first().ok_or(Error::InvalidName)?;
        let b1 = *chunk.get(1).ok_or(Error::InvalidName)?;
        let b2 = *chunk.get(2).ok_or(Error::InvalidName)?;
        push_base64url(output, b0 >> 2)?;
        push_base64url(output, ((b0 & 0x03) << 4) | (b1 >> 4))?;
        push_base64url(output, ((b1 & 0x0f) << 2) | (b2 >> 6))?;
        push_base64url(output, b2 & 0x3f)?;
        remaining = remaining.get(3..).ok_or(Error::InvalidName)?;
    }

    match remaining.len() {
        0 => Ok(()),
        1 => {
            let b0 = *remaining.first().ok_or(Error::InvalidName)?;
            push_base64url(output, b0 >> 2)?;
            push_base64url(output, (b0 & 0x03) << 4)
        }
        2 => {
            let b0 = *remaining.first().ok_or(Error::InvalidName)?;
            let b1 = *remaining.get(1).ok_or(Error::InvalidName)?;
            push_base64url(output, b0 >> 2)?;
            push_base64url(output, ((b0 & 0x03) << 4) | (b1 >> 4))?;
            push_base64url(output, (b1 & 0x0f) << 2)
        }
        _ => Err(Error::InvalidName),
    }
}

/// Appends one base64url alphabet byte.
/// # Errors
///
/// Rejects values outside the six-bit alphabet and propagates output growth errors.
fn push_base64url(output: &mut Vec<u8>, value: u8) -> Result<()> {
    output.try_push(base64url_alphabet_byte(value)?)?;
    Ok(())
}

/// Returns one base64url alphabet byte by six-bit value.
/// # Errors
///
/// Returns an error when `value` is greater than 63.
fn base64url_alphabet_byte(value: u8) -> Result<u8> {
    BASE64URL_ALPHABET
        .get(usize::from(value))
        .copied()
        .ok_or(Error::InvalidName)
}

/// Decodes URL-safe base64 without padding.
/// # Errors
///
/// Rejects empty input, invalid lengths, bytes outside the alphabet and nonzero unused
/// bits in the last group. Length arithmetic and allocating the decoded output can fail.
fn base64url_decode_nopad(encoded: &[u8]) -> Result<Vec<u8>> {
    if encoded.is_empty() || encoded.len() % 4 == 1 {
        return Err(Error::InvalidName);
    }
    let capacity = base64url_decoded_len(encoded.len())?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| Error::OutOfMemory)?;
    let mut remaining = encoded;
    while remaining.len() >= 4 {
        let chunk = remaining.get(..4).ok_or(Error::InvalidName)?;
        let c0 = base64url_value(*chunk.first().ok_or(Error::InvalidName)?)?;
        let c1 = base64url_value(*chunk.get(1).ok_or(Error::InvalidName)?)?;
        let c2 = base64url_value(*chunk.get(2).ok_or(Error::InvalidName)?)?;
        let c3 = base64url_value(*chunk.get(3).ok_or(Error::InvalidName)?)?;
        output.try_push((c0 << 2) | (c1 >> 4))?;
        output.try_push((c1 << 4) | (c2 >> 2))?;
        output.try_push((c2 << 6) | c3)?;
        remaining = remaining.get(4..).ok_or(Error::InvalidName)?;
    }

    match remaining.len() {
        0 => Ok(output),
        2 => {
            let c0 = base64url_value(*remaining.first().ok_or(Error::InvalidName)?)?;
            let c1 = base64url_value(*remaining.get(1).ok_or(Error::InvalidName)?)?;
            if c1 & 0x0f != 0 {
                return Err(Error::InvalidName);
            }
            output.try_push((c0 << 2) | (c1 >> 4))?;
            Ok(output)
        }
        3 => {
            let c0 = base64url_value(*remaining.first().ok_or(Error::InvalidName)?)?;
            let c1 = base64url_value(*remaining.get(1).ok_or(Error::InvalidName)?)?;
            let c2 = base64url_value(*remaining.get(2).ok_or(Error::InvalidName)?)?;
            if c2 & 0x03 != 0 {
                return Err(Error::InvalidName);
            }
            output.try_push((c0 << 2) | (c1 >> 4))?;
            output.try_push((c1 << 4) | (c2 >> 2))?;
            Ok(output)
        }
        _ => Err(Error::InvalidName),
    }
}

/// Returns decoded byte capacity for an unpadded base64url string.
/// # Errors
///
/// Returns an error when decoded-length arithmetic overflows or the encoded length has a remainder
/// impossible for unpadded base64url.
fn base64url_decoded_len(len: usize) -> Result<usize> {
    let full_groups = len.checked_div(4).ok_or(Error::ArithmeticOverflow)?;
    let full_bytes = full_groups
        .checked_mul(3)
        .ok_or(Error::ArithmeticOverflow)?;
    match len % 4 {
        0 => Ok(full_bytes),
        2 => full_bytes.checked_add(1).ok_or(Error::ArithmeticOverflow),
        3 => full_bytes.checked_add(2).ok_or(Error::ArithmeticOverflow),
        _ => Err(Error::InvalidName),
    }
}

/// Decodes one base64url alphabet byte.
/// # Errors
///
/// Returns an error when `byte` is not in the URL-safe base64 alphabet.
fn base64url_value(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => byte.checked_sub(b'A').ok_or(Error::ArithmeticOverflow),
        b'a'..=b'z' => byte
            .checked_sub(b'a')
            .and_then(|value| value.checked_add(26))
            .ok_or(Error::ArithmeticOverflow),
        b'0'..=b'9' => byte
            .checked_sub(b'0')
            .and_then(|value| value.checked_add(52))
            .ok_or(Error::ArithmeticOverflow),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(Error::InvalidName),
    }
}

/// Parses policy fields shared by v2 policies and contexts.
/// # Errors
///
/// Returns an error when the version, modes, flags, data-unit size, reserved bytes, or key
/// identifier fields are not a supported fscrypt v2 AES profile.
fn parse_policy_fields(bytes: &[u8], version: u8) -> Result<FscryptPolicyV2> {
    if byte(bytes, FSCRYPT_VERSION_OFFSET)? != version {
        return Err(Error::InvalidEncryptionContext);
    }
    let contents_mode = FscryptContentsMode::parse(byte(bytes, FSCRYPT_CONTENTS_MODE_OFFSET)?)?;
    let filenames_mode = FscryptFilenamesMode::parse(byte(bytes, FSCRYPT_FILENAMES_MODE_OFFSET)?)?;
    let filename_padding = FscryptFilenamePadding::parse(byte(bytes, FSCRYPT_FLAGS_OFFSET)?)?;
    let data_unit_size =
        FscryptDataUnitSize::parse(byte(bytes, FSCRYPT_LOG2_DATA_UNIT_SIZE_OFFSET)?)?;
    let reserved: [u8; 3] = fixed(bytes, FSCRYPT_RESERVED_OFFSET)?;
    if reserved != [0_u8; 3] {
        return Err(Error::InvalidEncryptionContext);
    }
    let master_key_identifier =
        FscryptKeyIdentifier::new(fixed(bytes, FSCRYPT_MASTER_KEY_IDENTIFIER_OFFSET)?);
    Ok(FscryptPolicyV2 {
        contents_mode,
        filenames_mode,
        filename_padding,
        data_unit_size,
        master_key_identifier,
    })
}

/// Writes policy fields shared by v2 policies and contexts.
/// # Errors
///
/// Returns an error when a field range is absent or its end offset overflows.
fn write_policy_fields(bytes: &mut [u8], version: u8, policy: FscryptPolicyV2) -> Result<()> {
    put_byte(bytes, FSCRYPT_VERSION_OFFSET, version)?;
    put_byte(
        bytes,
        FSCRYPT_CONTENTS_MODE_OFFSET,
        policy.contents_mode().mode_number(),
    )?;
    put_byte(
        bytes,
        FSCRYPT_FILENAMES_MODE_OFFSET,
        policy.filenames_mode().mode_number(),
    )?;
    put_byte(
        bytes,
        FSCRYPT_FLAGS_OFFSET,
        policy.filename_padding().flags(),
    )?;
    put_byte(
        bytes,
        FSCRYPT_LOG2_DATA_UNIT_SIZE_OFFSET,
        policy.data_unit_size().log2_value(),
    )?;
    put_bytes(
        bytes,
        FSCRYPT_MASTER_KEY_IDENTIFIER_OFFSET,
        &policy.master_key_identifier().bytes(),
    )?;
    Ok(())
}

/// Writes one byte at a compile-time fscrypt structure offset.
/// # Errors
///
/// Returns [`Error::InvalidEncryptionContext`] when `offset` is outside `bytes`.
fn put_byte(bytes: &mut [u8], offset: usize, value: u8) -> Result<()> {
    *bytes
        .get_mut(offset)
        .ok_or(Error::InvalidEncryptionContext)? = value;
    Ok(())
}

/// Writes a byte slice at a compile-time fscrypt structure offset.
/// # Errors
///
/// Returns an error when the destination end overflows, the range is absent, or exact copying
/// cannot be completed.
fn put_bytes(bytes: &mut [u8], offset: usize, value: &[u8]) -> Result<()> {
    let end = offset
        .checked_add(value.len())
        .ok_or(Error::ArithmeticOverflow)?;
    memory::copy_exact(
        bytes
            .get_mut(offset..end)
            .ok_or(Error::InvalidEncryptionContext)?,
        value,
    )
}

/// Expands an fscrypt v2 HKDF-SHA512 output for one namespace and optional file nonce.
/// # Errors
///
/// Returns an error when a fixed field does not fit or provider execution fails.
fn fscrypt_hkdf_expand(
    crypto: &mut dyn CryptographicOperation,
    master_key: &[u8],
    context: FscryptHkdfContext,
    nonce: Option<&[u8; FSCRYPT_FILE_NONCE_BYTES]>,
    output: &mut [u8],
) -> Result<()> {
    const HEADER_LEN: usize = FSCRYPT_HKDF_INFO_PREFIX.len() + 1;
    let mut info = [0_u8; HEADER_LEN + FSCRYPT_FILE_NONCE_BYTES];
    put_bytes(&mut info, 0, FSCRYPT_HKDF_INFO_PREFIX)?;
    put_byte(&mut info, FSCRYPT_HKDF_INFO_PREFIX.len(), context.value())?;
    let used = if let Some(nonce) = nonce {
        put_bytes(&mut info, HEADER_LEN, nonce)?;
        info.as_slice()
    } else {
        // The raw key identifier uses the header alone, not a zero nonce.
        info.get(..HEADER_LEN)
            .ok_or(Error::InvalidEncryptionContext)?
    };
    crypto.hkdf_sha512(master_key, used, output)
}

/// Returns the padded filename length accepted by fscrypt AES-CBC-CTS.
/// # Errors
///
/// Returns an error when the plaintext name length is outside ext4 bounds or padding arithmetic
/// overflows.
fn padded_filename_len(len: usize, padding: FscryptFilenamePadding) -> Result<usize> {
    if len == 0 || len > 255 {
        return Err(Error::InvalidName);
    }
    let minimum = len.max(16);
    let alignment = padding.bytes();
    let adjusted = minimum
        .checked_add(alignment.checked_sub(1).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::ArithmeticOverflow)?;
    let padded = adjusted
        .checked_div(alignment)
        .ok_or(Error::ArithmeticOverflow)?
        .checked_mul(alignment)
        .ok_or(Error::ArithmeticOverflow)?;
    Ok(padded.min(255))
}

/// Requires an exact serialized structure length.
/// # Errors
///
/// Returns an error when `bytes` is shorter or longer than the expected serialized fscrypt
/// structure.
fn require_exact_len(bytes: &[u8], expected: usize) -> Result<()> {
    match bytes.len().cmp(&expected) {
        core::cmp::Ordering::Less => Err(Error::TruncatedStructure),
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Greater => Err(Error::InvalidEncryptionContext),
    }
}

/// Reads one byte from a checked offset.
/// # Errors
///
/// Returns an error when `offset` is outside the serialized fscrypt structure.
fn byte(bytes: &[u8], offset: usize) -> Result<u8> {
    bytes.get(offset).copied().ok_or(Error::TruncatedStructure)
}

/// Copies a fixed byte array from a checked offset.
/// # Errors
///
/// Returns an error when the fixed-width field overflows or is outside the serialized fscrypt
/// structure.
fn fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset.checked_add(N).ok_or(Error::ArithmeticOverflow)?;
    let slice = bytes.get(offset..end).ok_or(Error::TruncatedStructure)?;
    let mut output = [0_u8; N];
    memory::copy_exact(&mut output, slice)?;
    Ok(output)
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
    use alloc::vec;

    use super::super::TestCryptographicOperation;
    use super::*;

    /// Master key used by fscrypt HKDF vector tests.
    const VECTOR_MASTER_KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    /// Per-file nonce used by fscrypt HKDF vector tests.
    const VECTOR_NONCE: [u8; 16] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf,
    ];
    /// Expected v2 identifier for `VECTOR_MASTER_KEY`.
    const VECTOR_IDENTIFIER: [u8; 16] = [
        0x37, 0xd7, 0xd7, 0x6a, 0x59, 0x40, 0x00, 0x83, 0x28, 0x9c, 0x18, 0x55, 0x26, 0x73, 0x0d,
        0x34,
    ];
    /// Expected AES-256-XTS per-file key.
    const VECTOR_CONTENTS_KEY: [u8; 64] = [
        0xe0, 0x80, 0x03, 0x95, 0x2a, 0x49, 0xa8, 0xfe, 0x90, 0x56, 0x87, 0x3d, 0x11, 0xe4, 0xcb,
        0x82, 0xe0, 0xa5, 0x21, 0x90, 0x20, 0x96, 0x0c, 0x35, 0x38, 0x71, 0x30, 0xa2, 0xa1, 0x93,
        0x82, 0x3e, 0xda, 0x7f, 0xd6, 0x41, 0xa7, 0xeb, 0x36, 0x5a, 0x44, 0xa3, 0x90, 0xc1, 0x8e,
        0x3c, 0x69, 0xf4, 0xa7, 0x73, 0x9a, 0xe4, 0x13, 0xdc, 0xc2, 0x0a, 0x2d, 0x42, 0x66, 0xe2,
        0xd2, 0x4c, 0x7f, 0x2a,
    ];
    /// Expected AES-256-CBC-CTS filename key.
    const VECTOR_FILENAMES_KEY: [u8; 32] = [
        0xe0, 0x80, 0x03, 0x95, 0x2a, 0x49, 0xa8, 0xfe, 0x90, 0x56, 0x87, 0x3d, 0x11, 0xe4, 0xcb,
        0x82, 0xe0, 0xa5, 0x21, 0x90, 0x20, 0x96, 0x0c, 0x35, 0x38, 0x71, 0x30, 0xa2, 0xa1, 0x93,
        0x82, 0x3e,
    ];

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => {
                    let unexpected_error: Option<()> = None;
                    assert!(
                        unexpected_error.is_some(),
                        "unexpected fscrypt error: {error:?}"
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
                    assert!(missing_value.is_some(), "missing fscrypt test value");
                    return;
                }
            }
        };
    }

    #[test]
    fn directory_hash_key_and_siphash_known_answers() -> Result<()> {
        let master = FscryptMasterKey::from_raw(&[0x42; 32], &mut TestCryptographicOperation)?;
        let nonce = FscryptFileNonce::new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let derived = master.derive_directory_hash_key(nonce, &mut TestCryptographicOperation)?;
        // HKDF-SHA512 with no salt, info = fscrypt-NUL / namespace 5 / nonce.
        assert_eq!(
            derived.bytes,
            [
                0xd1, 0x3b, 0x0f, 0x23, 0xc0, 0x2e, 0x63, 0xa4, 0x26, 0xfc, 0xc6, 0x83, 0x27, 0x39,
                0x4e, 0x2b
            ]
        );
        let key = FscryptDirectoryHashKey {
            bytes: nonce.bytes(),
        };
        assert_eq!(
            key.hash(&[]),
            crate::disk_format::directory_hash::DirectoryHash {
                major: 0x726f_db46,
                minor: 0xdd0e_0e31
            }
        );
        assert_eq!(
            key.hash(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]),
            crate::disk_format::directory_hash::DirectoryHash {
                major: 0xa129_ca60,
                minor: 0x49be_45e5
            }
        );
        Ok(())
    }

    #[test]
    fn keyless_route_display_known_answers() -> Result<()> {
        let hash = crate::disk_format::directory_hash::DirectoryHash {
            major: 0x1234_5678,
            minor: 0xabcd_ef01,
        };
        for (ciphertext, expected) in [
            (
                b"0123456789ABCDEF!".as_slice(),
                b"_fscrypt_eFY0EgHvzaswMTIzNDU2Nzg5QUJDREVGIQ".as_slice(),
            ),
            (
                [0xa5; 192].as_slice(),
                b"_fscrypt_.eFY0EgHvzavZnDNobxdhADSjOLedi1R3vOlJoowFzyQJ9BM4q5rIAg".as_slice(),
            ),
        ] {
            let name = FscryptNoKeyName::from_ciphertext(
                ciphertext,
                hash,
                &mut TestCryptographicOperation,
            )?;
            assert_eq!(name.display_bytes()?, expected);
            let query = FscryptNoKeyName::from_display(expected)?.ok_or(Error::InvalidName)?;
            assert_eq!(query.hash(), hash);
            assert!(query.matches(ciphertext, &mut TestCryptographicOperation)?);
        }
        Ok(())
    }

    #[test]
    fn fscrypt_v2_policy_parses_supported_aes_profile() {
        let policy = valid_policy_bytes();

        let parsed = FscryptPolicyV2::parse(&policy);

        assert_eq!(
            parsed,
            Ok(FscryptPolicyV2 {
                contents_mode: FscryptContentsMode::Aes256Xts,
                filenames_mode: FscryptFilenamesMode::Aes256CbcCts,
                filename_padding: FscryptFilenamePadding::Pad32,
                data_unit_size: FscryptDataUnitSize::FilesystemBlock,
                master_key_identifier: FscryptKeyIdentifier::new([0x42; 16]),
            })
        );
    }

    #[test]
    fn fscrypt_v2_context_parses_nonce_and_policy() {
        let mut context = [0_u8; FSCRYPT_CONTEXT_V2_BYTES];
        let policy = some!(context.get_mut(..FSCRYPT_POLICY_V2_BYTES));
        must!(memory::copy_exact(policy, &valid_policy_bytes()));
        let nonce = some!(context.get_mut(FSCRYPT_NONCE_OFFSET..FSCRYPT_CONTEXT_V2_BYTES));
        must!(memory::copy_exact(nonce, &VECTOR_NONCE));

        let parsed = must!(FscryptContextV2::parse(&context));

        assert_eq!(parsed.nonce(), FscryptFileNonce::new(VECTOR_NONCE));
        assert_eq!(
            parsed.policy().master_key_identifier(),
            FscryptKeyIdentifier::new([0x42; 16])
        );
    }

    #[test]
    fn fscrypt_v2_context_serializes_linux_layout() {
        let parsed = must!(FscryptContextV2::parse(&valid_context_bytes()));

        assert_eq!(parsed.policy().to_bytes(), Ok(valid_policy_bytes()));
        assert_eq!(parsed.to_bytes(), Ok(valid_context_bytes()));
        assert_eq!(
            FscryptContextV2::new(parsed.policy(), parsed.nonce()).to_bytes(),
            Ok(valid_context_bytes())
        );
    }

    #[test]
    fn fscrypt_v2_context_rejects_unsupported_features() {
        let mut unsupported_contents = valid_context_bytes();
        unsupported_contents[FSCRYPT_CONTENTS_MODE_OFFSET] = 9;
        assert_eq!(
            FscryptContextV2::parse(&unsupported_contents),
            Err(Error::InvalidEncryptionContext)
        );

        let mut unsupported_names = valid_context_bytes();
        unsupported_names[FSCRYPT_FILENAMES_MODE_OFFSET] = 10;
        assert_eq!(
            FscryptContextV2::parse(&unsupported_names),
            Err(Error::InvalidEncryptionContext)
        );

        let mut direct_key = valid_context_bytes();
        direct_key[FSCRYPT_FLAGS_OFFSET] = 0x04;
        assert_eq!(
            FscryptContextV2::parse(&direct_key),
            Err(Error::InvalidEncryptionContext)
        );

        let mut custom_data_unit = valid_context_bytes();
        custom_data_unit[FSCRYPT_LOG2_DATA_UNIT_SIZE_OFFSET] = 12;
        assert_eq!(
            FscryptContextV2::parse(&custom_data_unit),
            Err(Error::InvalidEncryptionContext)
        );
    }

    #[test]
    fn fscrypt_v2_context_rejects_wrong_size_and_reserved_bytes() {
        let context = valid_context_bytes();
        assert_eq!(
            FscryptContextV2::parse(&context[..39]),
            Err(Error::TruncatedStructure)
        );

        let mut long_context = context.to_vec();
        long_context.push(0);
        assert_eq!(
            FscryptContextV2::parse(&long_context),
            Err(Error::InvalidEncryptionContext)
        );

        let mut reserved = valid_context_bytes();
        reserved[FSCRYPT_RESERVED_OFFSET] = 1;
        assert_eq!(
            FscryptContextV2::parse(&reserved),
            Err(Error::InvalidEncryptionContext)
        );
    }

    #[test]
    fn fscrypt_master_key_derives_identifier_and_per_file_keys() {
        let mut crypto = TestCryptographicOperation;
        let master_key = must!(FscryptMasterKey::from_raw(&VECTOR_MASTER_KEY, &mut crypto));
        let nonce = FscryptFileNonce::new(VECTOR_NONCE);

        assert_eq!(master_key.identifier().bytes(), VECTOR_IDENTIFIER);
        assert_eq!(
            must!(master_key.derive_contents_key(nonce, &mut crypto)).bytes,
            VECTOR_CONTENTS_KEY
        );
        assert_eq!(
            must!(master_key.derive_filenames_key(nonce, &mut crypto)).bytes,
            VECTOR_FILENAMES_KEY
        );
    }

    #[test]
    fn fscrypt_master_key_rejects_invalid_raw_key_sizes() {
        let mut crypto = TestCryptographicOperation;
        assert_eq!(
            FscryptMasterKey::from_raw(&[0_u8; 31], &mut crypto),
            Err(Error::InvalidEncryptionContext)
        );
        assert_eq!(
            FscryptMasterKey::from_raw(&[0_u8; 65], &mut crypto),
            Err(Error::InvalidEncryptionContext)
        );
    }

    #[test]
    fn fscrypt_key_set_is_sorted_unique_by_identifier() {
        let mut crypto = TestCryptographicOperation;
        let first = must!(FscryptMasterKey::from_raw(&[1_u8; 32], &mut crypto));
        let second = must!(FscryptMasterKey::from_raw(&[2_u8; 32], &mut crypto));
        let second_identifier = second.identifier();

        let set = must!(FscryptKeySet::from_keys(vec![second, first]));

        assert!(set.get(second_identifier).is_some());
        assert_eq!(set.keys().len(), 2);
        assert!(
            set.keys()
                .iter()
                .zip(set.keys().iter().skip(1))
                .all(|(left, right)| left.identifier() < right.identifier())
        );
    }

    #[test]
    fn fscrypt_key_set_rejects_duplicate_identifiers() {
        let mut crypto = TestCryptographicOperation;
        let first = must!(FscryptMasterKey::from_raw(&[1_u8; 32], &mut crypto));
        let duplicate = must!(FscryptMasterKey::from_raw(&[1_u8; 32], &mut crypto));

        assert_eq!(
            FscryptKeySet::from_keys(vec![first, duplicate]),
            Err(Error::InvalidEncryptionContext)
        );
    }

    #[test]
    fn fscrypt_key_set_insert_and_remove_update_mount_state() {
        let mut crypto = TestCryptographicOperation;
        let first = must!(FscryptMasterKey::from_raw(&[1_u8; 32], &mut crypto));
        let duplicate = must!(FscryptMasterKey::from_raw(&[1_u8; 32], &mut crypto));
        let identifier = first.identifier();

        let mut set = FscryptKeySet::empty();
        must!(set.insert(first));

        assert!(set.contains(identifier));
        assert_eq!(set.insert(duplicate), Err(Error::InvalidEncryptionContext));
        assert!(must!(set.remove(identifier)).is_some());
        assert!(!set.contains(identifier));
        assert!(must!(set.remove(identifier)).is_none());
    }

    #[test]
    fn fscrypt_key_set_removal_reuses_storage_and_preserves_snapshot_order() -> Result<()> {
        let mut original = FscryptKeySet::empty();
        for seed in 1..=4 {
            original.insert(FscryptMasterKey::from_raw(
                &[seed; 32],
                &mut TestCryptographicOperation,
            )?)?;
        }
        let [first, middle, third, last] = original.keys() else {
            return Err(Error::MissingEncryptionKey);
        };
        let mut candidate = original.try_clone()?;
        let storage = candidate.keys.as_ptr();
        let capacity = candidate.keys.capacity();
        let absent = FscryptKeyIdentifier::new([0; FSCRYPT_KEY_IDENTIFIER_BYTES]);
        assert_eq!(candidate.remove(absent)?, None);
        assert_eq!(candidate, original);
        assert_eq!(candidate.keys.as_ptr(), storage);

        let id = middle.identifier();
        let bytes = candidate
            .get(id)
            .ok_or(Error::MissingEncryptionKey)?
            .bytes
            .as_ptr();
        assert_ne!(bytes, middle.bytes.as_ptr());
        let removed = candidate.remove(id)?.ok_or(Error::MissingEncryptionKey)?;
        assert_eq!(&removed, middle);
        assert_eq!(removed.bytes.as_ptr(), bytes);
        assert!(candidate.keys().iter().eq([first, third, last]));
        assert_eq!(candidate.keys.as_ptr(), storage);

        assert_eq!(candidate.remove(last.identifier())?.as_ref(), Some(last));
        assert!(candidate.keys().iter().eq([first, third]));
        assert_eq!(candidate.keys.as_ptr(), storage);
        assert_eq!(candidate.keys.capacity(), capacity);
        assert!(original.contains(id));
        assert!(original.contains(last.identifier()));
        Ok(())
    }

    #[test]
    fn fscrypt_filename_key_encrypts_and_decrypts_padded_name() {
        let mut crypto = TestCryptographicOperation;
        let master_key = must!(FscryptMasterKey::from_raw(&VECTOR_MASTER_KEY, &mut crypto));
        let key = must!(
            master_key.derive_filenames_key(FscryptFileNonce::new(VECTOR_NONCE), &mut crypto)
        );

        let ciphertext =
            must!(key.encrypt_filename(b"secret.txt", FscryptFilenamePadding::Pad32, &mut crypto));

        assert_eq!(ciphertext.len(), 32);
        assert_ne!(&ciphertext, b"secret.txt");
        assert_eq!(
            must!(key.decrypt_filename(&ciphertext, &mut crypto)),
            b"secret.txt"
        );
    }

    #[test]
    fn fscrypt_nokey_name_roundtrips_ciphertext_with_windows_safe_bytes() {
        let ciphertext = b"\x00\xff/opaque encrypted name";
        let name = must!(FscryptNoKeyName::from_ciphertext(
            ciphertext,
            crate::disk_format::directory_hash::DirectoryHash { major: 0, minor: 0 },
            &mut TestCryptographicOperation
        ));
        let display = must!(name.display_bytes());

        assert!(display.starts_with(FSCRYPT_NOKEY_NAME_PREFIX));
        assert!(
            display
                .iter()
                .all(|byte| { byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'-') })
        );
        assert_eq!(
            some!(must!(FscryptNoKeyName::from_display(&display)))
                .direct()
                .map(crate::Ext4Name::bytes),
            Some(ciphertext.as_slice())
        );
        assert_eq!(FscryptNoKeyName::from_display(b"plain"), Ok(None));
    }

    #[test]
    fn keyless_names_cover_the_complete_ciphertext_length_domain() -> Result<()> {
        for length in 16..=255 {
            let ciphertext = memory::repeated_vec(0xa5, length)?;
            let name = FscryptNoKeyName::from_ciphertext(
                &ciphertext,
                crate::disk_format::directory_hash::DirectoryHash {
                    major: 0x1234,
                    minor: 0x5678,
                },
                &mut TestCryptographicOperation,
            )?;
            let display = name.display_bytes()?;
            assert!(display.len() <= 255);
            assert_eq!(FscryptNoKeyName::from_display(&display)?, Some(name));
            let Some(query) = FscryptNoKeyName::from_display(&display)? else {
                return Err(Error::InvalidName);
            };
            assert!(query.matches(&ciphertext, &mut TestCryptographicOperation)?);
            let other = memory::repeated_vec(0xa6, length)?;
            assert!(!query.matches(&other, &mut TestCryptographicOperation)?);
        }
        assert!(FscryptNoKeyName::from_display(b"_fscrypt_.AA").is_err());
        Ok(())
    }

    #[test]
    fn fscrypt_nokey_name_rejects_noncanonical_display() {
        assert_eq!(
            FscryptNoKeyName::from_display(b"_fscrypt_A"),
            Err(Error::InvalidName)
        );
        assert_eq!(
            FscryptNoKeyName::from_display(b"_fscrypt_A!"),
            Err(Error::InvalidName)
        );
        assert_eq!(
            FscryptNoKeyName::from_display(b"_fscrypt_AB"),
            Err(Error::InvalidName)
        );
    }

    /// Builds a supported fscrypt v2 policy byte image.
    fn valid_policy_bytes() -> [u8; FSCRYPT_POLICY_V2_BYTES] {
        let mut bytes = [0_u8; FSCRYPT_POLICY_V2_BYTES];
        bytes[FSCRYPT_VERSION_OFFSET] = FSCRYPT_POLICY_V2;
        bytes[FSCRYPT_CONTENTS_MODE_OFFSET] = FSCRYPT_MODE_AES_256_XTS;
        bytes[FSCRYPT_FILENAMES_MODE_OFFSET] = FSCRYPT_MODE_AES_256_CTS;
        bytes[FSCRYPT_FLAGS_OFFSET] = FscryptFilenamePadding::Pad32.flags();
        for (destination, source) in bytes
            .iter_mut()
            .skip(FSCRYPT_MASTER_KEY_IDENTIFIER_OFFSET)
            .take(FSCRYPT_KEY_IDENTIFIER_BYTES)
            .zip([0x42; 16])
        {
            *destination = source;
        }
        bytes
    }

    /// Builds a supported fscrypt v2 context byte image.
    fn valid_context_bytes() -> [u8; FSCRYPT_CONTEXT_V2_BYTES] {
        let mut bytes = [0_u8; FSCRYPT_CONTEXT_V2_BYTES];
        for (destination, source) in bytes
            .iter_mut()
            .take(FSCRYPT_POLICY_V2_BYTES)
            .zip(valid_policy_bytes())
        {
            *destination = source;
        }
        for (destination, source) in bytes
            .iter_mut()
            .skip(FSCRYPT_NONCE_OFFSET)
            .take(FSCRYPT_FILE_NONCE_BYTES)
            .zip(VECTOR_NONCE)
        {
            *destination = source;
        }
        bytes
    }
}
