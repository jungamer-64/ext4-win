//! Accepted v2 policy fields and exact serialized context layout.

use super::{
    Error, FSCRYPT_FILE_NONCE_BYTES, FscryptFileNonce, FscryptKeyIdentifier, Result, fixed, memory,
    put_byte, put_bytes, require_exact_len,
};

/// Serialized fscrypt v2 policy size.
#[cfg(test)]
pub const FSCRYPT_POLICY_V2_BYTES: usize = 24;
/// Serialized fscrypt v2 context size.
pub const FSCRYPT_CONTEXT_V2_BYTES: usize = 40;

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

/// Reads one byte from a checked offset.
/// # Errors
///
/// Returns an error when `offset` is outside the serialized fscrypt structure.
fn byte(bytes: &[u8], offset: usize) -> Result<u8> {
    bytes.get(offset).copied().ok_or(Error::TruncatedStructure)
}
