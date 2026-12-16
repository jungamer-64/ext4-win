//! Directory entry parsing and directory layout validation.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use crate::disk::checksum::ext4_crc32c;
use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16, put_le_u32};
use crate::disk_format::directory_hash::{DirectoryHash, DirectoryHashScheme};
use crate::disk_format::inode::InodeId;
use crate::disk_format::name::Ext4Name;
use crate::disk_format::superblock::{
    ChecksumSeed, DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion,
};
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};

/// Bytes occupied by the fixed header of an ext4 directory record.
const DIRENT_HEADER_SIZE: usize = 8;
/// Directory records are padded to four-byte boundaries on disk.
const DIRENT_ALIGNMENT: usize = 4;
/// Byte offset of `dx_root_info` inside an HTree root directory block.
const DX_ROOT_INFO_OFFSET: usize = 24;
/// Fixed byte length of `dx_root_info`.
const DX_ROOT_INFO_LEN: u8 = 8;
/// Byte offset of the root `dx_countlimit` table header.
const DX_ROOT_COUNT_OFFSET: usize = 32;
/// Byte offset of an interior-node `dx_countlimit` table header.
const DX_NODE_COUNT_OFFSET: usize = 8;
/// Bytes occupied by one HTree index entry.
const DX_ENTRY_BYTES: usize = 8;
/// Bytes occupied by an HTree checksum tail.
const DX_TAIL_BYTES: usize = 8;
/// Bytes occupied by a directory leaf checksum tail.
const DIRENT_TAIL_BYTES: usize = 12;
/// File-type marker used by ext4 directory checksum tails.
const DIRENT_TAIL_FILE_TYPE: u8 = 0xde;
/// HTree block pointers reserve their upper four bits.
const DX_BLOCK_MASK: u32 = 0x0fff_ffff;

/// Builds a directory-block field offset.
const fn disk_offset(offset: usize) -> DiskOffset {
    DiskOffset::new(offset)
}

/// File type recorded in an ext4 directory entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryEntryKind {
    /// Unknown file type.
    Unknown,
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Character device.
    CharacterDevice,
    /// Block device.
    BlockDevice,
    /// FIFO.
    Fifo,
    /// Socket.
    Socket,
}

impl DirectoryEntryKind {
    /// Decodes the ext4 dirent file-type byte.
    fn from_raw(value: u8) -> Self {
        match value {
            1 => Self::File,
            2 => Self::Directory,
            3 => Self::CharacterDevice,
            4 => Self::BlockDevice,
            5 => Self::Fifo,
            6 => Self::Socket,
            7 => Self::Symlink,
            _ => Self::Unknown,
        }
    }

    /// Encodes the ext4 dirent file-type byte.
    pub(crate) const fn to_raw(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::File => 1,
            Self::Directory => 2,
            Self::CharacterDevice => 3,
            Self::BlockDevice => 4,
            Self::Fifo => 5,
            Self::Socket => 6,
            Self::Symlink => 7,
        }
    }
}

/// Record layout selected by the owning directory's encryption and comparison state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryEntryEncoding {
    /// The aligned name is the complete live record payload.
    Standard,
    /// Non-dot entries also carry the keyed primary and secondary hashes.
    EncryptedCasefold,
}

impl DirectoryEntryEncoding {
    /// Selects the external record layout from the owning directory flags.
    pub(crate) const fn for_inode(inode: &crate::disk_format::inode::Inode) -> Self {
        if inode.flags().has_casefold() && inode.protection().is_encrypted() {
            Self::EncryptedCasefold
        } else {
            Self::Standard
        }
    }
    /// Accounts for the aligned trailer while exempting the two format-defined dot records.
    /// # Errors
    /// Rejects short ciphertext and unrepresentable record geometry.
    fn record_len(self, name: &[u8]) -> Result<usize> {
        let prefix = required_name_rec_len(name.len())?;
        if self == Self::EncryptedCasefold && !matches!(name, b"." | b"..") {
            if name.len() < 16 {
                return Err(Error::InvalidDirectoryEntry);
            }
            prefix.checked_add(8).ok_or(Error::ArithmeticOverflow)
        } else {
            Ok(prefix)
        }
    }
}

/// A stored name and the routing information that belongs to that exact ciphertext.
#[derive(Debug, Eq, PartialEq)]
enum DirectoryEntryName {
    /// Ordinary records, including dot entries in every directory.
    Unhashed(Ext4Name),
    /// The encrypted spelling and its plaintext comparison-key hash travel together.
    EncryptedCasefold {
        /// Filename ciphertext as stored on disk.
        ciphertext: Ext4Name,
        /// Keyed hash of its normalized plaintext name.
        hash: DirectoryHash,
    },
}

/// Valid directory entry exposed by the ext4 domain.
#[derive(Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    /// Non-zero inode referenced by the entry.
    inode: InodeId,
    /// Stored name and its format-required routing data.
    name: DirectoryEntryName,
    /// File type recorded in the directory entry.
    kind: DirectoryEntryKind,
}

impl DirectoryEntry {
    /// Creates a live directory entry from validated domain values.
    /// # Errors
    ///
    /// Returns an error when copying the raw directory name bytes cannot allocate.
    pub(crate) fn new(inode: InodeId, name: &Ext4Name, kind: DirectoryEntryKind) -> Result<Self> {
        Ok(Self {
            inode,
            name: DirectoryEntryName::Unhashed(Ext4Name::from_disk(name.bytes())?),
            kind,
        })
    }

    /// Joins ciphertext to the hash of the normalized plaintext that produced it.
    /// # Errors
    /// Rejects invalid ciphertext geometry, reserved routing values or allocation failure.
    pub(crate) fn encrypted_casefold(
        inode: InodeId,
        ciphertext: &Ext4Name,
        kind: DirectoryEntryKind,
        hash: DirectoryHash,
    ) -> Result<Self> {
        if matches!(ciphertext.bytes(), b"." | b"..") {
            return Err(Error::InvalidDirectoryEntry);
        }
        DirectoryEntryEncoding::EncryptedCasefold.record_len(ciphertext.bytes())?;
        let hash = DirectoryHash::from_stored(hash.major, hash.minor)?;
        Ok(Self {
            inode,
            name: DirectoryEntryName::EncryptedCasefold {
                ciphertext: ciphertext.try_to_owned_name()?,
                hash,
            },
            kind,
        })
    }

    /// Borrows a stored keyed hash without decrypting the name or reinterpreting ciphertext.
    pub(crate) const fn stored_hash(&self) -> Option<DirectoryHash> {
        match self.name {
            DirectoryEntryName::Unhashed(_) => None,
            DirectoryEntryName::EncryptedCasefold { hash, .. } => Some(hash),
        }
    }

    /// Requires agreement between a complete record and the directory that will own it.
    /// # Errors
    /// Rejects a hashless encrypted folded name or a trailer in an ordinary directory.
    fn require_encoding(&self, encoding: DirectoryEntryEncoding) -> Result<()> {
        let expects_hash = encoding == DirectoryEntryEncoding::EncryptedCasefold
            && !matches!(self.name().bytes(), b"." | b"..");
        if expects_hash != self.stored_hash().is_some() {
            return Err(Error::InvalidDirectoryEntry);
        }
        Ok(())
    }

    /// Copies this directory entry without infallible allocation.
    /// # Errors
    ///
    /// Returns an error when copying the raw directory name bytes cannot allocate.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        match &self.name {
            DirectoryEntryName::Unhashed(name) => Self::new(self.inode, name, self.kind),
            DirectoryEntryName::EncryptedCasefold { ciphertext, hash } => {
                Self::encrypted_casefold(self.inode, ciphertext, self.kind, *hash)
            }
        }
    }

    /// Parses a directory file payload into live directory entries.
    ///
    /// # Errors
    /// Checks record framing even in unused slots and validates live names under `encoding`.
    /// Checked traversal, copying live names and growing the result list can also fail.
    pub(crate) fn parse_all(bytes: &[u8], encoding: DirectoryEntryEncoding) -> Result<Vec<Self>> {
        let mut entries = Vec::new();
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, encoding)?;
            if let Some(entry) = record.entry {
                entries.try_push(entry.to_owned()?)?;
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(entries)
    }

    /// Finds one bytewise inline directory entry after validating both regions.
    /// # Errors
    /// Returns invalid record or dot-entry errors, or failure to own the selected name.
    pub(crate) fn find_inline_name(
        id: InodeId,
        parent: InodeId,
        regions: [&[u8]; 2],
        name: &Ext4Name,
    ) -> Result<Option<Self>> {
        let mut found = None;
        for region in regions {
            let mut offset = 0_usize;
            let mut explicit_dot = false;
            while offset < region.len() {
                let record = decode_record_at(region, offset, DirectoryEntryEncoding::Standard)?;
                if let Some(entry) = record.entry {
                    explicit_dot |= matches!(entry.name(), b"." | b"..");
                    if found.is_none() && entry.name() == name.bytes() {
                        found = Some(entry);
                    }
                }
                offset = offset
                    .checked_add(record.length)
                    .ok_or(Error::ArithmeticOverflow)?;
            }
            // The owned path decodes a complete region before rejecting its explicit dots.
            if explicit_dot {
                return Err(Error::InvalidDirectoryEntry);
            }
        }
        match name.bytes() {
            b"." => Self::new(id, name, DirectoryEntryKind::Directory).map(Some),
            b".." => Self::new(parent, name, DirectoryEntryKind::Directory).map(Some),
            _ => found.map(DirectoryEntryView::to_owned).transpose(),
        }
    }

    /// Inode referenced by this entry.
    #[must_use]
    pub const fn inode(&self) -> InodeId {
        self.inode
    }

    /// Raw ext4 entry name.
    #[must_use]
    pub const fn name(&self) -> &Ext4Name {
        match &self.name {
            DirectoryEntryName::Unhashed(name) => name,
            DirectoryEntryName::EncryptedCasefold { ciphertext, .. } => ciphertext,
        }
    }

    /// Takes the raw name without copying; the caller must check directory name semantics.
    /// Returns `None` for names stored with an encrypted casefold hash.
    pub(crate) fn into_unhashed_name(self) -> Option<Ext4Name> {
        match self.name {
            DirectoryEntryName::Unhashed(name) => Some(name),
            DirectoryEntryName::EncryptedCasefold { .. } => None,
        }
    }

    /// Directory entry file type.
    #[must_use]
    pub const fn kind(&self) -> DirectoryEntryKind {
        self.kind
    }

    /// Returns the minimum aligned bytes needed to serialize this entry.
    /// # Errors
    ///
    /// Returns an error when record-length arithmetic cannot be represented.
    pub(crate) fn encoded_len(&self) -> Result<usize> {
        match self.name {
            DirectoryEntryName::Unhashed(_) => DirectoryEntryEncoding::Standard,
            DirectoryEntryName::EncryptedCasefold { .. } => {
                DirectoryEntryEncoding::EncryptedCasefold
            }
        }
        .record_len(self.name().bytes())
    }
}

/// One live dirent and its byte coordinate inside a directory block.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DirectoryRecord {
    /// Byte offset of the record header inside its logical block.
    offset: u32,
    /// Validated live entry stored at that coordinate.
    entry: DirectoryEntry,
}

impl DirectoryRecord {
    /// Returns the record's byte offset inside its logical block.
    pub(crate) const fn offset(&self) -> u32 {
        self.offset
    }

    /// Consumes the record and returns its owned directory entry.
    pub(crate) fn into_entry(self) -> DirectoryEntry {
        self.entry
    }
}

/// Metadata checksum context for directory data and index blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryChecksum {
    /// Directory metadata checksums are disabled.
    None,
    /// CRC32C directory metadata checksums are enabled.
    Crc32c {
        /// Inode-local checksum seed.
        inode_seed: u32,
    },
}

impl DirectoryChecksum {
    /// Builds the ext4 inode-local metadata checksum seed.
    #[must_use]
    pub(crate) fn metadata_csum(
        checksum_seed: ChecksumSeed,
        inode_id: InodeId,
        generation: u32,
    ) -> Self {
        let mut seed = ext4_crc32c(checksum_seed.as_u32(), &inode_id.as_u32().to_le_bytes());
        seed = ext4_crc32c(seed, &generation.to_le_bytes());
        Self::Crc32c { inode_seed: seed }
    }

    /// Returns the bytes reserved for a leaf dirent tail.
    #[must_use]
    pub(crate) fn dirent_tail_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32c { .. } => DIRENT_TAIL_BYTES,
        }
    }

    /// Returns the leaf boundary available to directory records before any checksum tail.
    /// # Errors
    ///
    /// Returns an error when the block cannot contain the required checksum tail.
    fn dirent_live_limit(self, block_size: usize) -> Result<usize> {
        block_size
            .checked_sub(self.dirent_tail_bytes())
            .ok_or(Error::InvalidDirectoryEntry)
    }

    /// Returns the bytes reserved for an HTree dx tail.
    #[must_use]
    fn dx_tail_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32c { .. } => DX_TAIL_BYTES,
        }
    }

    /// Writes and checksums a leaf checksum tail when enabled.
    /// # Errors
    ///
    /// Returns an error when the tail offset is outside the block or the tail fields cannot be
    /// encoded.
    fn write_dirent_tail(self, bytes: &mut [u8], tail_offset: usize) -> Result<()> {
        let Self::Crc32c { inode_seed } = self else {
            return Ok(());
        };
        put_le_u32(bytes, disk_offset(tail_offset), 0)?;
        put_le_u16(
            bytes,
            disk_offset(tail_offset).checked_add_bytes(4)?,
            u16::try_from(DIRENT_TAIL_BYTES).map_err(|_| Error::InvalidDirectoryEntry)?,
        )?;
        *bytes
            .get_mut(
                tail_offset
                    .checked_add(6)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidDirectoryEntry)? = 0;
        *bytes
            .get_mut(
                tail_offset
                    .checked_add(7)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidDirectoryEntry)? = DIRENT_TAIL_FILE_TYPE;
        put_le_u32(
            bytes,
            disk_offset(tail_offset).checked_add_bytes(8)?,
            ext4_crc32c(
                inode_seed,
                bytes
                    .get(..tail_offset)
                    .ok_or(Error::InvalidDirectoryEntry)?,
            ),
        )
    }

    /// Verifies a leaf checksum tail when enabled.
    /// # Errors
    ///
    /// Returns an error when the block is too small, the tail fields are invalid, or the CRC32C
    /// value does not match the live dirent bytes.
    fn verify_dirent_tail(self, bytes: &[u8]) -> Result<()> {
        let Self::Crc32c { inode_seed } = self else {
            return Ok(());
        };
        let tail_offset = bytes
            .len()
            .checked_sub(DIRENT_TAIL_BYTES)
            .ok_or(Error::InvalidDirectoryEntry)?;
        if le_u32(bytes, disk_offset(tail_offset))? != 0
            || usize::from(le_u16(
                bytes,
                disk_offset(tail_offset).checked_add_bytes(4)?,
            )?) != DIRENT_TAIL_BYTES
            || *bytes
                .get(
                    tail_offset
                        .checked_add(6)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::InvalidDirectoryEntry)?
                != 0
            || *bytes
                .get(
                    tail_offset
                        .checked_add(7)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::InvalidDirectoryEntry)?
                != DIRENT_TAIL_FILE_TYPE
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        let expected = ext4_crc32c(
            inode_seed,
            bytes
                .get(..tail_offset)
                .ok_or(Error::InvalidDirectoryEntry)?,
        );
        let actual = le_u32(bytes, disk_offset(tail_offset).checked_add_bytes(8)?)?;
        if actual != expected {
            return Err(Error::ChecksumMismatch);
        }
        Ok(())
    }

    /// Writes and checksums an HTree dx tail when enabled.
    /// # Errors
    ///
    /// Returns an error when the dx table geometry overflows or the checksum tail would fall outside
    /// the block.
    fn write_dx_tail(
        self,
        bytes: &mut [u8],
        count_offset: usize,
        count: usize,
        limit: usize,
    ) -> Result<()> {
        let Self::Crc32c { inode_seed } = self else {
            return Ok(());
        };
        let (tail_offset, checksum_offset) = dx_tail_offsets(bytes.len(), count_offset, limit)?;
        put_le_u32(bytes, disk_offset(tail_offset), 0)?;
        put_le_u32(bytes, disk_offset(checksum_offset), 0)?;
        let checksum = dx_tail_checksum(
            inode_seed,
            bytes,
            count_offset,
            count,
            tail_offset,
            checksum_offset,
        )?;
        put_le_u32(bytes, disk_offset(checksum_offset), checksum)
    }

    /// Verifies an HTree dx tail when enabled.
    /// # Errors
    ///
    /// Returns an error when the dx tail is outside the block or the stored CRC32C does not match
    /// the index bytes. The first tail word is checksum-covered but semantically unused.
    fn verify_dx_tail(
        self,
        bytes: &[u8],
        count_offset: usize,
        count: usize,
        limit: usize,
    ) -> Result<()> {
        let Self::Crc32c { inode_seed } = self else {
            return Ok(());
        };
        let (tail_offset, checksum_offset) = dx_tail_offsets(bytes.len(), count_offset, limit)?;
        let checksum = dx_tail_checksum(
            inode_seed,
            bytes,
            count_offset,
            count,
            tail_offset,
            checksum_offset,
        )?;
        if le_u32(bytes, disk_offset(checksum_offset))? != checksum {
            return Err(Error::ChecksumMismatch);
        }
        Ok(())
    }
}

/// Returns the reserved/checksum word offsets for one checksum-enabled index table.
/// # Errors
///
/// Returns an error when table geometry overflows or places either tail word outside the block.
fn dx_tail_offsets(
    block_bytes: usize,
    count_offset: usize,
    limit: usize,
) -> Result<(usize, usize)> {
    let tail_offset = count_offset
        .checked_add(
            limit
                .checked_mul(DX_ENTRY_BYTES)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)?;
    let checksum_offset = tail_offset
        .checked_add(4)
        .ok_or(Error::ArithmeticOverflow)?;
    if checksum_offset
        .checked_add(4)
        .ok_or(Error::ArithmeticOverflow)?
        > block_bytes
    {
        return Err(Error::InvalidDirectoryEntry);
    }
    Ok((tail_offset, checksum_offset))
}

/// Calculates one index-block checksum while treating the stored checksum word as zero.
/// # Errors
///
/// Returns an error when the used table or reserved tail word falls outside `bytes`.
fn dx_tail_checksum(
    inode_seed: u32,
    bytes: &[u8],
    count_offset: usize,
    count: usize,
    tail_offset: usize,
    checksum_offset: usize,
) -> Result<u32> {
    let table_end = count_offset
        .checked_add(
            count
                .checked_mul(DX_ENTRY_BYTES)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)?;
    let mut checksum = ext4_crc32c(
        inode_seed,
        bytes.get(..table_end).ok_or(Error::InvalidDirectoryEntry)?,
    );
    checksum = ext4_crc32c(
        checksum,
        bytes
            .get(tail_offset..checksum_offset)
            .ok_or(Error::InvalidDirectoryEntry)?,
    );
    Ok(ext4_crc32c(checksum, &0_u32.to_le_bytes()))
}

/// Calculates how many dx entries fit in one root or node block.
/// # Errors
///
/// Returns an error when the block cannot hold the count/limit field and at least one dx entry.
fn dx_capacity(
    block_size: usize,
    count_offset: usize,
    checksum: DirectoryChecksum,
) -> Result<usize> {
    block_size
        .checked_sub(checksum.dx_tail_bytes())
        .and_then(|bytes| bytes.checked_sub(count_offset))
        .ok_or(Error::InvalidDirectoryEntry)?
        .checked_div(DX_ENTRY_BYTES)
        .ok_or(Error::InvalidDirectoryEntry)
}

/// Source of the name hashes selected by an HTree root and its owning directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryIndexHash {
    /// Hash comparison bytes using the root-selected unkeyed algorithm.
    Computed(DirectoryHashScheme),
    /// Keyed plaintext hashes reside in encrypted casefold leaf records.
    StoredKeyed,
}
impl DirectoryIndexHash {
    /// Admits exactly the root version prescribed by the directory record layout.
    /// # Errors
    /// Rejects an unknown version or disagreement between keyed hashes and directory flags.
    fn from_root(
        seed: DirectoryHashSeed,
        version: u8,
        signedness: DirectoryHashSignedness,
        encoding: DirectoryEntryEncoding,
    ) -> Result<Self> {
        match (encoding, version) {
            (DirectoryEntryEncoding::EncryptedCasefold, 6) => Ok(Self::StoredKeyed),
            (DirectoryEntryEncoding::EncryptedCasefold, _)
            | (DirectoryEntryEncoding::Standard, 6) => Err(Error::UnsupportedDirectoryHash),
            (DirectoryEntryEncoding::Standard, version) => {
                Ok(Self::Computed(DirectoryHashScheme::from_metadata(
                    seed,
                    DirectoryHashVersion::from_raw(version)?,
                    signedness,
                )))
            }
        }
    }
    /// Requests an algorithm only when ciphertext-independent stored hashes are not required.
    /// # Errors
    /// Rejects attempts to hash ciphertext under a keyed plaintext profile.
    pub(crate) fn computed(self) -> Result<DirectoryHashScheme> {
        match self {
            Self::Computed(scheme) => Ok(scheme),
            Self::StoredKeyed => Err(Error::UnsupportedDirectoryHash),
        }
    }
    /// Reads the entry's authoritative stored hash or derives its comparison-key hash.
    /// # Errors
    /// Rejects layout disagreement, invalid encoding or normalization allocation failure.
    pub(crate) fn entry_hash(
        self,
        entry: &DirectoryEntry,
        names: super::name::NameSemantics,
    ) -> Result<DirectoryHash> {
        match (self, entry.stored_hash()) {
            (Self::Computed(scheme), None) => names.hash(entry.name(), scheme),
            (Self::StoredKeyed, Some(hash)) => Ok(hash),
            _ => Err(Error::InvalidDirectoryEntry),
        }
    }
    /// Encodes the actual root hash version, including the keyed profile's format identifier.
    const fn to_raw(self) -> u8 {
        match self {
            Self::Computed(scheme) => scheme.root_version(),
            Self::StoredKeyed => 6,
        }
    }
}

/// Parsed HTree root block.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct HtreeRoot {
    /// Directory hash scheme selected by root info.
    hash: DirectoryIndexHash,
    /// `.` and `..` entries stored before the root info.
    dot_entries: Vec<DirectoryEntry>,
    /// Number of index levels between root entries and leaf blocks.
    indirect_levels: u8,
    /// Root index table.
    index: DxIndex,
}

impl HtreeRoot {
    /// Parses and validates an HTree root block.
    /// # Errors
    ///
    /// Returns an error when the root is too small, lacks valid `.`/`..` entries, carries
    /// unsupported hash metadata, or has an invalid root index.
    pub(crate) fn parse(
        bytes: &[u8],
        directory_inode: InodeId,
        hash_seed: DirectoryHashSeed,
        hash_signedness: DirectoryHashSignedness,
        maximum_indirect_levels: u8,
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
    ) -> Result<Self> {
        if bytes.len() < DX_ROOT_COUNT_OFFSET + DX_ENTRY_BYTES {
            return Err(Error::InvalidDirectoryEntry);
        }
        let (dot, dotdot) = parse_root_dot_entries(bytes, directory_inode)?;
        if le_u32(bytes, disk_offset(DX_ROOT_INFO_OFFSET))? != 0 {
            return Err(Error::InvalidDirectoryEntry);
        }
        let root_hash_version = *bytes
            .get(DX_ROOT_INFO_OFFSET + 4)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let hash =
            DirectoryIndexHash::from_root(hash_seed, root_hash_version, hash_signedness, encoding)?;
        let info_len = *bytes
            .get(DX_ROOT_INFO_OFFSET + 5)
            .ok_or(Error::InvalidDirectoryEntry)?;
        if info_len != DX_ROOT_INFO_LEN {
            return Err(Error::InvalidDirectoryEntry);
        }
        let indirect_levels = *bytes
            .get(DX_ROOT_INFO_OFFSET + 6)
            .ok_or(Error::InvalidDirectoryEntry)?;
        if indirect_levels > maximum_indirect_levels
            || *bytes
                .get(DX_ROOT_INFO_OFFSET + 7)
                .ok_or(Error::InvalidDirectoryEntry)?
                != 0
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        let index = DxIndex::parse_at(bytes, DX_ROOT_COUNT_OFFSET, checksum)?;
        Ok(Self {
            hash,
            dot_entries: {
                let mut dot_entries = Vec::new();
                dot_entries.try_push(dot)?;
                dot_entries.try_push(dotdot)?;
                dot_entries
            },
            indirect_levels,
            index,
        })
    }

    /// Returns the hash scheme selected by this root.
    pub(crate) const fn hash_profile(&self) -> DirectoryIndexHash {
        self.hash
    }

    /// Returns the two special entries stored in this root.
    pub(crate) fn dot_entries(&self) -> &[DirectoryEntry] {
        &self.dot_entries
    }

    /// Returns the number of index blocks between the root and a leaf.
    pub(crate) const fn indirect_levels(&self) -> u8 {
        self.indirect_levels
    }

    /// Returns the root routing table.
    pub(crate) const fn index(&self) -> &DxIndex {
        &self.index
    }

    /// Transfers the validated root table into the sole owner of an active route.
    pub(crate) fn into_index(self) -> DxIndex {
        self.index
    }

    /// Transfers the root table and validated dot entries to a directory walk.
    pub(crate) fn into_index_and_dots(self) -> (DxIndex, Vec<DirectoryEntry>) {
        (self.index, self.dot_entries)
    }
}

/// Validates the two ordinary records shared by every root hash profile.
/// # Errors
/// Rejects malformed special records or a self inode that disagrees with the owning directory.
fn parse_root_dot_entries(
    bytes: &[u8],
    directory_inode: InodeId,
) -> Result<(DirectoryEntry, DirectoryEntry)> {
    let dot = parse_live_entry_at(bytes, 0, DirectoryEntryEncoding::Standard)?;
    if dot.inode() != directory_inode
        || dot.name().bytes() != b"."
        || dot.kind() != DirectoryEntryKind::Directory
    {
        return Err(Error::InvalidDirectoryEntry);
    }
    if read_record_length(bytes, 0)? != checked_rec_len(DIRENT_HEADER_SIZE + 1)? {
        return Err(Error::InvalidDirectoryEntry);
    }
    let dotdot = parse_live_entry_at(
        bytes,
        checked_rec_len(DIRENT_HEADER_SIZE + 1)?,
        DirectoryEntryEncoding::Standard,
    )?;
    if dotdot.name().bytes() != b".." || dotdot.kind() != DirectoryEntryKind::Directory {
        return Err(Error::InvalidDirectoryEntry);
    }
    let dotdot_offset = checked_rec_len(DIRENT_HEADER_SIZE + 1)?;
    if read_record_length(bytes, dotdot_offset)?
        != bytes
            .len()
            .checked_sub(dotdot_offset)
            .ok_or(Error::ArithmeticOverflow)?
    {
        return Err(Error::InvalidDirectoryEntry);
    }
    Ok((dot, dotdot))
}

/// Updates the parent reference while preserving index metadata and its checksum coverage.
/// The operation interprets only the fixed root records and routing-table geometry.
/// # Errors
/// Rejects malformed special entries, routing geometry or checksums before changing bytes.
pub(crate) fn replace_htree_parent(
    bytes: &mut [u8],
    directory_inode: InodeId,
    parent: InodeId,
    checksum: DirectoryChecksum,
) -> Result<InodeId> {
    let (_dot, previous) = parse_root_dot_entries(bytes, directory_inode)?;
    let index = DxIndex::parse_at(bytes, DX_ROOT_COUNT_OFFSET, checksum)?;
    put_le_u32(
        bytes,
        disk_offset(checked_rec_len(DIRENT_HEADER_SIZE + 1)?),
        parent.as_u32(),
    )?;
    checksum.write_dx_tail(bytes, DX_ROOT_COUNT_OFFSET, index.len(), index.limit)?;
    Ok(previous.inode())
}

/// HTree index table.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DxIndex {
    /// Entries in on-disk order.
    entries: Vec<DxEntry>,
    /// Canonical table capacity encoded in the count/limit header.
    limit: usize,
}

impl DxIndex {
    /// Copies this routing table without an infallible allocation path.
    /// # Errors
    ///
    /// Returns an error when allocating the copied route vector fails.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            entries: memory::copied_slice(&self.entries)?,
            limit: self.limit,
        })
    }

    /// Parses a root or interior HTree index table.
    /// # Errors
    ///
    /// Rejects an inconsistent count or capacity, bad checksum, out-of-bounds table, zero or
    /// out-of-mask child pointer, or decreasing route hashes. Offset arithmetic and growing
    /// the route list can also fail.
    fn parse_at(bytes: &[u8], count_offset: usize, checksum: DirectoryChecksum) -> Result<Self> {
        let limit = usize::from(le_u16(bytes, disk_offset(count_offset))?);
        let count = usize::from(le_u16(
            bytes,
            disk_offset(count_offset).checked_add_bytes(2)?,
        )?);
        let capacity = dx_capacity(bytes.len(), count_offset, checksum)?;
        if count == 0 || count > limit || limit != capacity {
            return Err(Error::InvalidDirectoryEntry);
        }
        checksum.verify_dx_tail(bytes, count_offset, count, limit)?;
        let end = count_offset
            .checked_add(
                count
                    .checked_mul(DX_ENTRY_BYTES)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
        if end > bytes.len() {
            return Err(Error::InvalidDirectoryEntry);
        }
        let mut entries = Vec::new();
        for index in 0..count {
            let entry_offset = count_offset
                .checked_add(
                    index
                        .checked_mul(DX_ENTRY_BYTES)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            let hash = if index == 0 {
                0
            } else {
                le_u32(bytes, disk_offset(entry_offset))?
            };
            let raw_block = le_u32(bytes, disk_offset(entry_offset).checked_add_bytes(4)?)?;
            if raw_block == 0 || raw_block & !DX_BLOCK_MASK != 0 {
                return Err(Error::InvalidDirectoryEntry);
            }
            let block = raw_block & DX_BLOCK_MASK;
            if entries
                .last()
                .is_some_and(|previous: &DxEntry| previous.hash > hash)
            {
                return Err(Error::InvalidDirectoryEntry);
            }
            entries.try_push(DxEntry { hash, block })?;
        }
        Ok(Self { entries, limit })
    }

    /// Parses an interior-node routing table.
    /// # Errors
    ///
    /// Returns an error when the fake dirent header, count/limit table, ordering, pointer range, or
    /// checksum tail is invalid.
    pub(crate) fn parse_node(bytes: &[u8], checksum: DirectoryChecksum) -> Result<Self> {
        if le_u32(bytes, disk_offset(0))? != 0
            || read_record_length(bytes, 0)? != bytes.len()
            || *bytes.get(6).ok_or(Error::InvalidDirectoryEntry)? != 0
            || *bytes.get(7).ok_or(Error::InvalidDirectoryEntry)? != 0
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        Self::parse_at(bytes, DX_NODE_COUNT_OFFSET, checksum)
    }

    /// Selects the last child whose stored boundary is not greater than `major`.
    pub(crate) fn select(&self, major: u32) -> usize {
        self.entries
            .iter()
            .rposition(|entry| entry.hash <= major)
            .unwrap_or(0)
    }

    /// Returns the number of routed children.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns one routed child.
    pub(crate) fn entry(&self, index: usize) -> Option<DxEntry> {
        self.entries.get(index).copied()
    }

    /// Resolves a selected route's effective boundary across an index-node sentinel.
    /// # Errors
    ///
    /// Returns an error when `selected` does not identify an entry in this table.
    pub(crate) fn route_boundary(&self, selected: usize, inherited: u32) -> Result<u32> {
        let entry = self.entry(selected).ok_or(Error::InvalidDirectoryEntry)?;
        if selected == 0 {
            Ok(inherited)
        } else {
            Ok(entry.hash())
        }
    }

    /// Builds a routing table for a root block.
    /// # Errors
    ///
    /// Returns an error when the block geometry or supplied route set is invalid.
    pub(crate) fn root(
        block_size: usize,
        checksum: DirectoryChecksum,
        entries: Vec<DxEntry>,
    ) -> Result<Self> {
        Self::from_routes(
            dx_capacity(block_size, DX_ROOT_COUNT_OFFSET, checksum)?,
            entries,
        )
    }

    /// Inserts one route after the selected child, splitting by entry median when full.
    /// # Errors
    ///
    /// Returns an error when the selected route is absent, allocation fails, or arithmetic
    /// overflows.
    pub(crate) fn insert_after(
        &mut self,
        selected: usize,
        route: DxEntry,
    ) -> Result<Option<DxIndexSplit>> {
        if selected >= self.entries.len() {
            return Err(Error::InvalidDirectoryEntry);
        }
        let insert_at = selected.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        if self
            .entries
            .get(selected)
            .is_none_or(|left| left.hash > route.hash)
            || self
                .entries
                .get(insert_at)
                .is_some_and(|right| route.hash > right.hash)
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        self.entries.try_insert(insert_at, route)?;
        if self.entries.len() <= self.limit {
            return Ok(None);
        }
        let median = self
            .entries
            .len()
            .checked_div(2)
            .ok_or(Error::ArithmeticOverflow)?;
        // Copy the suffix once instead of shifting every remaining route at each removal.
        let mut right_entries = memory::copied_slice(
            self.entries
                .get(median..)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;
        let boundary = right_entries
            .first()
            .map(|entry| entry.hash)
            .ok_or(Error::InvalidDirectoryEntry)?;
        self.entries.truncate(median);
        if let Some(first) = right_entries.first_mut() {
            first.hash = 0;
        }
        if let Some(first) = self.entries.first_mut() {
            first.hash = 0;
        }
        Ok(Some(DxIndexSplit {
            boundary,
            right: Self {
                entries: right_entries,
                limit: self.limit,
            },
        }))
    }

    /// Returns whether another route would exceed this table's capacity.
    pub(crate) fn is_full(&self) -> bool {
        self.entries.len() >= self.limit
    }

    /// Builds one checked table from an already owned route set.
    /// # Errors
    ///
    /// Returns an error when the route set is empty, exceeds `limit`, or is not ordered.
    fn from_routes(limit: usize, mut entries: Vec<DxEntry>) -> Result<Self> {
        if entries.is_empty() || entries.len() > limit {
            return Err(Error::InvalidDirectoryEntry);
        }
        if let Some(first) = entries.first_mut() {
            first.hash = 0;
        }
        for index in 1..entries.len() {
            let previous = index.checked_sub(1).ok_or(Error::ArithmeticOverflow)?;
            if entries
                .get(previous)
                .zip(entries.get(index))
                .is_none_or(|(left, right)| left.hash > right.hash)
            {
                return Err(Error::InvalidDirectoryEntry);
            }
        }
        Ok(Self { entries, limit })
    }

    /// Serializes this index table into an already initialized root or node block.
    /// # Errors
    ///
    /// Returns an error when capacity, route encoding, checksum geometry, or field arithmetic is
    /// invalid.
    fn write_at(
        &self,
        bytes: &mut [u8],
        count_offset: usize,
        checksum: DirectoryChecksum,
    ) -> Result<()> {
        let limit = dx_capacity(bytes.len(), count_offset, checksum)?;
        if limit != self.limit || self.entries.is_empty() || self.entries.len() > limit {
            return Err(Error::InvalidDirectoryEntry);
        }
        let table_end = count_offset
            .checked_add(
                limit
                    .checked_mul(DX_ENTRY_BYTES)
                    .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::ArithmeticOverflow)?;
        bytes
            .get_mut(count_offset..table_end)
            .ok_or(Error::InvalidDirectoryEntry)?
            .fill(0);
        put_le_u16(bytes, disk_offset(count_offset), checked_u16(limit)?)?;
        put_le_u16(
            bytes,
            disk_offset(count_offset).checked_add_bytes(2)?,
            checked_u16(self.entries.len())?,
        )?;
        for (index, entry) in self.entries.iter().enumerate() {
            let offset = count_offset
                .checked_add(
                    index
                        .checked_mul(DX_ENTRY_BYTES)
                        .ok_or(Error::ArithmeticOverflow)?,
                )
                .ok_or(Error::ArithmeticOverflow)?;
            if index != 0 {
                put_le_u32(bytes, disk_offset(offset), entry.hash)?;
            }
            put_le_u32(
                bytes,
                disk_offset(offset).checked_add_bytes(4)?,
                entry.block,
            )?;
        }
        checksum.write_dx_tail(bytes, count_offset, self.entries.len(), limit)
    }
}

/// Primary-hash interval routed by one validated root-to-leaf HTree path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HtreeHashRange {
    /// Inclusive lower primary-hash boundary.
    lower: u32,
    /// Optional upper boundary and whether equality is admitted for a continued collision.
    upper: Option<(u32, bool)>,
}

impl HtreeHashRange {
    /// Creates the unconstrained range owned by the root table.
    pub(crate) const fn root() -> Self {
        Self {
            lower: 0,
            upper: None,
        }
    }

    /// Intersects this range with one selected index-table route.
    /// # Errors
    ///
    /// Returns an error when `selected` is absent or the resulting interval is empty.
    pub(crate) fn descend(self, index: &DxIndex, selected: usize) -> Result<Self> {
        for entry_index in 1..index.len() {
            let boundary = index
                .entry(entry_index)
                .map(|entry| entry.hash() & !1)
                .ok_or(Error::InvalidDirectoryEntry)?;
            if boundary < self.lower
                || self.upper.is_some_and(|(end, inclusive)| {
                    boundary > end || (boundary == end && !inclusive)
                })
            {
                return Err(Error::InvalidDirectoryEntry);
            }
        }
        let selected_entry = index.entry(selected).ok_or(Error::InvalidDirectoryEntry)?;
        let selected_lower = if selected == 0 {
            self.lower
        } else {
            selected_entry.hash() & !1
        };
        let lower = selected_lower;
        let next = selected
            .checked_add(1)
            .and_then(|next| index.entry(next))
            .map(|entry| (entry.hash() & !1, entry.hash() & 1 != 0));
        let upper = match (self.upper, next) {
            (None, None) => None,
            (Some(bound), None) | (None, Some(bound)) => Some(bound),
            (Some(left), Some(right)) => Some(match left.0.cmp(&right.0) {
                core::cmp::Ordering::Less => left,
                core::cmp::Ordering::Greater => right,
                core::cmp::Ordering::Equal => (left.0, left.1 && right.1),
            }),
        };
        if upper.is_some_and(|(end, inclusive)| end < lower || (end == lower && !inclusive)) {
            return Err(Error::InvalidDirectoryEntry);
        }
        Ok(Self { lower, upper })
    }

    /// Validates every live leaf entry against this path's routed hash interval.
    /// # Errors
    ///
    /// Rejects special root names or a hash outside the selected interval. Computing each
    /// route can also fail on the name encoding, stored hash layout or normalization.
    pub(crate) fn validate_leaf(
        self,
        entries: &[DirectoryEntry],
        hash: DirectoryIndexHash,
        names: super::name::NameSemantics,
    ) -> Result<()> {
        for entry in entries {
            if matches!(entry.name().bytes(), b"." | b"..") {
                return Err(Error::InvalidDirectoryEntry);
            }
            let major = hash.entry_hash(entry, names)?.major;
            self.validate_hash(major)?;
        }
        Ok(())
    }
    /// Checks an already computed primary hash against this routing interval.
    /// # Errors
    /// Returns an error if the hash is outside the selected interval.
    pub(crate) fn validate_hash(self, major: u32) -> Result<()> {
        if major < self.lower
            || self
                .upper
                .is_some_and(|(end, inclusive)| major > end || (major == end && !inclusive))
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        Ok(())
    }
}

/// Right sibling produced by a median index split.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DxIndexSplit {
    /// Hash boundary inserted into the parent.
    boundary: u32,
    /// Right half whose first in-block hash is canonical zero.
    right: DxIndex,
}

impl DxIndexSplit {
    /// Returns the parent routing boundary.
    pub(crate) const fn boundary(&self) -> u32 {
        self.boundary
    }

    /// Consumes the split into its right sibling table.
    pub(crate) fn into_right(self) -> DxIndex {
        self.right
    }
}

/// One HTree index entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DxEntry {
    /// First hash value routed to `block`.
    hash: u32,
    /// Directory logical block pointer.
    block: u32,
}

impl DxEntry {
    /// Creates one checked in-memory route.
    /// # Errors
    ///
    /// Returns an error when the logical block does not fit the on-disk pointer field.
    pub(crate) fn new(hash: u32, block: u32) -> Result<Self> {
        if block == 0 || block & !DX_BLOCK_MASK != 0 {
            return Err(Error::DirectoryIndexFull);
        }
        Ok(Self { hash, block })
    }
    /// Returns the stored hash boundary, including its continuation bit.
    pub(crate) const fn hash(self) -> u32 {
        self.hash
    }

    /// Returns the child logical block number.
    pub(crate) const fn block(self) -> u32 {
        self.block
    }
}

/// Serializes one interior-node index block.
/// # Errors
///
/// Returns an error when the block geometry, fake dirent, routing table, or checksum tail cannot be
/// represented.
pub(crate) fn write_htree_node(
    bytes: &mut [u8],
    index: &DxIndex,
    checksum: DirectoryChecksum,
) -> Result<()> {
    bytes.fill(0);
    put_le_u16(
        bytes,
        disk_offset(4),
        encode_record_length(bytes.len(), bytes.len())?,
    )?;
    index.write_at(bytes, DX_NODE_COUNT_OFFSET, checksum)
}

/// Rewrites the hash profile, routing authority and depth in an existing HTree root block.
/// # Errors
///
/// Returns an error when the existing root metadata is truncated or the new routing table cannot be
/// represented with the root's canonical capacity/checksum layout.
pub(crate) fn write_htree_root_index(
    bytes: &mut [u8],
    hash: DirectoryIndexHash,
    indirect_levels: u8,
    index: &DxIndex,
    checksum: DirectoryChecksum,
) -> Result<()> {
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 4)
        .ok_or(Error::InvalidDirectoryEntry)? = hash.to_raw();
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 6)
        .ok_or(Error::InvalidDirectoryEntry)? = indirect_levels;
    index.write_at(bytes, DX_ROOT_COUNT_OFFSET, checksum)
}

/// Creates a new HTree root from the fixed root fields and a project-local routing table.
/// # Errors
///
/// Returns an error when the block cannot hold the special entries/root metadata/index table or an
/// encoded field is outside its on-disk range.
pub(crate) fn create_htree_root(
    block_size: usize,
    self_inode: InodeId,
    parent_inode: InodeId,
    hash: DirectoryIndexHash,
    index: &DxIndex,
    checksum: DirectoryChecksum,
) -> Result<Vec<u8>> {
    let mut bytes = memory::repeated_vec(0_u8, block_size)?;
    let dot_len = checked_rec_len(DIRENT_HEADER_SIZE + 1)?;
    write_entry(
        &mut bytes,
        0,
        dot_len,
        &DirectoryEntry::new(
            self_inode,
            &Ext4Name::new(b".")?,
            DirectoryEntryKind::Directory,
        )?,
    )?;
    write_entry(
        &mut bytes,
        dot_len,
        block_size
            .checked_sub(dot_len)
            .ok_or(Error::ArithmeticOverflow)?,
        &DirectoryEntry::new(
            parent_inode,
            &Ext4Name::new(b"..")?,
            DirectoryEntryKind::Directory,
        )?,
    )?;
    put_le_u32(&mut bytes, disk_offset(DX_ROOT_INFO_OFFSET), 0)?;
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 4)
        .ok_or(Error::InvalidDirectoryEntry)? = hash.to_raw();
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 5)
        .ok_or(Error::InvalidDirectoryEntry)? = DX_ROOT_INFO_LEN;
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 6)
        .ok_or(Error::InvalidDirectoryEntry)? = 0;
    *bytes
        .get_mut(DX_ROOT_INFO_OFFSET + 7)
        .ok_or(Error::InvalidDirectoryEntry)? = 0;
    index.write_at(&mut bytes, DX_ROOT_COUNT_OFFSET, checksum)?;
    Ok(bytes)
}

/// Mutable ext4 directory block with checked dirent surgery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryBlock {
    /// Raw directory block bytes; all mutations update this single buffer.
    bytes: Vec<u8>,
    /// Inode-local checksum context for leaf-directory mutations.
    checksum: DirectoryChecksum,
    /// Required interpretation of live non-dot record payloads.
    encoding: DirectoryEntryEncoding,
}

impl DirectoryBlock {
    /// Wraps an existing directory block for checked mutation.
    pub(crate) fn new(
        bytes: Vec<u8>,
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
    ) -> Self {
        Self {
            bytes,
            checksum,
            encoding,
        }
    }

    /// Creates a zero-filled directory block with the filesystem block size.
    /// # Errors
    ///
    /// Returns an error when allocating the block-sized byte buffer fails.
    pub(crate) fn empty(
        block_size: usize,
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
    ) -> Result<Self> {
        Ok(Self {
            bytes: memory::repeated_vec(0_u8, block_size)?,
            checksum,
            encoding,
        })
    }

    /// Serializes one leaf-local entry set into a fresh block image.
    /// # Errors
    ///
    /// Returns an error when the entries cannot fit, a record cannot be represented, or allocation
    /// fails.
    pub(crate) fn from_entries(
        block_size: usize,
        checksum: DirectoryChecksum,
        entries: &[DirectoryEntry],
        encoding: DirectoryEntryEncoding,
    ) -> Result<Self> {
        let live_limit = checksum.dirent_live_limit(block_size)?;
        let mut minimum = 0_usize;
        for entry in entries {
            entry.require_encoding(encoding)?;
            minimum = minimum
                .checked_add(entry.encoded_len()?)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        if minimum > live_limit {
            return Err(Error::NoSpace);
        }
        // A one-leaf probe can fall back to a split without allocating a discarded block.
        let mut block = Self::empty(block_size, checksum, encoding)?;
        if entries.is_empty() {
            block.initialize_free_space()?;
            return Ok(block);
        }
        let mut offset = 0_usize;
        for (index, entry) in entries.iter().enumerate() {
            let last = index.checked_add(1).ok_or(Error::ArithmeticOverflow)? == entries.len();
            let rec_len = if last {
                live_limit
                    .checked_sub(offset)
                    .ok_or(Error::ArithmeticOverflow)?
            } else {
                entry.encoded_len()?
            };
            write_entry(&mut block.bytes, offset, rec_len, entry)?;
            offset = offset
                .checked_add(rec_len)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        block.refresh_leaf_checksum()?;
        Ok(block)
    }

    /// Returns the mutated directory block bytes.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Borrows the authoritative block image.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Initializes `.` and `..`, leaving the second entry to own remaining space.
    /// # Errors
    ///
    /// Returns an error when the block cannot hold both dot entries or either entry cannot be
    /// encoded in the available record space.
    pub(crate) fn initialize_dot_entries(
        &mut self,
        self_inode: InodeId,
        parent_inode: InodeId,
    ) -> Result<()> {
        let live_limit = self.live_limit()?;
        if live_limit
            < checked_rec_len(DIRENT_HEADER_SIZE)?
                .checked_mul(2)
                .ok_or(Error::ArithmeticOverflow)?
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        write_entry(
            &mut self.bytes,
            0,
            checked_rec_len(DIRENT_HEADER_SIZE + 1)?,
            &DirectoryEntry::new(
                self_inode,
                &Ext4Name::new(b".")?,
                DirectoryEntryKind::Directory,
            )?,
        )?;
        let dotdot_offset = checked_rec_len(DIRENT_HEADER_SIZE + 1)?;
        write_entry(
            &mut self.bytes,
            dotdot_offset,
            live_limit
                .checked_sub(dotdot_offset)
                .ok_or(Error::ArithmeticOverflow)?,
            &DirectoryEntry::new(
                parent_inode,
                &Ext4Name::new(b"..")?,
                DirectoryEntryKind::Directory,
            )?,
        )?;
        self.refresh_leaf_checksum()
    }

    /// Initializes the block as one free dirent slot.
    /// # Errors
    ///
    /// Returns an error when the block length cannot be represented as an ext4 `rec_len`.
    pub(crate) fn initialize_free_space(&mut self) -> Result<()> {
        let live_limit = self.live_limit()?;
        let rec_len = encode_record_length(live_limit, self.bytes.len())?;
        self.bytes.fill(0);
        put_le_u16(&mut self.bytes, disk_offset(4), rec_len)?;
        self.refresh_leaf_checksum()
    }

    /// Parses live entries from the current block image.
    /// # Errors
    ///
    /// A checksum or record error rejects the block. Retaining the live entries can fail to
    /// allocate names or grow the list.
    pub(crate) fn entries(&self) -> Result<Vec<DirectoryEntry>> {
        self.verify_leaf_checksum()?;
        DirectoryEntry::parse_all(
            self.bytes
                .get(..self.live_limit()?)
                .ok_or(Error::InvalidDirectoryEntry)?,
            self.encoding,
        )
    }

    /// Visits non-dot child IDs in an immutable linear leaf without owning names.
    /// # Errors
    /// Returns the checksum or any record error before reporting IDs, or a visitor error.
    pub(crate) fn visit_linear_child_ids(
        &self,
        mut visit: impl FnMut(InodeId) -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        // Live names already have nonzero u8 lengths, the only checks ownership
        // added. Finish validating the entire leaf before a visitor can stop or fail.
        self.visit_leaf_entries(bytes, |_| Ok(()))?;

        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, self.encoding)?;
            if let Some(entry) = record.entry
                && !matches!(entry.name(), b"." | b"..")
                && visit(entry.inode)?.is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Validates the whole leaf and owns only live records at or after the resume offset.
    /// # Errors
    ///
    /// Rejects a bad checksum or invalid record anywhere in the leaf, including before the
    /// resume offset. Offset arithmetic or retaining the selected entries can also fail.
    pub(crate) fn records_from(&self, start: u32) -> Result<Vec<DirectoryRecord>> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let mut records = Vec::new();
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, self.encoding)?;
            if let Some(entry) = record.entry {
                let position = u32::try_from(offset).map_err(|_| Error::ArithmeticOverflow)?;
                if position >= start {
                    records.try_push(DirectoryRecord {
                        offset: position,
                        entry: entry.to_owned()?,
                    })?;
                }
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(records)
    }

    /// Checks whether a live entry already owns `name`.
    /// # Errors
    ///
    /// Returns an error when the current block cannot be parsed before the lookup.
    pub(crate) fn contains_name(&self, name: &Ext4Name) -> Result<bool> {
        Ok(self.find_name_view(name)?.is_some())
    }

    /// Owns only the first bytewise match after validating the complete block.
    /// # Errors
    /// Returns a checksum, record decoding or matched-name allocation failure.
    pub(crate) fn find_name(&self, name: &Ext4Name) -> Result<Option<DirectoryEntry>> {
        self.find_name_view(name)?
            .map(DirectoryEntryView::to_owned)
            .transpose()
    }

    /// Returns the first plain bytewise match only after validating the complete indexed leaf.
    /// # Errors
    /// Returns checksum, decoding, selected-name allocation or routing validation failures.
    pub(crate) fn find_bytewise_htree_name(
        &self,
        name: &Ext4Name,
        scheme: DirectoryHashScheme,
        range: impl FnOnce() -> Result<HtreeHashRange>,
    ) -> Result<Option<DirectoryEntry>> {
        let mut selected = None;
        self.check_bytewise_htree_leaf(scheme, range, |entry| {
            if selected.is_none() && entry.name() == name.bytes() {
                selected = Some(entry.to_owned()?);
            }
            Ok(())
        })?;
        Ok(selected)
    }

    /// Validates a plain indexed leaf without retaining any names.
    /// # Errors
    /// Returns checksum, record decoding or route validation failures.
    pub(crate) fn validate_bytewise_htree_leaf(
        &self,
        scheme: DirectoryHashScheme,
        range: HtreeHashRange,
    ) -> Result<()> {
        self.check_bytewise_htree_leaf(scheme, || Ok(range), |_| Ok(()))
    }

    /// Authenticates and decodes the full leaf before checking its dot and hash boundaries.
    /// The decode callback may retain local data, but its caller may only use it on success.
    /// # Errors
    /// Propagates checksum, decoding, callback and routing failures.
    fn check_bytewise_htree_leaf(
        &self,
        scheme: DirectoryHashScheme,
        range: impl FnOnce() -> Result<HtreeHashRange>,
        decoded: impl FnMut(DirectoryEntryView<'_>) -> Result<()>,
    ) -> Result<()> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        self.visit_leaf_entries(bytes, decoded)?;
        // Match the owned path's error order. Route checks follow all record decoding,
        // and every live name must belong to the range even after an exact hit.
        let range = range()?;
        self.visit_leaf_entries(bytes, |entry| {
            let DirectoryEntryNameView::Unhashed(raw) = entry.name else {
                return Err(Error::InvalidDirectoryEntry);
            };
            if matches!(raw, b"." | b"..") {
                return Err(Error::InvalidDirectoryEntry);
            }
            range.validate_hash(scheme.hash(raw).major)
        })
    }

    /// Visits borrowed live entries of a checksum-verified leaf in physical order.
    /// # Errors
    /// Propagates record decoding, traversal arithmetic, or visitor failure.
    fn visit_leaf_entries(
        &self,
        bytes: &[u8],
        mut visit: impl FnMut(DirectoryEntryView<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, self.encoding)?;
            if let Some(entry) = record.entry {
                visit(entry)?;
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(())
    }

    /// Keeps the first exact match but still checks each later record in physical order.
    /// # Errors
    /// Returns a checksum or record decoding failure anywhere in the block.
    fn find_name_view(&self, name: &Ext4Name) -> Result<Option<DirectoryEntryView<'_>>> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let mut offset = 0_usize;
        let mut found = None;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, self.encoding)?;
            if found.is_none() {
                found = record.entry.filter(|entry| entry.name() == name.bytes());
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(found)
    }

    /// Inserts a live entry by reusing free space or splitting an oversized record.
    /// # Errors
    ///
    /// Rejects an encoding mismatch, duplicate name, invalid existing records or an entry
    /// that cannot be encoded. Arithmetic and checksum updates can fail. Lack of space for a
    /// valid entry returns `Ok(false)`.
    pub(crate) fn insert(&mut self, entry: &DirectoryEntry) -> Result<bool> {
        entry.require_encoding(self.encoding)?;
        let name = entry.name();
        if self.contains_name(name)? {
            return Err(Error::NameAlreadyExists);
        }
        let live_limit = self.live_limit()?;
        let needed = entry.encoded_len()?;
        let mut offset = 0_usize;
        while offset < live_limit {
            let record = decode_record_at(
                self.bytes
                    .get(..live_limit)
                    .ok_or(Error::InvalidDirectoryEntry)?,
                offset,
                self.encoding,
            )?;
            let length = record.length;
            let used = match record.entry {
                None => 0,
                Some(live) => self.encoding.record_len(live.name())?,
            };
            if length
                .checked_sub(used)
                .ok_or(Error::InvalidDirectoryEntry)?
                >= needed
            {
                let insert_offset = offset.checked_add(used).ok_or(Error::ArithmeticOverflow)?;
                if used != 0 {
                    let encoded = encode_record_length(used, self.bytes.len())?;
                    put_le_u16(
                        &mut self.bytes,
                        disk_offset(offset).checked_add_bytes(4)?,
                        encoded,
                    )?;
                }
                write_entry(
                    &mut self.bytes,
                    insert_offset,
                    length.checked_sub(used).ok_or(Error::ArithmeticOverflow)?,
                    entry,
                )?;
                self.refresh_leaf_checksum()?;
                return Ok(true);
            }
            offset = offset
                .checked_add(length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(false)
    }

    /// Removes a live entry by clearing its inode while preserving record length.
    /// # Errors
    ///
    /// Propagates checksum, decoding, name allocation and field update errors. A missing name
    /// returns `None`.
    pub(crate) fn remove(&mut self, name: &Ext4Name) -> Result<Option<DirectoryEntry>> {
        Ok(self.remove_with_offset(name)?.map(|(_, entry)| entry))
    }

    /// Also returns the exact inode field cleared by removal so a rename can undo it.
    /// # Errors
    /// Returns checksum, record decoding, allocation or field update errors.
    fn remove_with_offset(
        &mut self,
        name: &Ext4Name,
    ) -> Result<Option<(DiskOffset, DirectoryEntry)>> {
        self.verify_leaf_checksum()?;
        let live_limit = self.live_limit()?;
        let mut offset = 0_usize;
        while offset < live_limit {
            let record = decode_record_at(
                self.bytes
                    .get(..live_limit)
                    .ok_or(Error::InvalidDirectoryEntry)?,
                offset,
                self.encoding,
            )?;
            if let Some(entry) = record.entry.filter(|entry| entry.name() == name.bytes()) {
                let removed = entry.to_owned()?;
                let field = disk_offset(offset);
                put_le_u32(&mut self.bytes, field, 0)?;
                self.refresh_leaf_checksum()?;
                return Ok(Some((field, removed)));
            }
            offset = offset
                .checked_add(record.length)
                .ok_or(Error::ArithmeticOverflow)?;
        }
        Ok(None)
    }

    /// Checks the destination before removing the old name. If the destination is free but
    /// the source is absent, returns `None`.
    /// # Errors
    ///
    /// Rejects an encoding mismatch or occupied destination and propagates lookup, removal
    /// and insertion errors. If the replacement does not fit, restores the old inode field
    /// and refreshes the checksum before reporting `NoSpace`.
    pub(crate) fn rename(
        &mut self,
        old_name: &Ext4Name,
        replacement: &DirectoryEntry,
    ) -> Result<Option<DirectoryEntry>> {
        replacement.require_encoding(self.encoding)?;
        if self.contains_name(replacement.name())? {
            return Err(Error::NameAlreadyExists);
        }

        let Some((field, entry)) = self.remove_with_offset(old_name)? else {
            return Ok(None);
        };
        if self.insert(replacement)? {
            Ok(Some(entry))
        } else {
            // A no-fit insert writes nothing. Only the removed inode and leaf checksum changed.
            put_le_u32(&mut self.bytes, field, entry.inode().as_u32())?;
            self.refresh_leaf_checksum()?;
            Err(Error::NoSpace)
        }
    }

    /// Reparents a linear directory by changing only its fixed second special record.
    /// # Errors
    /// Rejects checksum damage, misplaced special entries or a mismatched self inode.
    pub(crate) fn reparent(&mut self, directory: InodeId, parent: InodeId) -> Result<InodeId> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let dot = decode_record_at(bytes, 0, self.encoding)?;
        let entry = dot.entry.ok_or(Error::InvalidDirectoryEntry)?;
        if dot.length != checked_rec_len(DIRENT_HEADER_SIZE + 1)?
            || entry.inode != directory
            || entry.name() != b"."
            || entry.kind != DirectoryEntryKind::Directory
        {
            return Err(Error::InvalidDirectoryEntry);
        }
        let dotdot = decode_record_at(bytes, dot.length, self.encoding)?
            .entry
            .ok_or(Error::InvalidDirectoryEntry)?;
        if dotdot.name() != b".." || dotdot.kind != DirectoryEntryKind::Directory {
            return Err(Error::InvalidDirectoryEntry);
        }
        let previous = dotdot.inode;
        let parent_offset = dot.length;
        put_le_u32(&mut self.bytes, disk_offset(parent_offset), parent.as_u32())?;
        self.refresh_leaf_checksum()?;
        Ok(previous)
    }

    /// Returns the byte boundary owned by live directory entries.
    /// # Errors
    ///
    /// Returns an error when the block cannot contain the checksum tail required by its inode.
    fn live_limit(&self) -> Result<usize> {
        self.checksum.dirent_live_limit(self.bytes.len())
    }

    /// Verifies the checksum tail before interpreting this block as a leaf.
    /// # Errors
    ///
    /// Returns an error when the tail is malformed or its checksum does not match the dirents.
    fn verify_leaf_checksum(&self) -> Result<()> {
        self.checksum.verify_dirent_tail(&self.bytes)
    }

    /// Rebuilds the checksum tail from the current authoritative dirent bytes.
    /// # Errors
    ///
    /// Returns an error when the checksum tail cannot be encoded at the leaf boundary.
    fn refresh_leaf_checksum(&mut self) -> Result<()> {
        let live_limit = self.live_limit()?;
        self.checksum.write_dirent_tail(&mut self.bytes, live_limit)
    }
}

/// Decodes the full-block marker only in a 64 KiB directory block.
/// # Errors
/// Rejects truncated fields and full-block markers in smaller blocks.
fn read_record_length(bytes: &[u8], offset: usize) -> Result<usize> {
    let raw = le_u16(bytes, disk_offset(offset).checked_add_bytes(4)?)?;
    if matches!(raw, 0 | u16::MAX) {
        if bytes.len() == 65_536 {
            Ok(65_536)
        } else {
            Err(Error::InvalidDirectoryEntry)
        }
    } else {
        Ok(usize::from(raw))
    }
}

/// Encodes aligned byte lengths, including the 64 KiB full-block marker.
/// # Errors
/// Rejects lengths outside their containing block or the supported directory-block domain.
fn encode_record_length(length: usize, block_bytes: usize) -> Result<u16> {
    if length < DIRENT_HEADER_SIZE
        || !length.is_multiple_of(DIRENT_ALIGNMENT)
        || length > block_bytes
        || block_bytes > 65_536
    {
        return Err(Error::InvalidDirectoryEntry);
    }
    if length == 65_536 {
        Ok(u16::MAX)
    } else {
        checked_u16(length)
    }
}

/// Borrowed name representation tied to the immutable record bytes that established it.
#[derive(Clone, Copy, Debug)]
enum DirectoryEntryNameView<'bytes> {
    /// Ordinary record name, including dot entries.
    Unhashed(&'bytes [u8]),
    /// Ciphertext and the keyed comparison hash stored in the same validated record.
    EncryptedCasefold {
        /// Borrowed filename ciphertext.
        ciphertext: &'bytes [u8],
        /// Validated primary and secondary hash words.
        hash: DirectoryHash,
    },
}

/// Allocation-free live entry whose name and optional trailer have been bounded by its record.
#[derive(Clone, Copy, Debug)]
struct DirectoryEntryView<'bytes> {
    /// Referenced live inode.
    inode: InodeId,
    /// Validated borrowed name representation.
    name: DirectoryEntryNameView<'bytes>,
    /// On-disk file kind.
    kind: DirectoryEntryKind,
}
impl<'bytes> DirectoryEntryView<'bytes> {
    /// Borrows the complete stored name bytes.
    const fn name(self) -> &'bytes [u8] {
        match self.name {
            DirectoryEntryNameView::Unhashed(name) => name,
            DirectoryEntryNameView::EncryptedCasefold { ciphertext, .. } => ciphertext,
        }
    }
    /// Acquires ownership without changing the record's name/hash relation.
    /// # Errors
    /// Returns physical allocation failure while copying its name.
    fn to_owned(self) -> Result<DirectoryEntry> {
        let name = match self.name {
            DirectoryEntryNameView::Unhashed(name) => {
                DirectoryEntryName::Unhashed(Ext4Name::from_disk(name)?)
            }
            DirectoryEntryNameView::EncryptedCasefold { ciphertext, hash } => {
                DirectoryEntryName::EncryptedCasefold {
                    ciphertext: Ext4Name::from_disk(ciphertext)?,
                    hash,
                }
            }
        };
        Ok(DirectoryEntry {
            inode: self.inode,
            name,
            kind: self.kind,
        })
    }
}

/// One validated free or live record and the byte extent used to advance to its successor.
#[derive(Clone, Copy, Debug)]
struct DirectoryRecordView<'bytes> {
    /// Complete aligned record extent, including free space owned by a live entry.
    length: usize,
    /// Absence denotes an unallocated record with no live name or hash authority.
    entry: Option<DirectoryEntryView<'bytes>>,
}

/// Establishes record-local bounds before reading a live name or its keyed hash trailer.
/// # Errors
/// Rejects truncation, misalignment, malformed names, short ciphertext and reserved hash values.
fn decode_record_at(
    bytes: &[u8],
    offset: usize,
    encoding: DirectoryEntryEncoding,
) -> Result<DirectoryRecordView<'_>> {
    let length = read_record_length(bytes, offset)?;
    if length < DIRENT_HEADER_SIZE || !length.is_multiple_of(DIRENT_ALIGNMENT) {
        return Err(Error::InvalidDirectoryEntry);
    }
    let end = offset
        .checked_add(length)
        .ok_or(Error::ArithmeticOverflow)?;
    let record = bytes.get(offset..end).ok_or(Error::InvalidDirectoryEntry)?;
    let inode = le_u32(record, disk_offset(0))?;
    let name_len = usize::from(*record.get(6).ok_or(Error::InvalidDirectoryEntry)?);
    let name_end = DIRENT_HEADER_SIZE
        .checked_add(name_len)
        .ok_or(Error::ArithmeticOverflow)?;
    let name = record
        .get(DIRENT_HEADER_SIZE..name_end)
        .ok_or(Error::InvalidDirectoryEntry)?;
    if inode == 0 {
        return Ok(DirectoryRecordView {
            length,
            entry: None,
        });
    }
    if name.is_empty() {
        return Err(Error::InvalidName);
    }
    if encoding.record_len(name)? > length {
        return Err(Error::InvalidDirectoryEntry);
    }
    let name =
        if encoding == DirectoryEntryEncoding::EncryptedCasefold && !matches!(name, b"." | b"..") {
            let trailer = required_name_rec_len(name_len)?;
            DirectoryEntryNameView::EncryptedCasefold {
                ciphertext: name,
                hash: DirectoryHash::from_stored(
                    le_u32(record, disk_offset(trailer))?,
                    le_u32(record, disk_offset(trailer).checked_add_bytes(4)?)?,
                )?,
            }
        } else {
            DirectoryEntryNameView::Unhashed(name)
        };
    Ok(DirectoryRecordView {
        length,
        entry: Some(DirectoryEntryView {
            inode: InodeId::try_from(inode)?,
            name,
            kind: DirectoryEntryKind::from_raw(*record.get(7).ok_or(Error::InvalidDirectoryEntry)?),
        }),
    })
}

/// Owns one required live record using the same validation as leaf traversal and mutation.
/// # Errors
/// Rejects malformed or free records and propagates name allocation failure.
fn parse_live_entry_at(
    bytes: &[u8],
    offset: usize,
    encoding: DirectoryEntryEncoding,
) -> Result<DirectoryEntry> {
    decode_record_at(bytes, offset, encoding)?
        .entry
        .ok_or(Error::InvalidDirectoryEntry)?
        .to_owned()
}

/// Writes one ext4 directory record into a checked block slice.
/// # Errors
///
/// Returns an error when `rec_len` cannot hold the name payload, the record would exceed the block,
/// the name length is not representable, or any field write is out of range.
fn write_entry(
    bytes: &mut [u8],
    offset: usize,
    rec_len: usize,
    entry: &DirectoryEntry,
) -> Result<()> {
    let name = entry.name().bytes();
    // The record length is owned by the caller so existing free-space shape can
    // be preserved when inserting into a hole or splitting a live entry.
    let encoded_length = encode_record_length(rec_len, bytes.len())?;
    if rec_len < entry.encoded_len()?
        || offset
            .checked_add(rec_len)
            .ok_or(Error::ArithmeticOverflow)?
            > bytes.len()
    {
        return Err(Error::InvalidDirectoryEntry);
    }
    put_le_u32(bytes, disk_offset(offset), entry.inode().as_u32())?;
    put_le_u16(
        bytes,
        disk_offset(offset).checked_add_bytes(4)?,
        encoded_length,
    )?;
    *bytes
        .get_mut(offset.checked_add(6).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::InvalidDirectoryEntry)? =
        u8::try_from(name.len()).map_err(|_| Error::InvalidName)?;
    *bytes
        .get_mut(offset.checked_add(7).ok_or(Error::ArithmeticOverflow)?)
        .ok_or(Error::InvalidDirectoryEntry)? = entry.kind().to_raw();
    let name_start = offset
        .checked_add(DIRENT_HEADER_SIZE)
        .ok_or(Error::ArithmeticOverflow)?;
    let name_end = name_start
        .checked_add(name.len())
        .ok_or(Error::ArithmeticOverflow)?;
    memory::copy_exact(
        bytes
            .get_mut(name_start..name_end)
            .ok_or(Error::InvalidDirectoryEntry)?,
        name,
    )?;
    if name_end
        < offset
            .checked_add(rec_len)
            .ok_or(Error::ArithmeticOverflow)?
    {
        bytes
            .get_mut(
                name_end
                    ..offset
                        .checked_add(rec_len)
                        .ok_or(Error::ArithmeticOverflow)?,
            )
            .ok_or(Error::InvalidDirectoryEntry)?
            .fill(0);
    }
    if let Some(hash) = entry.stored_hash() {
        let trailer = offset
            .checked_add(required_name_rec_len(name.len())?)
            .ok_or(Error::ArithmeticOverflow)?;
        put_le_u32(bytes, disk_offset(trailer), hash.major)?;
        put_le_u32(
            bytes,
            disk_offset(trailer).checked_add_bytes(4)?,
            hash.minor,
        )?;
    }
    Ok(())
}

/// Returns the aligned record length required for a name payload.
/// # Errors
///
/// Returns an error when adding the dirent header to the name length overflows or the aligned length
/// cannot be represented by ext4.
fn required_name_rec_len(name_len: usize) -> Result<usize> {
    checked_rec_len(
        DIRENT_HEADER_SIZE
            .checked_add(name_len)
            .ok_or(Error::ArithmeticOverflow)?,
    )
}

/// Rounds a directory record length up to the ext4 alignment and `u16` range.
/// # Errors
///
/// Returns an error when alignment arithmetic overflows or the aligned value exceeds `u16::MAX`.
fn checked_rec_len(value: usize) -> Result<usize> {
    let adjusted = value
        .checked_add(
            DIRENT_ALIGNMENT
                .checked_sub(1)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .ok_or(Error::ArithmeticOverflow)?;
    let aligned = adjusted
        .checked_div(DIRENT_ALIGNMENT)
        .ok_or(Error::ArithmeticOverflow)?
        .checked_mul(DIRENT_ALIGNMENT)
        .ok_or(Error::ArithmeticOverflow)?;
    if aligned > usize::from(u16::MAX) {
        return Err(Error::InvalidDirectoryEntry);
    }
    Ok(aligned)
}

/// Converts an index count or limit into its on-disk field.
/// # Errors
///
/// Returns an error when the record length cannot be represented as an ext4 `u16` field.
fn checked_u16(value: usize) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::InvalidDirectoryEntry)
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

    use super::*;

    #[test]
    fn fresh_single_entry_leaves_match_inserting_into_an_empty_block() -> Result<()> {
        let entries = [
            (
                DirectoryEntryEncoding::Standard,
                DirectoryEntry::new(
                    inode(12)?,
                    &Ext4Name::new(&[b'n'; 255])?,
                    DirectoryEntryKind::File,
                )?,
            ),
            (
                DirectoryEntryEncoding::EncryptedCasefold,
                DirectoryEntry::encrypted_casefold(
                    inode(12)?,
                    &Ext4Name::from_disk(&[0xad; 17])?,
                    DirectoryEntryKind::File,
                    DirectoryHash {
                        major: 0x4000_0000,
                        minor: 0x1234_5678,
                    },
                )?,
            ),
        ];
        for block_size in [1024_usize, 4096, 65_536] {
            for checksum in [
                DirectoryChecksum::None,
                DirectoryChecksum::Crc32c {
                    inode_seed: 0x1234_5678,
                },
            ] {
                let live_limit = checksum.dirent_live_limit(block_size)?;
                let encoded_length = if live_limit == 65_536 {
                    u16::MAX
                } else {
                    u16::try_from(live_limit).map_err(|_| Error::InvalidDirectoryEntry)?
                };
                for (encoding, entry) in &entries {
                    let mut prior = DirectoryBlock::empty(block_size, checksum, *encoding)?;
                    prior.initialize_free_space()?;
                    assert!(prior.insert(entry)?);
                    let packed = DirectoryBlock::from_entries(
                        block_size,
                        checksum,
                        core::slice::from_ref(entry),
                        *encoding,
                    )?;
                    assert_eq!(packed.bytes(), prior.bytes());
                    assert_eq!(le_u16(packed.bytes(), disk_offset(4))?, encoded_length);
                    assert_eq!(packed.entries()?.as_slice(), core::slice::from_ref(entry));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn taking_an_unhashed_name_reuses_its_allocation() -> Result<()> {
        let name = Ext4Name::new(b"ordinary-name")?;
        let entry = DirectoryEntry::new(inode(12)?, &name, DirectoryEntryKind::File)?;
        let before = entry.name().bytes().as_ptr();
        let stored = entry
            .into_unhashed_name()
            .ok_or(Error::InvalidDirectoryEntry)?;
        assert_eq!(stored, name);
        assert_eq!(stored.bytes().as_ptr(), before);
        Ok(())
    }

    #[test]
    fn keyed_index_profile_uses_stored_plaintext_hashes() -> Result<()> {
        let checksum = DirectoryChecksum::None;
        let seed = DirectoryHashSeed::from_words([0; 4]);
        let index = DxIndex::root(1024, checksum, vec![DxEntry::new(0, 1)?])?;
        let bytes = create_htree_root(
            1024,
            inode(2)?,
            inode(2)?,
            DirectoryIndexHash::StoredKeyed,
            &index,
            checksum,
        )?;
        assert_eq!(bytes.get(28), Some(&6));
        let root = HtreeRoot::parse(
            &bytes,
            inode(2)?,
            seed,
            DirectoryHashSignedness::Unsigned,
            1,
            checksum,
            DirectoryEntryEncoding::EncryptedCasefold,
        )?;
        assert_eq!(root.hash_profile(), DirectoryIndexHash::StoredKeyed);
        assert_eq!(
            root.hash_profile().computed(),
            Err(Error::UnsupportedDirectoryHash)
        );
        assert!(matches!(
            HtreeRoot::parse(
                &bytes,
                inode(2)?,
                seed,
                DirectoryHashSignedness::Unsigned,
                1,
                checksum,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::UnsupportedDirectoryHash)
        ));
        let hash = DirectoryHash {
            major: 0x4000_0000,
            minor: 0x1234_5678,
        };
        let entry = DirectoryEntry::encrypted_casefold(
            inode(12)?,
            &Ext4Name::from_disk(&[0xff; 17])?,
            DirectoryEntryKind::File,
            hash,
        )?;
        let names = super::super::name::NameSemantics::from_encoding(1, 1)?;
        assert_eq!(root.hash_profile().entry_hash(&entry, names)?, hash);
        HtreeHashRange::root().validate_leaf(&[entry.try_clone()?], root.hash_profile(), names)?;
        let computed = DirectoryIndexHash::Computed(DirectoryHashScheme::from_metadata(
            seed,
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        ));
        assert_eq!(
            computed.entry_hash(&entry, names),
            Err(Error::InvalidDirectoryEntry)
        );
        let bytes = create_htree_root(1024, inode(2)?, inode(2)?, computed, &index, checksum)?;
        assert!(matches!(
            HtreeRoot::parse(
                &bytes,
                inode(2)?,
                seed,
                DirectoryHashSignedness::Signed,
                1,
                checksum,
                DirectoryEntryEncoding::EncryptedCasefold
            ),
            Err(Error::UnsupportedDirectoryHash)
        ));
        Ok(())
    }

    #[test]
    fn encrypted_casefold_records_preserve_keyed_hashes() -> Result<()> {
        let encoding = DirectoryEntryEncoding::EncryptedCasefold;
        let mut bytes = memory::repeated_vec(0, 128)?;
        memory::copy_exact(
            bytes.get_mut(..8).ok_or(Error::InvalidDirectoryEntry)?,
            &[12, 0, 0, 0, 128, 0, 17, 1],
        )?;
        memory::copy_exact(
            bytes.get_mut(8..25).ok_or(Error::InvalidDirectoryEntry)?,
            b"0123456789ABCDEF!",
        )?;
        let trailer = [0x78, 0x56, 0x34, 0x12, 0x01, 0xef, 0xcd, 0xab];
        memory::copy_exact(
            bytes.get_mut(28..36).ok_or(Error::InvalidDirectoryEntry)?,
            &trailer,
        )?;
        let mut block = DirectoryBlock::new(bytes, DirectoryChecksum::None, encoding);
        let entry = block.entries()?.pop().ok_or(Error::InvalidDirectoryEntry)?;
        assert_eq!(
            entry.stored_hash(),
            Some(DirectoryHash {
                major: 0x1234_5678,
                minor: 0xabcd_ef01
            })
        );
        assert_eq!(entry.encoded_len()?, 36);
        let second = DirectoryEntry::encrypted_casefold(
            inode(13)?,
            &Ext4Name::from_disk(b"SECONDciphertext!")?,
            DirectoryEntryKind::File,
            DirectoryHash {
                major: 0x1020_3040,
                minor: 7,
            },
        )?;
        assert!(block.insert(&second)?);
        assert_eq!(read_record_length(block.bytes(), 0)?, 36);
        assert_eq!(block.bytes().get(28..36), Some(trailer.as_slice()));
        let renamed = DirectoryEntry::encrypted_casefold(
            inode(12)?,
            &Ext4Name::from_disk(b"renamedciphertextbytes")?,
            DirectoryEntryKind::File,
            DirectoryHash {
                major: 0xa0b0_c0d0,
                minor: 0x0bad_f00d,
            },
        )?;
        let removed = block
            .rename(entry.name(), &renamed)?
            .ok_or(Error::DirectoryEntryNotFound)?;
        assert_eq!(removed.stored_hash(), entry.stored_hash());
        assert_eq!(removed.inode(), inode(12)?);
        let entries = block.entries()?;
        assert!(entries.contains(&second));
        assert!(entries.contains(&renamed));
        let mut rebuilt =
            DirectoryBlock::from_entries(128, DirectoryChecksum::None, &entries, encoding)?;
        assert_eq!(rebuilt.remove(renamed.name())?, Some(renamed));
        assert_eq!(rebuilt.remove(second.name())?, Some(second));
        assert!(rebuilt.entries()?.is_empty());
        let mut dots = DirectoryBlock::empty(128, DirectoryChecksum::None, encoding)?;
        dots.initialize_dot_entries(inode(2)?, inode(2)?)?;
        let parent = inode(3)?;
        assert_eq!(dots.reparent(inode(2)?, parent)?, inode(2)?);
        assert!(
            dots.entries()?
                .iter()
                .any(|entry| entry.name().bytes() == b".." && entry.inode() == parent)
        );
        assert!(
            dots.entries()?
                .iter()
                .all(|entry| entry.stored_hash().is_none())
        );
        assert!(dots.insert(&entry)?);
        assert_eq!(dots.entries()?.len(), 3);
        assert!(
            DirectoryBlock::from_entries(
                128,
                DirectoryChecksum::None,
                &[entry],
                DirectoryEntryEncoding::Standard
            )
            .is_err()
        );
        assert!(
            dots.insert(&DirectoryEntry::new(
                inode(20)?,
                &Ext4Name::new(b"hashlessciphertext")?,
                DirectoryEntryKind::File
            )?)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn encrypted_casefold_trailers_require_complete_record_bounds() -> Result<()> {
        let encoding = DirectoryEntryEncoding::EncryptedCasefold;
        for (name_len, rec_len, major) in [
            (17, 28, 0x1234_5678),
            (15, 32, 0x1234_5678),
            (17, 40, 3),
            (17, 40, 0xffff_fffe),
        ] {
            let mut bytes = memory::repeated_vec(0x61, 40)?;
            put_le_u32(&mut bytes, disk_offset(0), 12)?;
            put_le_u16(&mut bytes, disk_offset(4), rec_len)?;
            *bytes.get_mut(6).ok_or(Error::InvalidDirectoryEntry)? = name_len;
            *bytes.get_mut(7).ok_or(Error::InvalidDirectoryEntry)? = 1;
            put_le_u32(&mut bytes, disk_offset(28), major)?;
            assert!(decode_record_at(&bytes, 0, encoding).is_err());
        }
        let checksum = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        let entry = DirectoryEntry::encrypted_casefold(
            inode(12)?,
            &Ext4Name::from_disk(b"0123456789ABCDEF!")?,
            DirectoryEntryKind::File,
            DirectoryHash {
                major: 0x1234_5678,
                minor: 1,
            },
        )?;
        let mut bytes =
            DirectoryBlock::from_entries(128, checksum, &[entry], encoding)?.into_bytes();
        *bytes.get_mut(28).ok_or(Error::InvalidDirectoryEntry)? ^= 2;
        assert_eq!(
            DirectoryBlock::new(bytes, checksum, encoding).entries(),
            Err(Error::ChecksumMismatch)
        );
        Ok(())
    }

    #[test]
    fn empty_leaf_serialization_preserves_the_free_slot_and_checksum() -> Result<()> {
        let entry = DirectoryEntry::new(
            inode(12)?,
            &Ext4Name::new(b"first")?,
            DirectoryEntryKind::File,
        )?;
        for (checksum, free_len) in [
            (DirectoryChecksum::None, 4096),
            (DirectoryChecksum::Crc32c { inode_seed: 7 }, 4084),
        ] {
            let mut leaf = DirectoryBlock::from_entries(
                4096,
                checksum,
                &[],
                DirectoryEntryEncoding::Standard,
            )?;
            assert!(leaf.entries()?.is_empty());
            assert_eq!(read_record_length(leaf.bytes(), 0)?, free_len);
            assert!(leaf.insert(&entry)?);
            assert_eq!(leaf.entries()?.as_slice(), core::slice::from_ref(&entry));
        }
        Ok(())
    }

    #[test]
    fn borrowed_indexed_leaf_validation_preserves_the_image_on_no_fit() -> Result<()> {
        use super::super::name::NameSemantics;

        let checksum = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([1, 2, 3, 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        );
        let existing = DirectoryEntry::new(
            inode(12)?,
            &Ext4Name::new(&[b'x'; 52])?,
            DirectoryEntryKind::File,
        )?;
        let mut leaf = DirectoryBlock::from_entries(
            128,
            checksum,
            core::slice::from_ref(&existing),
            DirectoryEntryEncoding::Standard,
        )?;
        let original = memory::copied_slice(leaf.bytes())?;
        let range = HtreeHashRange::root();
        range.validate_leaf(
            &leaf.entries()?,
            DirectoryIndexHash::Computed(scheme),
            NameSemantics::Bytewise,
        )?;
        leaf.validate_bytewise_htree_leaf(scheme, range)?;
        let outside = HtreeHashRange {
            lower: scheme
                .hash(existing.name().bytes())
                .major
                .checked_add(2)
                .ok_or(Error::ArithmeticOverflow)?,
            upper: None,
        };
        assert_eq!(
            leaf.validate_bytewise_htree_leaf(scheme, outside),
            Err(Error::InvalidDirectoryEntry)
        );
        let no_fit = DirectoryEntry::new(
            inode(13)?,
            &Ext4Name::new(&[b'y'; 52])?,
            DirectoryEntryKind::File,
        )?;
        assert!(!leaf.insert(&no_fit)?);
        assert_eq!(leaf.bytes(), original.as_slice());
        assert_eq!(leaf.entries()?.as_slice(), core::slice::from_ref(&existing));

        let fitting = DirectoryEntry::new(
            inode(14)?,
            &Ext4Name::new(b"fits")?,
            DirectoryEntryKind::File,
        )?;
        assert!(leaf.insert(&fitting)?);
        leaf.validate_bytewise_htree_leaf(scheme, range)?;
        assert_eq!(leaf.entries()?, [existing, fitting]);
        Ok(())
    }

    #[test]
    fn bytewise_lookup_matches_owned_entries_across_a_free_slot() -> Result<()> {
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([1, 2, 3, 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        );
        let checksummed = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        for checksum in [DirectoryChecksum::None, checksummed] {
            let mut block =
                DirectoryBlock::empty(1024, checksum, DirectoryEntryEncoding::Standard)?;
            block.initialize_free_space()?;
            for (id, bytes) in [(12, b"head"), (13, b"gone"), (14, b"core"), (15, b"tail")] {
                let entry = DirectoryEntry::new(
                    inode(id)?,
                    &Ext4Name::new(bytes)?,
                    DirectoryEntryKind::File,
                )?;
                assert!(block.insert(&entry)?);
            }
            let resume = block
                .records_from(0)?
                .get(1)
                .ok_or(Error::InvalidDirectoryEntry)?
                .offset();
            assert!(block.remove(&Ext4Name::new(b"gone")?)?.is_some());
            let records = block.records_from(0)?;
            let suffix = records.get(1..).ok_or(Error::InvalidDirectoryEntry)?;
            // The saved record was merged into its predecessor. Resume at the next live entry.
            assert_eq!(block.records_from(resume)?.as_slice(), suffix);
            let next = suffix.first().ok_or(Error::InvalidDirectoryEntry)?.offset();
            assert_eq!(block.records_from(next)?.as_slice(), suffix);
            let entries = block.entries()?;
            for bytes in [b"head", b"core", b"tail", b"gone", b"Head"] {
                let name = Ext4Name::new(bytes)?;
                let expected = entries.iter().find(|entry| entry.name() == &name);
                assert_eq!(block.find_name(&name)?.as_ref(), expected);
                assert_eq!(
                    block
                        .find_bytewise_htree_name(&name, scheme, || Ok(HtreeHashRange::root()))?
                        .as_ref(),
                    expected
                );
                assert_eq!(block.contains_name(&name)?, expected.is_some());
            }
        }
        Ok(())
    }

    #[test]
    fn linear_child_visits_keep_order_across_dots_and_an_unlinked_slot() -> Result<()> {
        let checksummed = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        for checksum in [DirectoryChecksum::None, checksummed] {
            let mut block =
                DirectoryBlock::empty(1024, checksum, DirectoryEntryEncoding::Standard)?;
            block.initialize_dot_entries(inode(11)?, inode(2)?)?;
            assert_eq!(
                block.visit_linear_child_ids(|_| Err(Error::InvalidDirectoryEntry))?,
                ControlFlow::Continue(())
            );
            for (id, bytes) in [
                (12, b"first"),
                (13, b"erase"),
                (14, b"other"),
                (12, b"alias"),
            ] {
                let entry = DirectoryEntry::new(
                    inode(id)?,
                    &Ext4Name::new(bytes)?,
                    DirectoryEntryKind::File,
                )?;
                assert!(block.insert(&entry)?);
            }
            assert!(block.remove(&Ext4Name::new(b"erase")?)?.is_some());

            let mut seen = Vec::new();
            assert_eq!(
                block.visit_linear_child_ids(|id| {
                    seen.try_push(id)?;
                    Ok(ControlFlow::Continue(()))
                })?,
                ControlFlow::Continue(())
            );
            assert_eq!(seen, [inode(12)?, inode(14)?, inode(12)?]);

            seen.clear();
            assert_eq!(
                block.visit_linear_child_ids(|id| {
                    seen.try_push(id)?;
                    Ok(ControlFlow::Break(()))
                })?,
                ControlFlow::Break(())
            );
            assert_eq!(seen, [inode(12)?]);

            seen.clear();
            assert_eq!(
                block.visit_linear_child_ids(|id| {
                    seen.try_push(id)?;
                    Err(Error::NoSpace)
                }),
                Err(Error::NoSpace)
            );
            assert_eq!(seen, [inode(12)?]);
        }
        Ok(())
    }

    #[test]
    fn full_leaf_rename_restores_the_source_in_place_for_fallback() -> Result<()> {
        let encoding = DirectoryEntryEncoding::Standard;
        let kind = DirectoryEntryKind::File;
        let source = DirectoryEntry::new(inode(12)?, &Ext4Name::new(b"old")?, kind)?;
        let longer = DirectoryEntry::new(source.inode(), &Ext4Name::new(&[b'x'; 64])?, kind)?;
        let checksummed = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        for checksum in [DirectoryChecksum::None, checksummed] {
            let mut block = DirectoryBlock::empty(1024, checksum, encoding)?;
            block.initialize_dot_entries(inode(2)?, inode(2)?)?;
            assert!(block.insert(&source)?);
            // Four 240-byte records leave at most 28 bytes of slack after the dots and source.
            for byte in b'a'..=b'd' {
                let name = Ext4Name::new(&[byte; 232])?;
                assert!(block.insert(&DirectoryEntry::new(
                    inode(u32::from(byte))?,
                    &name,
                    kind
                )?)?);
            }
            let original = memory::copied_slice(block.bytes())?;
            let storage = block.bytes().as_ptr();
            assert_eq!(
                block.rename(source.name(), &source),
                Err(Error::NameAlreadyExists)
            );
            assert_eq!(block.rename(&Ext4Name::new(b"missing")?, &longer)?, None);
            assert_eq!(block.rename(source.name(), &longer), Err(Error::NoSpace));
            assert_eq!(block.bytes(), original);
            assert_eq!(block.bytes().as_ptr(), storage);
            assert_eq!(block.remove(source.name())?, Some(source.try_clone()?));
            assert!(!block.contains_name(source.name())?);
        }
        Ok(())
    }

    #[test]
    fn full_block_dirents_support_64k_read_and_mutation() -> Result<()> {
        for marker in [0_u16, u16::MAX] {
            let mut bytes = memory::repeated_vec(0, 65_536)?;
            put_le_u16(&mut bytes, disk_offset(4), marker)?;
            let mut block = DirectoryBlock::new(
                bytes,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard,
            );
            assert!(block.entries()?.is_empty());
            assert!(block.records_from(0)?.is_empty());
            let name = Ext4Name::new(b"file")?;
            assert!(block.insert(&DirectoryEntry::new(
                inode(12)?,
                &name,
                DirectoryEntryKind::File
            )?)?);
            assert_eq!(
                block
                    .entries()?
                    .into_iter()
                    .find(|entry| entry.name() == &name)
                    .map(|entry| entry.inode()),
                Some(inode(12)?)
            );
            assert!(block.insert(&DirectoryEntry::new(
                inode(13)?,
                &Ext4Name::new(b"second")?,
                DirectoryEntryKind::File
            )?)?);
            assert_eq!(block.records_from(0)?.len(), 2);
            assert!(block.remove(&name)?.is_some());
        }
        let mut block = DirectoryBlock::empty(
            65_536,
            DirectoryChecksum::None,
            DirectoryEntryEncoding::Standard,
        )?;
        block.initialize_free_space()?;
        assert_eq!(le_u16(block.bytes(), disk_offset(4))?, u16::MAX);
        let mut routes = Vec::new();
        routes.try_push(DxEntry::new(0, 1)?)?;
        let index = DxIndex::from_routes(
            dx_capacity(65_536, DX_NODE_COUNT_OFFSET, DirectoryChecksum::None)?,
            routes,
        )?;
        let mut bytes = memory::repeated_vec(0, 65_536)?;
        write_htree_node(&mut bytes, &index, DirectoryChecksum::None)?;
        assert_eq!(
            DxIndex::parse_node(&bytes, DirectoryChecksum::None)?.len(),
            1
        );
        let small = memory::repeated_vec(0, 4096)?;
        assert!(DirectoryEntry::parse_all(&small, DirectoryEntryEncoding::Standard).is_err());
        Ok(())
    }

    /// Builds a fixed nonzero inode id for directory-format tests.
    /// # Errors
    ///
    /// Returns an error if the fixed fixture leaves the inode-id domain.
    fn inode(value: u32) -> Result<InodeId> {
        InodeId::try_from(value)
    }

    /// Builds a one-leaf root block using only production format constructors.
    /// # Errors
    ///
    /// Returns an error when the fixed root fields cannot be represented.
    fn root_block(checksum: DirectoryChecksum) -> Result<Vec<u8>> {
        let mut routes = Vec::new();
        routes.try_push(DxEntry::new(0, 1)?)?;
        let index = DxIndex::root(1_024, checksum, routes)?;
        create_htree_root(
            1_024,
            inode(11)?,
            inode(2)?,
            DirectoryIndexHash::Computed(DirectoryHashScheme::from_metadata(
                DirectoryHashSeed::from_words([0; 4]),
                DirectoryHashVersion::HalfMd4,
                DirectoryHashSignedness::Signed,
            )),
            &index,
            checksum,
        )
    }

    /// Asserts successful fixture construction or field decoding before returning `Some`.
    /// # Panics
    ///
    /// Panics on `Err`; callers cannot silently skip a check by treating it as `None`.
    fn test_value<T>(result: Result<T>) -> Option<T> {
        assert!(result.is_ok());
        result.ok()
    }

    #[test]
    fn htree_root_rejects_reserved_depth_capacity_and_special_entry_corruption() {
        let seed = DirectoryHashSeed::from_words([1, 2, 3, 4]);
        let Some(root) = test_value(root_block(DirectoryChecksum::None)) else {
            return;
        };
        let Some(directory_inode) = test_value(inode(11)) else {
            return;
        };
        assert!(
            HtreeRoot::parse(
                &root,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard
            )
            .is_ok()
        );

        let mut excessive_depth = root.clone();
        let depth_offset = DX_ROOT_INFO_OFFSET.checked_add(6);
        assert!(depth_offset.is_some());
        let Some(depth_offset) = depth_offset else {
            return;
        };
        let depth = excessive_depth.get_mut(depth_offset);
        assert!(depth.is_some());
        let Some(depth) = depth else {
            return;
        };
        *depth = 1;
        assert_eq!(
            HtreeRoot::parse(
                &excessive_depth,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::InvalidDirectoryEntry)
        );

        let mut reserved = root.clone();
        let reserved_offset = DX_ROOT_INFO_OFFSET.checked_add(7);
        assert!(reserved_offset.is_some());
        let Some(reserved_offset) = reserved_offset else {
            return;
        };
        let reserved_byte = reserved.get_mut(reserved_offset);
        assert!(reserved_byte.is_some());
        let Some(reserved_byte) = reserved_byte else {
            return;
        };
        *reserved_byte = 1;
        assert_eq!(
            HtreeRoot::parse(
                &reserved,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                1,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::InvalidDirectoryEntry)
        );

        let mut noncanonical_limit = root.clone();
        let Some(limit) = test_value(le_u16(
            &noncanonical_limit,
            disk_offset(DX_ROOT_COUNT_OFFSET),
        )) else {
            return;
        };
        let reduced_limit = limit.checked_sub(1);
        assert!(reduced_limit.is_some());
        let Some(reduced_limit) = reduced_limit else {
            return;
        };
        let write_limit = put_le_u16(
            &mut noncanonical_limit,
            disk_offset(DX_ROOT_COUNT_OFFSET),
            reduced_limit,
        );
        assert!(write_limit.is_ok());
        if write_limit.is_err() {
            return;
        }
        assert_eq!(
            HtreeRoot::parse(
                &noncanonical_limit,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::InvalidDirectoryEntry)
        );

        let mut wrong_self = root;
        let Some(wrong_inode) = test_value(inode(12)) else {
            return;
        };
        let write_inode = put_le_u32(&mut wrong_self, disk_offset(0), wrong_inode.as_u32());
        assert!(write_inode.is_ok());
        if write_inode.is_err() {
            return;
        }
        assert_eq!(
            HtreeRoot::parse(
                &wrong_self,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                DirectoryChecksum::None,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::InvalidDirectoryEntry)
        );
    }

    #[test]
    fn htree_root_checksum_rejects_routing_corruption() {
        let Some(directory_inode) = test_value(inode(11)) else {
            return;
        };
        let checksum = DirectoryChecksum::metadata_csum(
            ChecksumSeed::from_u32(0x1234_5678),
            directory_inode,
            9,
        );
        let Some(mut root) = test_value(root_block(checksum)) else {
            return;
        };
        let seed = DirectoryHashSeed::from_words([0; 4]);
        assert!(
            HtreeRoot::parse(
                &root,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                checksum,
                DirectoryEntryEncoding::Standard
            )
            .is_ok()
        );
        let route_offset = DX_ROOT_COUNT_OFFSET.checked_add(4);
        assert!(route_offset.is_some());
        let Some(route_offset) = route_offset else {
            return;
        };
        let route_byte = root.get_mut(route_offset);
        assert!(route_byte.is_some());
        let Some(route_byte) = route_byte else {
            return;
        };
        *route_byte ^= 0x40;
        assert_eq!(
            HtreeRoot::parse(
                &root,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                checksum,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::ChecksumMismatch)
        );
    }

    #[test]
    fn htree_tail_reserved_word_is_unused_but_checksum_covered() {
        let Some(directory_inode) = test_value(inode(11)) else {
            return;
        };
        let checksum = DirectoryChecksum::metadata_csum(
            ChecksumSeed::from_u32(0x1234_5678),
            directory_inode,
            9,
        );
        assert!(matches!(checksum, DirectoryChecksum::Crc32c { .. }));
        let DirectoryChecksum::Crc32c { inode_seed } = checksum else {
            return;
        };
        let Some(mut root) = test_value(root_block(checksum)) else {
            return;
        };
        let seed = DirectoryHashSeed::from_words([0; 4]);
        let Some(limit) =
            test_value(le_u16(&root, disk_offset(DX_ROOT_COUNT_OFFSET)).map(usize::from))
        else {
            return;
        };
        let Some(count_offset) = test_value(disk_offset(DX_ROOT_COUNT_OFFSET).checked_add_bytes(2))
        else {
            return;
        };
        let Some(count) = test_value(le_u16(&root, count_offset).map(usize::from)) else {
            return;
        };
        let Some((tail_offset, checksum_offset)) =
            test_value(dx_tail_offsets(root.len(), DX_ROOT_COUNT_OFFSET, limit))
        else {
            return;
        };
        assert!(put_le_u32(&mut root, disk_offset(tail_offset), 0xde00_000c).is_ok());
        assert!(put_le_u32(&mut root, disk_offset(checksum_offset), 0).is_ok());
        let Some(expected) = test_value(dx_tail_checksum(
            inode_seed,
            &root,
            DX_ROOT_COUNT_OFFSET,
            count,
            tail_offset,
            checksum_offset,
        )) else {
            return;
        };
        assert!(put_le_u32(&mut root, disk_offset(checksum_offset), expected).is_ok());
        assert!(
            HtreeRoot::parse(
                &root,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                checksum,
                DirectoryEntryEncoding::Standard
            )
            .is_ok()
        );

        let Some(reserved) = root.get_mut(tail_offset) else {
            return;
        };
        *reserved ^= 1;
        assert_eq!(
            HtreeRoot::parse(
                &root,
                directory_inode,
                seed,
                DirectoryHashSignedness::Signed,
                0,
                checksum,
                DirectoryEntryEncoding::Standard
            ),
            Err(Error::ChecksumMismatch)
        );
    }

    #[test]
    fn index_insert_splits_at_entry_median_and_rejects_disordered_routes() {
        let Some(first) = test_value(DxEntry::new(0, 1)) else {
            return;
        };
        let Some(second) = test_value(DxEntry::new(20, 2)) else {
            return;
        };
        let mut index = DxIndex {
            entries: vec![first, second],
            limit: 2,
        };
        let Some(route) = test_value(DxEntry::new(10, 3)) else {
            return;
        };
        let Some(split_result) = test_value(index.insert_after(0, route)) else {
            return;
        };
        assert!(split_result.is_some());
        let Some(split) = split_result else {
            return;
        };
        assert_eq!(index.len(), 1);
        assert_eq!(split.boundary(), 10);
        let right = split.into_right();
        assert_eq!(right.len(), 2);
        assert_eq!(right.entry(0).map(DxEntry::hash), Some(0));
        assert_eq!(right.entry(1).map(DxEntry::hash), Some(20));

        let Some(first) = test_value(DxEntry::new(0, 1)) else {
            return;
        };
        let Some(second) = test_value(DxEntry::new(20, 2)) else {
            return;
        };
        let mut ordered = DxIndex {
            entries: vec![first, second],
            limit: 3,
        };
        let Some(disordered) = test_value(DxEntry::new(30, 3)) else {
            return;
        };
        assert_eq!(
            ordered.insert_after(0, disordered),
            Err(Error::InvalidDirectoryEntry)
        );
    }

    #[test]
    fn index_split_preserves_a_continued_boundary_and_sibling_order() -> Result<()> {
        let mut index = DxIndex::from_routes(
            5,
            vec![
                DxEntry::new(0, 1)?,
                DxEntry::new(20, 3)?,
                DxEntry::new(21, 4)?,
                DxEntry::new(21, 5)?,
                DxEntry::new(30, 6)?,
            ],
        )?;
        let split = index
            .insert_after(0, DxEntry::new(10, 2)?)?
            .ok_or(Error::InvalidDirectoryEntry)?;
        assert_eq!(split.boundary(), 21);
        assert_eq!(
            index.entries,
            [
                DxEntry::new(0, 1)?,
                DxEntry::new(10, 2)?,
                DxEntry::new(20, 3)?
            ]
        );
        let right = split.into_right();
        assert_eq!(right.limit, index.limit);
        assert_eq!(
            right.entries,
            [
                DxEntry::new(0, 4)?,
                DxEntry::new(21, 5)?,
                DxEntry::new(30, 6)?
            ]
        );
        Ok(())
    }

    #[test]
    fn index_first_route_inherits_the_effective_parent_boundary() {
        let Some(parent_first) = test_value(DxEntry::new(0, 10)) else {
            return;
        };
        let Some(parent_second) = test_value(DxEntry::new(0x1234_5679, 20)) else {
            return;
        };
        let Some(parent) = test_value(DxIndex::from_routes(3, vec![parent_first, parent_second]))
        else {
            return;
        };
        let Some(parent_boundary) = test_value(parent.route_boundary(1, 0)) else {
            return;
        };
        assert_eq!(parent_boundary, 0x1234_5679);

        let Some(child_first) = test_value(DxEntry::new(0, 30)) else {
            return;
        };
        let Some(child) = test_value(DxIndex::from_routes(2, vec![child_first])) else {
            return;
        };
        assert_eq!(
            child.route_boundary(0, parent_boundary),
            Ok(parent_boundary)
        );
    }

    #[test]
    fn leaf_hash_range_admits_upper_equality_only_for_continuations() {
        let hash = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([1, 2, 3, 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        );
        let Some(first_inode) = test_value(inode(12)) else {
            return;
        };
        let Some(first_name) = test_value(Ext4Name::new(b"alpha")) else {
            return;
        };
        let Some(first) = test_value(DirectoryEntry::new(
            first_inode,
            &first_name,
            DirectoryEntryKind::File,
        )) else {
            return;
        };
        let Some(second_inode) = test_value(inode(13)) else {
            return;
        };
        let Some(second_name) = test_value(Ext4Name::new(b"omega")) else {
            return;
        };
        let Some(second) = test_value(DirectoryEntry::new(
            second_inode,
            &second_name,
            DirectoryEntryKind::File,
        )) else {
            return;
        };
        let (lower_entry, upper_entry) =
            if hash.hash(first.name().bytes()).major < hash.hash(second.name().bytes()).major {
                (first, second)
            } else {
                (second, first)
            };
        let upper = hash.hash(upper_entry.name().bytes()).major;

        let Some(exclusive_first) = test_value(DxEntry::new(0, 1)) else {
            return;
        };
        let Some(exclusive_upper) = test_value(DxEntry::new(upper, 2)) else {
            return;
        };
        let Some(exclusive) = test_value(DxIndex::from_routes(
            3,
            vec![exclusive_first, exclusive_upper],
        )) else {
            return;
        };
        let Some(range) = test_value(HtreeHashRange::root().descend(&exclusive, 0)) else {
            return;
        };
        let Some(lower_clone) = test_value(lower_entry.try_clone()) else {
            return;
        };
        assert!(
            range
                .validate_leaf(
                    &[lower_clone],
                    DirectoryIndexHash::Computed(hash),
                    super::super::name::NameSemantics::Bytewise
                )
                .is_ok()
        );
        let Some(upper_clone) = test_value(upper_entry.try_clone()) else {
            return;
        };
        assert_eq!(
            range.validate_leaf(
                &[upper_clone],
                DirectoryIndexHash::Computed(hash),
                super::super::name::NameSemantics::Bytewise
            ),
            Err(Error::InvalidDirectoryEntry)
        );

        let Some(continued_first) = test_value(DxEntry::new(0, 1)) else {
            return;
        };
        let Some(continued_upper) = test_value(DxEntry::new(upper | 1, 2)) else {
            return;
        };
        let Some(continued) = test_value(DxIndex::from_routes(
            3,
            vec![continued_first, continued_upper],
        )) else {
            return;
        };
        assert!(
            HtreeHashRange::root()
                .descend(&continued, 0)
                .and_then(|range| range.validate_leaf(
                    &[upper_entry],
                    DirectoryIndexHash::Computed(hash),
                    super::super::name::NameSemantics::Bytewise
                ))
                .is_ok()
        );
    }
}
