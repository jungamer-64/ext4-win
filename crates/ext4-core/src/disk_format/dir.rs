//! Directory entry parsing and directory layout validation.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use crate::disk::endian::{DiskOffset, le_u16, le_u32, put_le_u16, put_le_u32};
use crate::disk_format::directory_hash::{DirectoryHash, DirectoryHashScheme};
use crate::disk_format::inode::InodeId;
use crate::disk_format::name::{Ext4Name, NameSemantics};
use crate::disk_format::superblock::{
    ChecksumSeed, DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion,
};
use crate::error::{Error, Result};
use crate::memory::{self, FallibleVec};
use ext4_checksum::crc32c;

mod htree;
pub(crate) use htree::{
    DirectoryIndexHash, DxEntry, DxIndex, DxIndexSplit, HtreeHashRange, HtreeRoot,
    create_htree_root, replace_htree_parent, write_htree_node, write_htree_root_index,
};

/// Bytes occupied by the fixed header of an ext4 directory record.
const DIRENT_HEADER_SIZE: usize = 8;
/// Directory records are padded to four-byte boundaries on disk.
const DIRENT_ALIGNMENT: usize = 4;
/// Bytes occupied by a directory leaf checksum tail.
const DIRENT_TAIL_BYTES: usize = 12;
/// File-type marker used by ext4 directory checksum tails.
const DIRENT_TAIL_FILE_TYPE: u8 = 0xde;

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

    /// Visits live IDs in the two inline regions without owning their names or implicit dots.
    /// # Errors
    /// Reports framing and explicit-dot errors from each complete region before any visitor call.
    /// Once both regions pass, returns the first visitor error.
    pub(crate) fn visit_inline_child_ids(
        regions: [&[u8]; 2],
        mut visit: impl FnMut(InodeId) -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        for region in regions {
            let mut offset = 0_usize;
            let mut explicit_dot = false;
            while offset < region.len() {
                let record = decode_record_at(region, offset, DirectoryEntryEncoding::Standard)?;
                explicit_dot |= record
                    .entry
                    .is_some_and(|entry| matches!(entry.name(), b"." | b".."));
                offset = offset
                    .checked_add(record.length)
                    .ok_or(Error::ArithmeticOverflow)?;
            }
            // The owned path completes framing for this region before rejecting its dots.
            if explicit_dot {
                return Err(Error::InvalidDirectoryEntry);
            }
        }

        // The same immutable regions were fully checked, including each live name's u8 length.
        for region in regions {
            let mut offset = 0_usize;
            while offset < region.len() {
                let record = decode_record_at(region, offset, DirectoryEntryEncoding::Standard)?;
                if let Some(entry) = record.entry
                    && visit(entry.inode)?.is_break()
                {
                    return Ok(ControlFlow::Break(()));
                }
                offset = offset
                    .checked_add(record.length)
                    .ok_or(Error::ArithmeticOverflow)?;
            }
        }
        Ok(ControlFlow::Continue(()))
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
        let mut seed = crc32c(checksum_seed.as_u32(), &inode_id.as_u32().to_le_bytes());
        seed = crc32c(seed, &generation.to_le_bytes());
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
            crc32c(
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
        let expected = crc32c(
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
        Self::records_from_image(&self.bytes, self.checksum, self.encoding, start)
    }

    /// Applies the same leaf validation and resume coordinate to an immutable image.
    /// # Errors
    /// Returns checksum, record, offset or allocation failures from the full leaf walk.
    pub(crate) fn records_from_image(
        bytes: &[u8],
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
        start: u32,
    ) -> Result<Vec<DirectoryRecord>> {
        checksum.verify_dirent_tail(bytes)?;
        let bytes = bytes
            .get(..checksum.dirent_live_limit(bytes.len())?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let mut records = Vec::new();
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, encoding)?;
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

    /// Owns the first exact name after validating the complete staged linear leaf.
    /// # Errors
    /// Returns the original copy-before-validation failure, or a selected-name allocation failure.
    pub(crate) fn probe_name_in_staged_image(
        bytes: &[u8],
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
        name: &Ext4Name,
    ) -> Result<Option<DirectoryEntry>> {
        let selected = Self::find_name_view_in(bytes, checksum, encoding, name);
        if selected.is_err() {
            // The former owned-leaf path could fail to allocate before reporting this error.
            drop(memory::copied_slice(bytes)?);
        }
        selected?.map(DirectoryEntryView::to_owned).transpose()
    }

    /// Owns the matching entry and leaf only after a staged image has completed a bytewise probe.
    /// The caller has already checked that the image covers exactly one mapped directory block.
    /// # Errors
    /// Returns the original image copy error before any checksum or record decoding error.
    /// Owning a selected name can also fail.
    pub(crate) fn find_name_in_staged_image(
        bytes: &[u8],
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
        name: &Ext4Name,
    ) -> Result<Option<(Self, DirectoryEntry)>> {
        let selected = Self::find_name_view_in(bytes, checksum, encoding, name);
        if matches!(selected, Ok(None)) {
            return Ok(None);
        }
        // A hit still owns its edit image. On a parse error preserve the old copy's
        // allocation-error precedence rather than returning the speculative result.
        let block = Self::new(memory::copied_slice(bytes)?, checksum, encoding);
        selected?
            .map(|entry| entry.to_owned().map(|entry| (block, entry)))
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

    /// Proves an ordinary folded insertion fits before validating the routed hashes without
    /// owning leaf names. A missing slot or duplicate leaves the original path authoritative.
    /// # Errors
    /// Returns invalid entry framing, checksum, normalization or route failures.
    pub(crate) fn validate_fitting_folded_htree_leaf(
        &self,
        entry: &DirectoryEntry,
        scheme: DirectoryHashScheme,
        range: HtreeHashRange,
        names: NameSemantics,
    ) -> Result<bool> {
        if self.encoding != DirectoryEntryEncoding::Standard
            || !matches!(names, NameSemantics::Folded(_))
        {
            return Ok(false);
        }
        if !self.can_insert(entry)? {
            return Ok(false);
        }
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        self.validate_computed_htree_hashes(bytes, range, |raw| {
            Ok(names.hash_name_bytes(raw, scheme)?.major)
        })?;
        Ok(true)
    }

    /// Tests space in the current leaf without releasing any name or changing its routing.
    /// # Errors
    /// Returns a checksum, record framing or entry encoding failure.
    pub(crate) fn can_insert(&self, entry: &DirectoryEntry) -> Result<bool> {
        self.verify_leaf_checksum()?;
        let bytes = self
            .bytes
            .get(..self.live_limit()?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        entry.require_encoding(self.encoding)?;
        let needed = entry.encoded_len()?;
        let mut fits = false;
        let mut duplicate = false;
        self.visit_leaf_records(bytes, |record| {
            let used = if let Some(live) = record.entry {
                duplicate |= live.name() == entry.name().bytes();
                self.encoding.record_len(live.name())?
            } else {
                0
            };
            fits |= record
                .length
                .checked_sub(used)
                .ok_or(Error::InvalidDirectoryEntry)?
                >= needed;
            Ok(())
        })?;
        Ok(fits && !duplicate)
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
        self.validate_computed_htree_hashes(bytes, range()?, |raw| Ok(scheme.hash(raw).major))
    }

    /// Checks non-dot, unhashed records in physical order after complete leaf authentication.
    /// # Errors
    /// Returns the first invalid record, name, hash or routed interval failure.
    fn validate_computed_htree_hashes(
        &self,
        bytes: &[u8],
        range: HtreeHashRange,
        mut hash: impl FnMut(&[u8]) -> Result<u32>,
    ) -> Result<()> {
        self.visit_leaf_entries(bytes, |entry| {
            let DirectoryEntryNameView::Unhashed(raw) = entry.name else {
                return Err(Error::InvalidDirectoryEntry);
            };
            if matches!(raw, b"." | b"..") {
                return Err(Error::InvalidDirectoryEntry);
            }
            range.validate_hash(hash(raw)?)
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
        self.visit_leaf_records(bytes, |record| {
            if let Some(entry) = record.entry {
                visit(entry)?;
            }
            Ok(())
        })
    }

    /// Traverses all checked live and free records in physical order.
    /// # Errors
    /// Propagates framing, traversal arithmetic or visitor failures.
    fn visit_leaf_records(
        &self,
        bytes: &[u8],
        mut visit: impl FnMut(DirectoryRecordView<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, self.encoding)?;
            visit(record)?;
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
        Self::find_name_view_in(&self.bytes, self.checksum, self.encoding, name)
    }

    /// Searches resident bytes without owning the block. A validation failure defers to the
    /// copying path so its allocation-before-validation error order stays unchanged.
    /// A successful walk owns only the selected entry; that name allocation can still fail.
    pub(crate) fn find_name_in_resident_image(
        bytes: &[u8],
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
        name: &Ext4Name,
    ) -> Option<Result<Option<DirectoryEntry>>> {
        let selected = Self::find_name_view_in(bytes, checksum, encoding, name).ok()?;
        Some(selected.map(DirectoryEntryView::to_owned).transpose())
    }

    /// Applies the same full leaf checksum and physical record walk to owned and borrowed bytes.
    /// # Errors
    /// Returns the first checksum, framing, or record decoding failure.
    fn find_name_view_in<'bytes>(
        bytes: &'bytes [u8],
        checksum: DirectoryChecksum,
        encoding: DirectoryEntryEncoding,
        name: &Ext4Name,
    ) -> Result<Option<DirectoryEntryView<'bytes>>> {
        checksum.verify_dirent_tail(bytes)?;
        let bytes = bytes
            .get(..checksum.dirent_live_limit(bytes.len())?)
            .ok_or(Error::InvalidDirectoryEntry)?;
        let mut offset = 0_usize;
        let mut found = None;
        while offset < bytes.len() {
            let record = decode_record_at(bytes, offset, encoding)?;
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
                let resident_match = DirectoryBlock::find_name_in_resident_image(
                    block.bytes(),
                    checksum,
                    DirectoryEntryEncoding::Standard,
                    &name,
                )
                .ok_or(Error::InvalidDirectoryEntry)??;
                assert_eq!(resident_match.as_ref(), expected);
                let staged_match = DirectoryBlock::find_name_in_staged_image(
                    block.bytes(),
                    checksum,
                    DirectoryEntryEncoding::Standard,
                    &name,
                )?;
                assert_eq!(staged_match.as_ref().map(|(_, entry)| entry), expected);
                assert_eq!(
                    DirectoryBlock::probe_name_in_staged_image(
                        block.bytes(),
                        checksum,
                        DirectoryEntryEncoding::Standard,
                        &name,
                    )?
                    .as_ref(),
                    expected,
                );
                if let Some((owned, _)) = staged_match {
                    assert_eq!(owned, block);
                    assert_ne!(owned.bytes().as_ptr(), block.bytes().as_ptr());
                }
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
    fn folded_htree_fit_uses_owned_names_route_and_preserves_split_and_duplicate_paths()
    -> Result<()> {
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([1, 2, 3, 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        );
        let checksum = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        let encoding = DirectoryEntryEncoding::Standard;
        let entries = [
            DirectoryEntry::new(
                inode(12)?,
                &Ext4Name::new("Stra\u{00df}e".as_bytes())?,
                DirectoryEntryKind::File,
            )?,
            DirectoryEntry::new(
                inode(13)?,
                &Ext4Name::new("\u{00c9}clair".as_bytes())?,
                DirectoryEntryKind::File,
            )?,
        ];
        let candidate = DirectoryEntry::new(
            inode(14)?,
            &Ext4Name::new(b"ALPHA")?,
            DirectoryEntryKind::File,
        )?;
        let range = HtreeHashRange::root();
        for flags in [0, 1] {
            let names = NameSemantics::from_encoding(1, flags)?;
            let mut leaf = DirectoryBlock::from_entries(1024, checksum, &entries, encoding)?;
            range.validate_leaf(
                &leaf.entries()?,
                DirectoryIndexHash::Computed(scheme),
                names,
            )?;
            assert!(leaf.validate_fitting_folded_htree_leaf(&candidate, scheme, range, names)?);
            assert!(leaf.insert(&candidate)?);
            assert!(!leaf.validate_fitting_folded_htree_leaf(&candidate, scheme, range, names)?);
            range.validate_leaf(
                &leaf.entries()?,
                DirectoryIndexHash::Computed(scheme),
                names,
            )?;
            assert_eq!(leaf.find_name(candidate.name())?.as_ref(), Some(&candidate));

            let long = |id, byte| {
                DirectoryEntry::new(
                    inode(id)?,
                    &Ext4Name::new(&[byte; 255])?,
                    DirectoryEntryKind::File,
                )
            };
            let crowded = [long(20, b'a')?, long(21, b'b')?, long(22, b'c')?];
            let mut leaf = DirectoryBlock::from_entries(1024, checksum, &crowded, encoding)?;
            let extra = long(23, b'd')?;
            assert!(!leaf.validate_fitting_folded_htree_leaf(&extra, scheme, range, names)?);
            assert!(!leaf.insert(&extra)?);
            assert_eq!(leaf.entries()?, crowded);
        }
        Ok(())
    }

    #[test]
    fn resident_bytewise_lookup_defers_incomplete_images_even_after_an_early_match() -> Result<()> {
        let encoding = DirectoryEntryEncoding::Standard;
        let checksummed = DirectoryChecksum::metadata_csum(ChecksumSeed::from_u32(7), inode(2)?, 0);
        let name = Ext4Name::new(b"head")?;
        let entry = DirectoryEntry::new(inode(12)?, &name, DirectoryEntryKind::File)?;
        let tail = DirectoryEntry::new(
            inode(13)?,
            &Ext4Name::new(b"tail")?,
            DirectoryEntryKind::File,
        )?;
        for checksum in [DirectoryChecksum::None, checksummed] {
            let mut block = DirectoryBlock::empty(1024, checksum, encoding)?;
            block.initialize_free_space()?;
            assert!(block.insert(&entry)?);
            assert!(block.insert(&tail)?);
            assert_eq!(block.find_name(&name)?.as_ref(), Some(&entry));
            let shortened = block
                .bytes()
                .get(..1020)
                .ok_or(Error::InvalidDirectoryEntry)?;
            let owned = DirectoryBlock::new(memory::copied_slice(shortened)?, checksum, encoding);
            assert!(owned.find_name(&name).is_err());
            assert!(
                DirectoryBlock::find_name_in_resident_image(shortened, checksum, encoding, &name)
                    .is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn inline_child_visits_keep_live_ids_in_region_order() -> Result<()> {
        let entry = |id, name: &[u8]| {
            DirectoryEntry::new(inode(id)?, &Ext4Name::new(name)?, DirectoryEntryKind::File)
        };
        let mut first = [0; 56];
        write_entry(&mut first, 0, 12, &entry(12, b"head")?)?;
        put_le_u16(&mut first, disk_offset(16), 12)?;
        write_entry(&mut first, 24, 32, &entry(14, b"next")?)?;
        let mut second = [0; 32];
        write_entry(&mut second, 0, 16, &entry(12, b"alias")?)?;
        write_entry(&mut second, 16, 16, &entry(15, b"tail")?)?;

        let mut seen = Vec::new();
        assert_eq!(
            DirectoryEntry::visit_inline_child_ids([&first, &second], |id| {
                seen.try_push(id)?;
                Ok(ControlFlow::Continue(()))
            })?,
            ControlFlow::Continue(())
        );
        assert_eq!(seen, [inode(12)?, inode(14)?, inode(12)?, inode(15)?]);

        seen.clear();
        assert_eq!(
            DirectoryEntry::visit_inline_child_ids([&first, &[]], |id| {
                seen.try_push(id)?;
                Ok(ControlFlow::Break(()))
            })?,
            ControlFlow::Break(())
        );
        assert_eq!(seen, [inode(12)?]);

        seen.clear();
        assert_eq!(
            DirectoryEntry::visit_inline_child_ids([&first, &second], |id| {
                seen.try_push(id)?;
                Err(Error::NoSpace)
            }),
            Err(Error::NoSpace)
        );
        assert_eq!(seen, [inode(12)?]);

        let mut empty = [0; 56];
        put_le_u16(&mut empty, disk_offset(4), 56)?;
        assert_eq!(
            DirectoryEntry::visit_inline_child_ids([&empty, &[]], |_| Err(Error::NoSpace))?,
            ControlFlow::Continue(())
        );
        Ok(())
    }

    #[test]
    fn inline_child_visits_preserve_region_validation_before_callbacks() -> Result<()> {
        use super::super::inode::InodeInlineData;

        let file = DirectoryEntry::new(
            inode(12)?,
            &Ext4Name::new(b"file")?,
            DirectoryEntryKind::File,
        )?;
        let dot = DirectoryEntry::new(
            inode(11)?,
            &Ext4Name::new(b".")?,
            DirectoryEntryKind::Directory,
        )?;
        let mut first = [0; 56];
        write_entry(&mut first, 0, 12, &file)?;
        write_entry(&mut first, 12, 44, &file)?;
        let mut first_with_dot = first;
        write_entry(&mut first_with_dot, 0, 12, &dot)?;
        let mut first_with_late_error = first_with_dot;
        *first_with_late_error
            .get_mut(18)
            .ok_or(Error::InvalidDirectoryEntry)? = 0;
        let mut second_with_dot = [0; 24];
        write_entry(&mut second_with_dot, 0, 24, &dot)?;
        let mut second_with_error = [0; 24];
        write_entry(&mut second_with_error, 0, 24, &file)?;
        *second_with_error
            .get_mut(6)
            .ok_or(Error::InvalidDirectoryEntry)? = 0;

        for (first, second, error) in [
            (first, second_with_dot, Error::InvalidDirectoryEntry),
            (first, second_with_error, Error::InvalidName),
            (
                first_with_dot,
                second_with_error,
                Error::InvalidDirectoryEntry,
            ),
            (first_with_late_error, second_with_dot, Error::InvalidName),
        ] {
            let data = InodeInlineData::Directory {
                parent: inode(2)?,
                first,
                second: memory::copied_slice(&second)?,
            };
            assert_eq!(data.directory_entries(inode(11)?), Err(error));
            assert_eq!(
                DirectoryEntry::visit_inline_child_ids([&first, &second], |_| Err(Error::NoSpace)),
                Err(error)
            );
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
}
