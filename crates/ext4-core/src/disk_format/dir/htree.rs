//! Routing entries, split boundaries and checksums for indexed directories.
//! The root owns dot entries while leaf records retain the ordinary dirent format.

use super::*;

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
/// HTree block pointers reserve their upper four bits.
const DX_BLOCK_MASK: u32 = 0x0fff_ffff;

impl DirectoryChecksum {
    /// Returns the bytes reserved for an HTree dx tail.
    #[must_use]
    fn dx_tail_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32c { .. } => DX_TAIL_BYTES,
        }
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
    let mut checksum = crc32c(
        inode_seed,
        bytes.get(..table_end).ok_or(Error::InvalidDirectoryEntry)?,
    );
    checksum = crc32c(
        checksum,
        bytes
            .get(tail_offset..checksum_offset)
            .ok_or(Error::InvalidDirectoryEntry)?,
    );
    Ok(crc32c(checksum, &0_u32.to_le_bytes()))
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
        names: crate::disk_format::name::NameSemantics,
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

    /// Copies the routes of a split root into an interior-node table. The two table kinds have
    /// different capacities, and serialization accepts only the capacity of its own block.
    /// # Errors
    ///
    /// Returns an error when the block geometry is invalid or allocation fails.
    pub(crate) fn to_node(&self, block_size: usize, checksum: DirectoryChecksum) -> Result<Self> {
        Self::from_routes(
            dx_capacity(block_size, DX_NODE_COUNT_OFFSET, checksum)?,
            memory::copied_slice(&self.entries)?,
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
        names: crate::disk_format::name::NameSemantics,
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
    fn borrowed_indexed_leaf_validation_preserves_the_image_on_no_fit() -> Result<()> {
        use crate::disk_format::name::NameSemantics;

        let checksum = DirectoryChecksum::metadata_csum(
            ChecksumSeed::from_u32(7),
            InodeId::try_from(2_u32)?,
            0,
        );
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([1, 2, 3, 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Signed,
        );
        let existing = DirectoryEntry::new(
            InodeId::try_from(12_u32)?,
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
            InodeId::try_from(13_u32)?,
            &Ext4Name::new(&[b'y'; 52])?,
            DirectoryEntryKind::File,
        )?;
        assert!(!leaf.insert(&no_fit)?);
        assert_eq!(leaf.bytes(), original.as_slice());
        assert_eq!(leaf.entries()?.as_slice(), core::slice::from_ref(&existing));

        let fitting = DirectoryEntry::new(
            InodeId::try_from(14_u32)?,
            &Ext4Name::new(b"fits")?,
            DirectoryEntryKind::File,
        )?;
        assert!(leaf.insert(&fitting)?);
        leaf.validate_bytewise_htree_leaf(scheme, range)?;
        assert_eq!(leaf.entries()?, [existing, fitting]);
        Ok(())
    }

    #[test]
    fn interior_route_capacity_supports_full_64k_blocks() -> Result<()> {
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
        Ok(())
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
            InodeId::try_from(11_u32)?,
            InodeId::try_from(2_u32)?,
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
        let Some(directory_inode) = test_value(InodeId::try_from(11_u32)) else {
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
        let Some(wrong_inode) = test_value(InodeId::try_from(12_u32)) else {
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
        let Some(directory_inode) = test_value(InodeId::try_from(11_u32)) else {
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
        let Some(directory_inode) = test_value(InodeId::try_from(11_u32)) else {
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
        let Some(first_inode) = test_value(InodeId::try_from(12_u32)) else {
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
        let Some(second_inode) = test_value(InodeId::try_from(13_u32)) else {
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
                    crate::disk_format::name::NameSemantics::Bytewise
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
                crate::disk_format::name::NameSemantics::Bytewise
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
                    crate::disk_format::name::NameSemantics::Bytewise
                ))
                .is_ok()
        );
    }
}
