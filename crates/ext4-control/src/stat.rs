//! Linux stat fields of an opened inode, readable without permission to read its contents.
use crate::{Error, field};

/// Query on an opened path handle. Like Linux `stat`, it needs no read permission on the inode.
pub const QUERY_POSIX_STAT_FSCTL: u32 = 0x0009_2454;
/// Eleven little-endian 64-bit words.
pub const POSIX_STAT_BYTES: usize = 88;
/// The largest ext4 block is 64 KiB and must also hold the target's terminator.
pub const MAX_LINK_TARGET_BYTES: usize = 65_535;

/// The original empty-input query retains its exact 88-byte output layout. A link query
/// returns only the native ext4 target bytes, without Windows path or Unicode conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatQuery {
    /// Numeric fields for the selected handle.
    Fields,
    /// Raw readlink payload, valid only for a handle opened on a native ext4 symlink.
    LinkTarget,
}

impl StatQuery {
    /// Exact input for the buffered control.
    pub const fn input(self) -> &'static [u8] {
        match self {
            Self::Fields => &[],
            Self::LinkTarget => &[1],
        }
    }

    /// # Errors
    /// Rejects unknown selectors and trailing data.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        match input {
            [] => Ok(Self::Fields),
            [1] => Ok(Self::LinkTarget),
            _ => Err(Error::MalformedEncoding),
        }
    }
}

/// Identity, permissions, sizes and times from one committed epoch. Times are whole Unix seconds.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PosixStat {
    /// Inode number without the Windows allocation generation.
    pub inode: u32,
    /// File type, special bits and rwx bits.
    pub mode: u16,
    /// Numeric owner before SID projection.
    pub uid: u32,
    /// Numeric group before SID projection.
    pub gid: u32,
    /// Link count stored in the inode.
    pub links: u16,
    /// Logical size in bytes, including the directory and symbolic link payload.
    pub size: u64,
    /// Charged allocation in bytes.
    pub allocation: u64,
    /// Last access.
    pub accessed: i64,
    /// Last content modification.
    pub modified: i64,
    /// Last metadata change.
    pub changed: i64,
    /// Creation time, or zero if the inode carries no birth time.
    pub created: i64,
}

impl PosixStat {
    /// Serializes the fields in declaration order.
    pub fn encode(self) -> [u8; POSIX_STAT_BYTES] {
        let mut bytes = [0; POSIX_STAT_BYTES];
        let words = [
            u64::from(self.inode).to_le_bytes(),
            u64::from(self.mode).to_le_bytes(),
            u64::from(self.uid).to_le_bytes(),
            u64::from(self.gid).to_le_bytes(),
            u64::from(self.links).to_le_bytes(),
            self.size.to_le_bytes(),
            self.allocation.to_le_bytes(),
            self.accessed.to_le_bytes(),
            self.modified.to_le_bytes(),
            self.changed.to_le_bytes(),
            self.created.to_le_bytes(),
        ];
        for (out, byte) in bytes.iter_mut().zip(words.into_iter().flatten()) {
            *out = byte;
        }
        bytes
    }

    /// # Errors
    /// Rejects another record length and identities or modes outside their Linux widths.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != POSIX_STAT_BYTES {
            return Err(Error::MalformedEncoding);
        }
        let unsigned = |offset| field(bytes, offset).map(u64::from_le_bytes);
        let signed = |offset| field(bytes, offset).map(i64::from_le_bytes);
        let id = |offset| u32::try_from(unsigned(offset)?).map_err(|_| Error::MalformedEncoding);
        let half = |offset| u16::try_from(unsigned(offset)?).map_err(|_| Error::MalformedEncoding);
        Ok(Self {
            inode: id(0)?,
            mode: half(8)?,
            uid: id(16)?,
            gid: id(24)?,
            links: half(32)?,
            size: unsigned(40)?,
            allocation: unsigned(48)?,
            accessed: signed(56)?,
            modified: signed(64)?,
            changed: signed(72)?,
            created: signed(80)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Fails if a field moves, loses its sign or accepts bits outside its width.
    #[test]
    fn stat_wire_contract() {
        for query in [StatQuery::Fields, StatQuery::LinkTarget] {
            assert_eq!(StatQuery::decode(query.input()), Ok(query));
        }
        assert!(StatQuery::decode(&[0]).is_err());
        assert!(StatQuery::decode(&[1, 0]).is_err());
        let stat = PosixStat {
            inode: 12,
            mode: 0o100_000,
            uid: 1000,
            gid: 0xffff_fffe,
            links: 2,
            size: 0x1_0000_0000,
            allocation: 4096,
            accessed: -1,
            modified: 1,
            changed: 2,
            created: 3,
        };
        let bytes = stat.encode();
        assert_eq!(bytes.get(..8), Some([12, 0, 0, 0, 0, 0, 0, 0].as_slice()));
        assert_eq!(
            bytes.get(24..32),
            Some([254, 255, 255, 255, 0, 0, 0, 0].as_slice())
        );
        assert_eq!(bytes.get(56..64), Some([255; 8].as_slice()));
        assert_eq!(PosixStat::decode(&bytes), Ok(stat));
        for (offset, length) in [(0, 87), (4, 88), (10, 88), (20, 88), (34, 88)] {
            let mut invalid = bytes;
            if let Some(value) = invalid.get_mut(offset) {
                *value = 1;
            }
            assert_eq!(
                PosixStat::decode(invalid.get(..length).unwrap_or_default()),
                Err(Error::MalformedEncoding)
            );
        }
    }
}
