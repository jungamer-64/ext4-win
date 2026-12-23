//! Read-only access to unmounted ext4 media, including media that a mount would refuse.
//!
//! Every location is computed from fields that can be damaged, so each access checks its own
//! range and reports the structure it was reading.
pub mod attributes;
pub mod directory;
pub mod group;
pub mod inode;
pub mod superblock;

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::PathBuf,
};

/// Transfer unit accepted by raw Windows volumes with any supported sector size.
const ALIGNMENT: u64 = 4096;

/// Image file or raw volume opened without write access.
#[derive(Debug)]
pub struct Media {
    /// Handle whose position is set by every read.
    file: File,
}

/// Maps `X:` to the raw volume. Any other name is an image or an explicit device path.
fn native_path(name: &str) -> PathBuf {
    let drive = name.strip_suffix('\\').unwrap_or(name);
    match drive.as_bytes() {
        [letter, b':'] if cfg!(windows) && letter.is_ascii_alphabetic() => {
            PathBuf::from(format!(r"\\.\{drive}"))
        }
        _ => PathBuf::from(name),
    }
}

/// Classifies a field that contradicts the format.
pub fn damaged(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

impl Media {
    /// # Errors
    /// Reports a missing image or a volume that the caller may not read.
    pub fn open(name: &str) -> io::Result<Self> {
        File::open(native_path(name)).map(|file| Self { file })
    }

    /// Reads one complete range through aligned transfers.
    /// # Errors
    /// Reports a range past the end of the media and device failures.
    pub fn read(&self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let overflow = || damaged(format!("byte offset {offset} is out of range"));
        let start = offset & !ALIGNMENT.saturating_sub(1);
        let skip = usize::try_from(offset % ALIGNMENT).map_err(|_| overflow())?;
        let end = u64::try_from(length)
            .ok()
            .and_then(|length| offset.checked_add(length))
            .and_then(|end| end.checked_next_multiple_of(ALIGNMENT))
            .ok_or_else(overflow)?;
        let mut file = &self.file;
        file.seek(SeekFrom::Start(start))?;
        // A short final transfer may contain every requested byte but no trailing padding.
        let required = skip.checked_add(length).ok_or_else(overflow)?;
        let mut bytes = vec![0; usize::try_from(end.abs_diff(start)).map_err(|_| overflow())?];
        let mut filled = 0_usize;
        while filled < required {
            let space = bytes.get_mut(filled..).ok_or_else(overflow)?;
            let count = match file.read(space) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("media ends inside {length} bytes at offset {offset}"),
                    ));
                }
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            filled = filled.checked_add(count).ok_or_else(overflow)?;
        }
        if skip == 0 {
            bytes.truncate(length);
            return Ok(bytes);
        }
        bytes
            .get(skip..required)
            .map(<[u8]>::to_vec)
            .ok_or_else(overflow)
    }
}

/// Reads one fixed-size field.
/// # Errors
/// Reports a structure shorter than the format requires.
pub fn field<const N: usize>(bytes: &[u8], offset: usize) -> io::Result<[u8; N]> {
    offset
        .checked_add(N)
        .and_then(|end| bytes.get(offset..end))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| damaged(format!("structure ends before field {offset:#x}")))
}

/// # Errors
/// Reports a structure shorter than the format requires.
pub fn le16(bytes: &[u8], offset: usize) -> io::Result<u16> {
    field(bytes, offset).map(u16::from_le_bytes)
}

/// # Errors
/// Reports a structure shorter than the format requires.
pub fn le32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    field(bytes, offset).map(u32::from_le_bytes)
}

/// # Errors
/// Reports a structure shorter than the format requires.
pub fn le64(bytes: &[u8], offset: usize) -> io::Result<u64> {
    field(bytes, offset).map(u64::from_le_bytes)
}

/// Journal records are the only big-endian structures on ext4 media.
/// # Errors
/// Reports a structure shorter than the format requires.
pub fn be32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    field(bytes, offset).map(u32::from_be_bytes)
}

/// Joins the split halves of a 64-bit quantity.
pub fn join(low: u32, high: u32) -> u64 {
    u64::from(high) << 32 | u64::from(low)
}

/// Decodes a NUL-padded name, replacing bytes that are not UTF-8.
pub fn text(bytes: &[u8]) -> String {
    let name = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Reports a failed fixture write.
    /// # Panics
    /// Unaligned ranges must survive an image whose length is not a transfer unit.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "range contents are asserted separately from fixture setup"
    )]
    fn unaligned_ranges_stop_at_the_media_end() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!("ext4ctl-media-{}", std::process::id()));
        let image: Vec<u8> = (0..5000_u32).map(|i| i.to_le_bytes()[0]).collect();
        std::fs::write(&path, &image)?;
        let result = (|| {
            let media = Media::open(&path.display().to_string())?;
            assert_eq!(
                media.read(0, 4096)?.as_slice(),
                image.get(..4096).ok_or_else(|| damaged("short fixture"))?
            );
            assert_eq!(
                media.read(4096, 904)?.as_slice(),
                image.get(4096..).ok_or_else(|| damaged("short fixture"))?
            );
            Ok::<_, io::Error>((
                media.read(4090, 20)?,
                media.read(4999, 1)?,
                media.read(4999, 2).map_err(|error| error.kind()),
                media.read(u64::MAX, 1).is_err(),
            ))
        })();
        std::fs::remove_file(&path)?;
        let (middle, last, past, overflow) = result?;
        assert_eq!(Some(middle.as_slice()), image.get(4090..4110));
        assert_eq!(Some(last.as_slice()), image.get(4999..));
        assert_eq!(past, Err(io::ErrorKind::UnexpectedEof));
        assert!(overflow);
        Ok(())
    }
}
