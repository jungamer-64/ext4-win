//! Validated ext4 directory-entry names.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::memory;

/// Whether a directory uses the filesystem's Unicode comparison contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryCasefold {
    /// Names are compared as opaque bytes.
    Disabled,
    /// Names are compared using the mounted filesystem encoding.
    Enabled,
}

/// Raw ext4 directory entry name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4Name {
    /// Validated ext4 component bytes.
    bytes: Vec<u8>,
}

impl Ext4Name {
    /// Checks a plaintext ext4 path component without allocating or copying it.
    ///
    /// # Errors
    /// Returns [`Error::InvalidName`] for an empty name, more than 255 bytes,
    /// or a name containing NUL or a slash.
    pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(Error::InvalidName);
        }
        if bytes.iter().any(|byte| *byte == 0 || *byte == b'/') {
            return Err(Error::InvalidName);
        }
        Ok(())
    }

    /// Validates and stores an ext4 name.
    ///
    /// # Errors
    /// Returns an error if [`Self::validate_bytes`] rejects the name or copying it fails.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        Self::validate_bytes(bytes)?;
        Ok(Self {
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Validates an owned name and reuses its allocation when it has no spare capacity.
    /// Larger caller buffers are copied so a component does not retain unused capacity.
    /// # Errors
    /// Returns an error if [`Self::validate_bytes`] rejects the name or a compact copy cannot
    /// allocate.
    pub fn from_owned(bytes: Vec<u8>) -> Result<Self> {
        Self::validate_bytes(&bytes)?;
        let bytes = if bytes.len() == bytes.capacity() {
            bytes
        } else {
            memory::copied_slice(&bytes)?
        };
        Ok(Self { bytes })
    }

    /// Stores a raw on-disk dirent name.
    ///
    /// Encrypted ext4 directories can contain ciphertext bytes that are not
    /// valid plaintext path components. External callers must continue to use
    /// [`Self::new`] for user-provided names.
    /// # Errors
    ///
    /// Rejects an empty name or one longer than 255 bytes. Copying the raw bytes can fail
    /// even though the plaintext checks are intentionally skipped.
    pub(crate) fn from_disk(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(Error::InvalidName);
        }
        Ok(Self {
            bytes: memory::copied_slice(bytes)?,
        })
    }

    /// Returns the raw ext4 name bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Copies this ext4 name into a new owned name without using infallible allocation.
    /// # Errors
    ///
    /// Returns an error when copying the name bytes cannot allocate.
    pub fn try_to_owned_name(&self) -> Result<Self> {
        Ok(Self {
            bytes: memory::copied_slice(&self.bytes)?,
        })
    }
}

/// Fixed-version scalar normalization backed by authenticated generated data.
mod normalization;

/// Directory comparison semantics, selected from its inode and mounted encoding contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NameSemantics {
    /// Opaque byte equality and byte-derived index hashes.
    Bytewise,
    /// Unicode 12.1 full folding with an explicit invalid-input policy.
    Folded(InvalidEncodingPolicy),
}
/// Filesystem policy for malformed UTF-8 or scalars absent from its supported Unicode age.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InvalidEncodingPolicy {
    /// Reject the name before any mutation or index routing.
    Reject,
    /// The entire original name remains an opaque byte sequence.
    Opaque,
}
/// Comparison bytes have no on-disk component-length restriction; original names retain theirs.
#[derive(Debug)]
pub(crate) enum NameKey<'a> {
    /// Borrowed raw component, including a whole-name invalid-encoding fallback.
    Opaque(&'a [u8]),
    /// Admitted Unicode whose complete normalized key is the original byte sequence.
    Identity(&'a [u8]),
    /// Admitted Unicode whose complete normalized key is an unchanged input prefix.
    BorrowedPrefix(&'a [u8]),
    /// Complete normalized name, potentially longer than an on-disk directory component.
    Unicode(Vec<u8>),
}
impl NameKey<'_> {
    /// Bytes used identically by equality and index hashing.
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Opaque(bytes) | Self::Identity(bytes) | Self::BorrowedPrefix(bytes) => bytes,
            Self::Unicode(bytes) => bytes,
        }
    }
}
impl NameSemantics {
    /// Admits the exact filesystem encoding identifier and flags supported by this implementation.
    /// # Errors
    /// Rejects an unsupported encoding or unknown strictness bits before mounted authority.
    pub(crate) fn from_encoding(encoding: u16, flags: u16) -> Result<Self> {
        if encoding != 1 || flags & !1 != 0 {
            return Err(Error::UnsupportedWriteFeature);
        }
        Ok(Self::Folded(if flags == 1 {
            InvalidEncodingPolicy::Reject
        } else {
            InvalidEncodingPolicy::Opaque
        }))
    }
    /// Derives comparison bytes while retaining allocation failures independently of input policy.
    /// # Errors
    /// Returns invalid names under strict policy or allocation failure under either policy.
    pub(crate) fn key(self, bytes: &[u8]) -> Result<NameKey<'_>> {
        match self {
            Self::Bytewise => Ok(NameKey::Opaque(bytes)),
            Self::Folded(policy) => match normalization::fold(bytes) {
                Err(Error::InvalidName) if policy == InvalidEncodingPolicy::Opaque => {
                    Ok(NameKey::Opaque(bytes))
                }
                result => result,
            },
        }
    }
    /// Compares full components without changing their stored spelling.
    /// # Errors
    /// Returns invalid encoding or allocation failures before equality can be established.
    pub(crate) fn equivalent(self, left: &Ext4Name, right: &Ext4Name) -> Result<bool> {
        Ok(self.key(left.bytes())?.bytes() == self.key(right.bytes())?.bytes())
    }
    /// Computes the exact comparison-key bytes consumed by the selected index algorithm.
    /// # Errors
    /// Returns invalid encoding or allocation failures before routing a query.
    pub(crate) fn hash(
        self,
        name: &Ext4Name,
        scheme: super::directory_hash::DirectoryHashScheme,
    ) -> Result<super::directory_hash::DirectoryHash> {
        self.hash_name_bytes(name.bytes(), scheme)
    }

    /// Uses the same comparison-key hash for a stored name whose record was already validated.
    /// # Errors
    /// Returns invalid encoding or comparison-key allocation failure.
    pub(crate) fn hash_name_bytes(
        self,
        bytes: &[u8],
        scheme: super::directory_hash::DirectoryHashScheme,
    ) -> Result<super::directory_hash::DirectoryHash> {
        Ok(scheme.hash(self.key(bytes)?.bytes()))
    }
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
    use super::*;

    #[test]
    fn borrowed_and_owned_components_preserve_exact_name_bytes() -> Result<()> {
        let longest = [b'y'; 255];
        for bytes in [b"x".as_slice(), "caf\u{e9}".as_bytes(), longest.as_slice()] {
            Ext4Name::validate_bytes(bytes)?;
            assert_eq!(Ext4Name::new(bytes)?.bytes(), bytes);
        }
        Ok(())
    }

    #[test]
    fn owned_components_reuse_exact_storage_without_retaining_a_larger_buffer() -> Result<()> {
        let exact = memory::copied_slice("caf\u{e9}".as_bytes())?;
        let original = exact.as_ptr();
        let name = Ext4Name::from_owned(exact)?;
        assert_eq!(name.bytes().as_ptr(), original);
        assert_eq!(name.bytes(), "caf\u{e9}".as_bytes());

        let mut spare = memory::repeated_vec(b'x', 1024)?;
        spare.truncate(1);
        let oversized = spare.as_ptr();
        let name = Ext4Name::from_owned(spare)?;
        assert_eq!(name.bytes(), b"x");
        assert_ne!(name.bytes().as_ptr(), oversized);
        assert_eq!(name.bytes.capacity(), name.bytes.len());

        let long = [b'y'; 256];
        for bytes in [b"".as_slice(), b"with/slash", b"with\0nul", &long, &[0xff]] {
            assert_eq!(
                Ext4Name::from_owned(memory::copied_slice(bytes)?),
                Ext4Name::new(bytes)
            );
        }
        Ok(())
    }

    #[test]
    fn admitted_identity_names_share_their_key_and_preserve_hash_bytes() -> Result<()> {
        use crate::disk_format::directory_hash::DirectoryHashScheme;
        use crate::disk_format::superblock::{
            DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion,
        };
        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([0; 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Unsigned,
        );
        let longest = [b'z'; 255];
        for flags in [0, 1] {
            let names = NameSemantics::from_encoding(1, flags)?;
            for bytes in [
                b"readme-42.txt".as_slice(),
                "\u{6771}\u{4eac}\u{99c5}".as_bytes(),
                longest.as_slice(),
            ] {
                let name = Ext4Name::new(bytes)?;
                let key = names.key(name.bytes())?;
                assert_eq!(key.bytes(), bytes);
                assert!(matches!(key, NameKey::Identity(_)));
                assert!(core::ptr::eq(key.bytes(), name.bytes()));
                assert_eq!(names.hash(&name, scheme)?, scheme.hash(bytes));
            }
            for (input, expected) in [
                ("x\u{6771}A\u{df}", "x\u{6771}ass"),
                ("q\u{6771}\u{301}\u{323}", "q\u{6771}\u{323}\u{301}"),
                ("ab\u{301}\u{200d}\u{323}", "ab\u{301}\u{323}"),
                ("z\u{301}\u{300}", "z\u{301}\u{300}"),
                ("\u{200d}a", "a"),
                ("a\u{200d}B", "ab"),
            ] {
                let name = Ext4Name::new(input.as_bytes())?;
                let key = names.key(name.bytes())?;
                assert!(matches!(key, NameKey::Unicode(_)));
                assert_eq!(key.bytes(), expected.as_bytes());
                assert_eq!(names.hash(&name, scheme)?, scheme.hash(expected.as_bytes()));
                assert_eq!(name.bytes(), input.as_bytes());
            }
        }
        let future = "id-readme\u{200d}\u{1fae0}".as_bytes();
        let strict = NameSemantics::from_encoding(1, 1)?;
        assert_eq!(strict.key(future).err(), Some(Error::InvalidName));
        let opaque = NameSemantics::from_encoding(1, 0)?.key(future)?;
        assert!(matches!(opaque, NameKey::Opaque(_)));
        assert!(core::ptr::eq(opaque.bytes(), future));
        Ok(())
    }

    #[test]
    fn trailing_ignorables_leave_a_borrowed_comparison_prefix() -> Result<()> {
        use crate::disk_format::directory_hash::DirectoryHashScheme;
        use crate::disk_format::superblock::{
            DirectoryHashSeed, DirectoryHashSignedness, DirectoryHashVersion,
        };

        let scheme = DirectoryHashScheme::from_metadata(
            DirectoryHashSeed::from_words([0; 4]),
            DirectoryHashVersion::HalfMd4,
            DirectoryHashSignedness::Unsigned,
        );
        let longest = "q".repeat(252);
        for flags in [0, 1] {
            let names = NameSemantics::from_encoding(1, flags)?;
            for (prefix, suffix) in [
                ("a", "\u{200d}"),
                ("x\u{6771}\u{4eac}", "\u{fe0f}\u{200d}"),
                (longest.as_str(), "\u{200d}"),
                ("", "\u{fe0f}\u{200d}"),
            ] {
                let input = alloc::format!("{prefix}{suffix}");
                let name = Ext4Name::new(input.as_bytes())?;
                let expected = name.bytes().get(..prefix.len()).ok_or(Error::InvalidName)?;
                let key = names.key(name.bytes())?;
                assert!(matches!(key, NameKey::BorrowedPrefix(_)));
                assert!(core::ptr::eq(key.bytes(), expected));
                assert_eq!(key.bytes(), prefix.as_bytes());
                assert_eq!(names.hash(&name, scheme)?, scheme.hash(expected));
                let alias = if prefix.is_empty() {
                    "\u{200d}"
                } else {
                    prefix
                };
                assert!(names.equivalent(&name, &Ext4Name::new(alias.as_bytes())?)?);
                assert_eq!(name.bytes(), input.as_bytes());
            }
        }
        Ok(())
    }

    #[test]
    fn unicode_name_keys_preserve_filesystem_semantics() -> Result<()> {
        let names = NameSemantics::from_encoding(1, 1)?;
        for (left, right) in [
            ("Straße", "STRASSE"),
            ("İ", "i\u{307}"),
            ("Σςσ", "σσσ"),
            ("Å", "a\u{30a}"),
            ("각", "\u{1100}\u{1161}\u{11a8}"),
            ("A\u{345}\u{35d}\u{345}B", "a\u{3b9}\u{35d}\u{3b9}b"),
            ("ab\u{200d}cd", "ABCD"),
        ] {
            assert!(names.equivalent(
                &Ext4Name::new(left.as_bytes())?,
                &Ext4Name::new(right.as_bytes())?
            )?);
        }
        assert!(!names.equivalent(&Ext4Name::new("Ⓐ".as_bytes())?, &Ext4Name::new(b"a")?)?);
        let invalid = Ext4Name::new(b"Ab\xff")?;
        assert_eq!(names.key(invalid.bytes()).err(), Some(Error::InvalidName));
        let opaque = NameSemantics::from_encoding(1, 0)?;
        assert!(!opaque.equivalent(&invalid, &Ext4Name::new(b"ab\xff")?)?);
        assert_eq!(opaque.key(invalid.bytes())?.bytes(), invalid.bytes());
        let future = "\u{1fae0}".as_bytes();
        assert_eq!(names.key(future).err(), Some(Error::InvalidName));
        assert_eq!(opaque.key(future)?.bytes(), future);
        let long = "ΐ".repeat(85);
        let component = Ext4Name::new(long.as_bytes())?;
        assert!(names.key(component.bytes())?.bytes().len() > 255);
        Ok(())
    }
    #[test]
    fn filesystem_casefold_known_answers() -> Result<()> {
        for (input, expected) in [
            ("61cd85cd9dcd8562", "61ceb9cd9dceb962"),
            ("61cd9dcd85cd8562", "61cd9dceb9ceb962"),
            ("efacb4e281a1e0ab8d", "d794d6bce0ab8d"),
            ("efacb4e0ab8d", "d794e0ab8dd6bc"),
        ] {
            let decode = |text: &str| -> Result<Vec<u8>> {
                let mut bytes = Vec::new();
                let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
                if !remainder.is_empty() {
                    return Err(Error::InvalidName);
                }
                for pair in pairs {
                    let text = core::str::from_utf8(pair).map_err(|_| Error::InvalidName)?;
                    use crate::memory::FallibleVec as _;
                    bytes
                        .try_push(u8::from_str_radix(text, 16).map_err(|_| Error::InvalidName)?)?;
                }
                Ok(bytes)
            };
            assert_eq!(
                normalization::fold(&decode(input)?)?.bytes(),
                decode(expected)?
            );
        }
        Ok(())
    }
}
