//! Keyless directory identity and its bounded external display encoding.

use super::*;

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

    /// Encodes reversible display directly from borrowed ciphertext, without owning its name.
    /// Longer ciphertext keeps the existing digest path.
    /// # Errors
    /// Rejects an invalid ciphertext width or reserved route, or propagates encoding, allocation
    /// or SHA-256 provider failures.
    pub(crate) fn ciphertext_display_bytes(
        ciphertext: &[u8],
        hash: crate::disk_format::directory_hash::DirectoryHash,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<Vec<u8>> {
        if ciphertext.len() > 176 {
            return Self::from_ciphertext(ciphertext, hash, crypto)?.display_bytes();
        }
        validate_ciphertext_filename_len(ciphertext.len())?;
        let hash =
            crate::disk_format::directory_hash::DirectoryHash::from_stored(hash.major, hash.minor)?;
        encode_display_bytes(hash, FSCRYPT_NOKEY_NAME_PREFIX, ciphertext)
    }

    /// Encodes the full route and identity with a fixed upper bound of 255 visible bytes.
    /// # Errors
    /// Returns allocation, field encoding or base64 failure.
    pub(crate) fn display_bytes(&self) -> Result<Vec<u8>> {
        let (prefix, identity) = match &self.identity {
            CiphertextIdentity::Complete(name) => (FSCRYPT_NOKEY_NAME_PREFIX, name.bytes()),
            CiphertextIdentity::Digest(digest) => (b"_fscrypt_.".as_slice(), digest.as_slice()),
        };
        encode_display_bytes(self.hash, prefix, identity)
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

/// Formats a validated route and bounded identity for either public display form.
/// # Errors
/// Propagates checked field, output-length, allocation or base64 failures.
fn encode_display_bytes(
    hash: crate::disk_format::directory_hash::DirectoryHash,
    prefix: &[u8],
    identity: &[u8],
) -> Result<Vec<u8>> {
    let mut wire = [0; 184];
    put_bytes(&mut wire, 0, &hash.major.to_le_bytes())?;
    put_bytes(&mut wire, 4, &hash.minor.to_le_bytes())?;
    put_bytes(&mut wire, 8, identity)?;
    let length = 8_usize
        .checked_add(identity.len())
        .ok_or(Error::ArithmeticOverflow)?;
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
