//! Build identity record shared by the driver build script and production release verification.
//!
//! A driver build embeds exactly one record: a fixed marker followed by 32 lowercase hexadecimal
//! digits. Ordinary builds carry the all-zero digits, which production verification never admits.
//! The same bytes appear in the release LLVM IR and at the linked symbol of the signed image, so
//! the verifier can bind those artifacts to one compilation.

#![no_std]

use core::{error::Error, fmt};

/// Environment variable through which the release workflow supplies one build's identity.
pub const ENVIRONMENT: &str = "EXT4WIN_ARTIFACT_ID";

/// Linker-visible symbol whose initialized bytes are the record in the final image.
pub const SYMBOL: &str = "EXT4WIN_PRODUCTION_ARTIFACT_ID";

/// Prefix that makes the record discoverable in LLVM IR and image bytes.
const MARKER: [u8; 20] = *b"EXT4WIN_ARTIFACT_ID=";

/// Number of lowercase hexadecimal identity digits following the marker.
const DIGITS: usize = 32;

/// Complete record length: the marker followed by the identity digits.
pub const RECORD_LENGTH: usize = 52;

const _: () = assert!(
    RECORD_LENGTH == MARKER.len() + DIGITS,
    "record length must cover the marker and every identity digit"
);

/// Identity carried by one driver build.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BuildIdentity {
    /// Developer build that production verification rejects.
    Unverified,
    /// Identity bound to one production build.
    Production(ArtifactIdentity),
}

/// Production identity: 32 lowercase hexadecimal digits other than all zeroes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ArtifactIdentity([u8; DIGITS]);

/// Reason why digits cannot name a production build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidIdentity {
    /// The value does not contain exactly 32 digits.
    Length,
    /// A digit is not lowercase hexadecimal.
    Digit,
    /// The value is the developer-build sentinel.
    Unverified,
}

impl fmt::Display for InvalidIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "artifact identity must contain exactly 32 digits",
            Self::Digit => "artifact identity digits must be lowercase hexadecimal",
            Self::Unverified => "artifact identity is the unverified developer-build sentinel",
        })
    }
}

impl Error for InvalidIdentity {}

impl ArtifactIdentity {
    /// Parses supplied identity digits.
    ///
    /// # Errors
    ///
    /// Returns the first violated digit-shape rule, or `Unverified` for the developer sentinel.
    pub fn parse(digits: &[u8]) -> Result<Self, InvalidIdentity> {
        match BuildIdentity::from_digits(digits)? {
            BuildIdentity::Production(identity) => Ok(identity),
            BuildIdentity::Unverified => Err(InvalidIdentity::Unverified),
        }
    }

    /// Encodes 128 bits as one production identity.
    ///
    /// # Errors
    ///
    /// Returns `Unverified` when every bit is zero, because that encoding names developer builds.
    pub fn from_bits(bits: [u8; 16]) -> Result<Self, InvalidIdentity> {
        let mut digits = [0_u8; DIGITS];
        let nibbles = bits.into_iter().flat_map(|byte| [byte >> 4, byte & 0x0f]);
        for (digit, nibble) in digits.iter_mut().zip(nibbles) {
            *digit = hexadecimal_digit(nibble);
        }
        Self::parse(&digits)
    }
}

impl fmt::Display for ArtifactIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|digit| fmt::Write::write_char(formatter, char::from(*digit)))
    }
}

impl BuildIdentity {
    /// Classifies validated digits, distinguishing the developer sentinel.
    ///
    /// # Errors
    ///
    /// Returns `Length` or `Digit` when the bytes are not 32 lowercase hexadecimal digits.
    fn from_digits(digits: &[u8]) -> Result<Self, InvalidIdentity> {
        let digits = <[u8; DIGITS]>::try_from(digits).map_err(|_| InvalidIdentity::Length)?;
        if !digits
            .iter()
            .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(InvalidIdentity::Digit);
        }
        Ok(if digits.iter().all(|digit| *digit == b'0') {
            Self::Unverified
        } else {
            Self::Production(ArtifactIdentity(digits))
        })
    }

    /// Recognizes one complete record, or returns `None` for any other bytes.
    #[must_use]
    pub fn from_record(record: &[u8]) -> Option<Self> {
        Self::from_digits(record.strip_prefix(MARKER.as_slice())?).ok()
    }

    /// Returns the exact bytes embedded for this identity.
    #[must_use]
    pub fn record(&self) -> [u8; RECORD_LENGTH] {
        let digits = match self {
            Self::Unverified => [b'0'; DIGITS],
            Self::Production(identity) => identity.0,
        };
        let mut record = [0_u8; RECORD_LENGTH];
        for (slot, byte) in record.iter_mut().zip(MARKER.into_iter().chain(digits)) {
            *slot = byte;
        }
        record
    }
}

/// Encodes one nibble as a lowercase hexadecimal digit.
fn hexadecimal_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0'.wrapping_add(nibble)
    } else {
        b'a'.wrapping_add(nibble.wrapping_sub(10))
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::{ArtifactIdentity, BuildIdentity, InvalidIdentity, RECORD_LENGTH};

    /// Records round-trip and never admit noncanonical digits as a production identity.
    #[test]
    fn records_are_canonical() {
        let identity = ArtifactIdentity::from_bits([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ]);
        assert_eq!(
            identity,
            ArtifactIdentity::parse(b"0123456789abcdef0123456789abcdef")
        );
        let Ok(identity) = identity else {
            return;
        };
        let record = BuildIdentity::Production(identity).record();
        assert_eq!(
            &record,
            b"EXT4WIN_ARTIFACT_ID=0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            BuildIdentity::from_record(&record),
            Some(BuildIdentity::Production(identity))
        );

        let unverified = BuildIdentity::Unverified.record();
        assert_eq!(
            BuildIdentity::from_record(&unverified),
            Some(BuildIdentity::Unverified)
        );
        assert_eq!(
            BuildIdentity::from_record(b"EXT4WIN_ARTIFACT_ID=0123456789ABCDEF0123456789abcdef"),
            None
        );
        assert_eq!(
            BuildIdentity::from_record(record.get(1..).unwrap_or_default()),
            None
        );
        assert_eq!(record.len(), RECORD_LENGTH);
    }

    /// Supplied identities reject every non-production shape with a distinct reason.
    #[test]
    fn supplied_identities_are_fail_closed() {
        assert_eq!(
            ArtifactIdentity::from_bits([0; 16]),
            Err(InvalidIdentity::Unverified)
        );
        assert_eq!(
            ArtifactIdentity::parse(b"0123"),
            Err(InvalidIdentity::Length)
        );
        assert_eq!(
            ArtifactIdentity::parse(b"0123456789ABCDEF0123456789abcdef"),
            Err(InvalidIdentity::Digit)
        );
    }
}
