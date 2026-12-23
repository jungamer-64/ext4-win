//! Command-line user attribute names and reversible byte encodings.
use ext4_control::attributes::public_user_name;

/// # Errors
/// Namespace and local length checks run before any operand can be mutated.
pub fn local(name: &str) -> Result<&[u8], String> {
    public_local(name.as_bytes())
}

/// # Errors
/// The driver checks the decoded bytes, not any escaped spelling in a listing.
fn public_local(name: &[u8]) -> Result<&[u8], String> {
    name.strip_prefix(b"user.")
        .filter(|part| public_user_name(part))
        .ok_or_else(|| {
            format!(
                "unsupported or reserved attribute '{}'",
                String::from_utf8_lossy(name)
            )
        })
}

/// Quotes the delimiter, line endings and escape introducer used in attr name records.
/// Non-Unicode bytes are data and are copied unchanged.
pub fn dump_name(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in name {
        if matches!(byte, b'=' | b'\n' | b'\r' | b'\\') {
            out.extend([
                b'\\',
                b'0' | (byte >> 6),
                b'0' | ((byte >> 3) & 7),
                b'0' | (byte & 7),
            ]);
        } else {
            out.push(byte);
        }
    }
    out
}

/// # Errors
/// Unquotes three-digit octal sequences before enforcing the public user namespace.
/// An incomplete escape is a literal backslash, as in setfattr.
pub fn set_local(mut name: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    while let [first, rest @ ..] = name {
        if let [
            b'\\',
            a @ b'0'..=b'7',
            b @ b'0'..=b'7',
            c @ b'0'..=b'7',
            tail @ ..,
        ] = name
        {
            decoded.push(((a & 3) << 6) | ((b & 7) << 3) | (c & 7));
            name = tail;
        } else {
            decoded.push(*first);
            name = rest;
        }
    }
    Ok(public_local(&decoded)?.to_vec())
}

/// Encodings accepted by getfattr and setfattr.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    /// Choose a readable form for printable values.
    Automatic,
    /// Quoted bytes with octal escapes.
    Text,
    /// Hexadecimal byte pairs.
    Hex,
    /// Standard padded Base64.
    Base64,
}

/// Standard six-bit alphabet in value order.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Formats an attribute without losing NUL, newline or non-Unicode bytes.
pub fn render(bytes: &[u8], encoding: Encoding) -> String {
    let mut text = String::new();
    if encoding == Encoding::Base64 {
        text.push_str("0s");
        let (triples, tail) = bytes.as_chunks::<3>();
        for chunk in triples
            .iter()
            .map(|triple| triple.as_slice())
            .chain((!tail.is_empty()).then_some(tail))
        {
            let mut it = chunk.iter().copied();
            let word = u32::from_be_bytes([
                0,
                it.next().unwrap_or_default(),
                it.next().unwrap_or_default(),
                it.next().unwrap_or_default(),
            ]);
            for (position, shift) in [18, 12, 6, 0].into_iter().enumerate() {
                if position > chunk.len() {
                    text.push('=');
                    continue;
                }
                let [low, ..] = (word >> shift).to_le_bytes();
                let index = usize::from(low & 63);
                if let Some(&c) = ALPHABET.get(index) {
                    text.push(char::from(c));
                }
            }
        }
    } else if encoding == Encoding::Hex
        || (encoding == Encoding::Automatic && bytes.iter().any(|b| !(32..127).contains(b)))
    {
        text.push_str("0x");
        for b in bytes {
            text.extend(
                [b >> 4, b & 15]
                    .into_iter()
                    .filter_map(|digit| char::from_digit(u32::from(digit), 16)),
            );
        }
    } else {
        text.push('"');
        for &b in bytes {
            match b {
                b'"' | b'\\' => {
                    text.push('\\');
                    text.push(char::from(b));
                }
                32..=126 => text.push(char::from(b)),
                _ => {
                    text.push('\\');
                    text.extend(
                        [b >> 6, (b >> 3) & 7, b & 7]
                            .into_iter()
                            .map(|digit| char::from(b'0' | digit)),
                    );
                }
            }
        }
        text.push('"');
    }
    text
}

/// # Errors
/// Rejects unknown alphabet bytes, interior padding, truncated units and unused nonzero bits.
fn base64(value: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let (units, tail) = value.as_chunks::<4>();
    let mut units = units.iter();
    if !tail.is_empty() {
        return Err("incomplete base64 unit".into());
    }
    while let Some(chunk) = units.next() {
        let mut word = 0u32;
        let mut padding = 0u8;
        for &byte in chunk {
            word <<= 6;
            if byte == b'=' {
                padding = padding.checked_add(1).ok_or("invalid padding")?;
            } else {
                if padding != 0 {
                    return Err("interior base64 padding".into());
                }
                let n = ALPHABET
                    .iter()
                    .position(|&c| c == byte)
                    .ok_or("invalid base64 digit")?;
                word |= u32::try_from(n).map_err(|_| "invalid base64 digit")?;
            }
        }
        let [_, a, b, c] = word.to_be_bytes();
        if padding != 0 && units.len() != 0 {
            return Err("interior base64 padding".into());
        }
        match padding {
            0 => out.extend([a, b, c]),
            1 if c == 0 => out.extend([a, b]),
            2 if b == 0 && c == 0 => out.push(a),
            _ => return Err("invalid base64 padding".into()),
        }
    }
    Ok(out)
}

/// # Errors
/// Numeric forms are strict. A double-quoted string accepts escaped quotes, slashes and octal.
pub fn decode(value: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
            return Err("invalid hex value".into());
        }
        for pair in hex.as_bytes().as_chunks::<2>().0 {
            let digits = core::str::from_utf8(pair).map_err(|_| "invalid hex value")?;
            out.push(u8::from_str_radix(digits, 16).map_err(|_| "invalid hex digits")?);
        }
    } else if let Some(data) = value
        .strip_prefix("0s")
        .or_else(|| value.strip_prefix("0S"))
    {
        out = base64(data.as_bytes())?;
    } else if let Some(body) = value.strip_prefix('"') {
        let mut bytes = body
            .strip_suffix('"')
            .ok_or("unterminated attribute value")?
            .bytes();
        while let Some(b) = bytes.next() {
            if b != b'\\' {
                out.push(b);
                continue;
            }
            match bytes.next().ok_or("incomplete escape")? {
                c @ (b'\\' | b'"') => out.push(c),
                c => {
                    let digits = [
                        c,
                        bytes.next().ok_or("incomplete octal")?,
                        bytes.next().ok_or("incomplete octal")?,
                    ];
                    if !digits.iter().all(|c| matches!(c, b'0'..=b'7')) {
                        return Err("invalid octal escape".into());
                    }
                    let digits = core::str::from_utf8(&digits).map_err(|_| "invalid octal")?;
                    out.push(u8::from_str_radix(digits, 8).map_err(|_| "invalid octal")?);
                }
            }
        }
    } else {
        out.extend(value.bytes());
    }
    if out.len() > ext4_core::XattrValue::MAX_BYTES {
        return Err("attribute too large".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// # Panics
    /// The dump must preserve binary values in each supported encoding.
    #[test]
    fn binary_formats() {
        for (bytes, base) in [
            (b"f".as_slice(), "0sZg=="),
            (b"fo", "0sZm8="),
            (b"foo", "0sZm9v"),
            (b"\0\xff", "0sAP8="),
        ] {
            assert_eq!(render(bytes, Encoding::Base64), base);
            assert_eq!(decode(base), Ok(bytes.to_vec()));
        }
        let bytes = (0..=255).collect::<Vec<u8>>();
        for form in [
            Encoding::Text,
            Encoding::Hex,
            Encoding::Base64,
            Encoding::Automatic,
        ] {
            assert_eq!(decode(&render(&bytes, form)), Ok(bytes.clone()));
        }
        for data in ["0sAA=A", "0x1", "0sz===", "0xQR", "0sAA==AAAA", "\"\\400\""] {
            assert!(decode(data).is_err());
        }
    }
}
