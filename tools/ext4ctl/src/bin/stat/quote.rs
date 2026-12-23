//! Default shell-escaped names in a UTF-8 environment. Windows argv already supplies Unicode;
//! native ext4 link payloads can include arbitrary non-NUL bytes, which must not be replaced.

/// Quotes an operand or raw link target as a single shell word, including controls and invalid UTF-8.
pub(super) fn shell(bytes: &[u8]) -> String {
    if let Ok(text) = core::str::from_utf8(bytes)
        && text.contains('\'')
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || " %'+,-./:@]_".contains(c)
                || (!c.is_ascii() && !c.is_control())
        })
    {
        return format!("\"{text}\"");
    }
    let mut out = String::from("'");
    let mut escaped = false;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    escape(&mut out, &mut escaped, byte);
                }
            } else if c == '\'' {
                out.push_str("'\\''");
                escaped = false;
            } else {
                if escaped {
                    out.push_str("''");
                    escaped = false;
                }
                out.push(c);
            }
        }
        for &byte in chunk.invalid() {
            escape(&mut out, &mut escaped, byte);
        }
    }
    out.push('\'');
    out
}

/// Consecutive controls share one ANSI-C quoted segment; octal keeps the next digit unambiguous.
fn escape(out: &mut String, escaped: &mut bool, byte: u8) {
    if !*escaped {
        out.push_str("'$'");
        *escaped = true;
    }
    out.push('\\');
    match byte {
        7 => out.push('a'),
        8 => out.push('b'),
        b'\t' => out.push('t'),
        b'\n' => out.push('n'),
        11 => out.push('v'),
        12 => out.push('f'),
        b'\r' => out.push('r'),
        _ => {
            for shift in [6, 3, 0] {
                out.push(char::from(b'0' | ((byte >> shift) & 7)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::shell;

    /// # Panics
    /// Text translations, path normalization and replacement characters are not raw readlink output.
    #[test]
    fn quotes_each_name_independently_without_normalizing() {
        for (bytes, display) in [
            (b"a b".as_slice(), "'a b'"),
            (b"a'b", "\"a'b\""),
            (b"a'b$c", "'a'\\''b$c'"),
            (b"a\nb", "'a'$'\\n''b'"),
            (b"\t\xff\ta", "''$'\\t\\377\\t''a'"),
            (b"../f//g\\h", "'../f//g\\h'"),
            ("日本語".as_bytes(), "'日本語'"),
        ] {
            assert_eq!(shell(bytes), display);
        }
    }
}
