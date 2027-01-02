//! Stored Windows descriptors checked against the independent Windows SDDL parser and printer.
#![cfg(windows)]
#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use core::ffi::c_void;
use ext4_security::{Error, NtDescriptor, VolumeTemplate, uninherited_access};

/// Owner, group and access list, excluding the system list.
const INFORMATION: u32 = 7;

#[expect(
    unsafe_code,
    reason = "the SDDL converters are the independent oracle for descriptor layout"
)]
#[link(name = "advapi32")]
unsafe extern "system" {
    /// Allocates a self-relative descriptor for NUL-terminated SDDL.
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    /// Allocates NUL-terminated SDDL for a self-relative descriptor.
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        information: u32,
        text: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
}

#[expect(unsafe_code, reason = "the converters transfer LocalAlloc ownership")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Releases converter output.
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

/// Parses SDDL with Windows and copies the resulting self-relative image.
#[expect(
    unsafe_code,
    reason = "the converter returns an owned allocation of the reported size"
)]
fn image(sddl: &str) -> Result<Vec<u8>, Error> {
    let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = core::ptr::null_mut();
    let mut size = 0;
    let converted = unsafe {
        // SAFETY: the text is NUL-terminated and both outputs are writable locals.
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &raw mut descriptor,
            &raw mut size,
        )
    };
    assert_ne!(converted, 0, "invalid fixture {sddl}");
    let size = usize::try_from(size).map_err(|_| Error::RecordTooLarge)?;
    let bytes = unsafe {
        // SAFETY: the successful conversion initialized exactly `size` bytes.
        core::slice::from_raw_parts(descriptor.cast::<u8>(), size)
    }
    .to_vec();
    unsafe {
        // SAFETY: the converter transferred this allocation once.
        LocalFree(descriptor);
    }
    Ok(bytes)
}

/// Prints a descriptor with Windows.
#[expect(
    unsafe_code,
    reason = "the converter reads an aligned descriptor and returns owned text"
)]
fn sddl(descriptor: &NtDescriptor) -> Result<String, Error> {
    let mut text = core::ptr::null_mut();
    let mut length = 0;
    let converted = unsafe {
        // SAFETY: the descriptor owns a complete aligned image and both outputs are locals.
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.bytes().as_ptr().cast(),
            1,
            INFORMATION,
            &raw mut text,
            &raw mut length,
        )
    };
    assert_ne!(converted, 0, "Windows rejected the descriptor");
    let length = usize::try_from(length).map_err(|_| Error::RecordTooLarge)?;
    let units = unsafe {
        // SAFETY: the converter initialized `length` units, including its terminator.
        core::slice::from_raw_parts(text, length)
    };
    let result = String::from_utf16_lossy(units);
    unsafe {
        // SAFETY: the converter transferred this allocation once.
        LocalFree(text.cast());
    }
    Ok(result.trim_end_matches('\0').to_owned())
}

#[test]
fn default_policies_match_their_windows_text() -> Result<(), Error> {
    assert_eq!(
        sddl(&NtDescriptor::volume_root(VolumeTemplate::Data)?)?,
        "O:BAG:BAD:AI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;AU)(A;OICI;0x1200a9;;;BU)"
    );
    assert_eq!(
        sddl(&NtDescriptor::volume_root(VolumeTemplate::LinuxSystem)?)?,
        "O:BAG:BAD:AI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;0x1301bf;;;AU)(A;;LC;;;AU)"
    );
    assert_eq!(
        sddl(&NtDescriptor::system_entry()?)?,
        "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
    );
    assert_eq!(
        sddl(&NtDescriptor::administrators_only()?)?,
        "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
    );
    let mut uninherited = image("D:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")?;
    // SE_DACL_DEFAULTED has no text form.
    if let Some(control) = uninherited.get_mut(2) {
        *control |= 8;
    }
    assert_eq!(uninherited_access(), uninherited);
    Ok(())
}

#[test]
fn persistent_values_preserve_the_exact_image() -> Result<(), Error> {
    let bytes = image("O:SYG:BAD:AI(D;;FW;;;BG)(A;OICIID;FA;;;S-1-5-21-1-2-3-1001)")?;
    let descriptor = NtDescriptor::parse(&bytes)?;
    assert_eq!(descriptor.bytes(), bytes);
    let value = descriptor.to_value()?;
    assert_eq!(value.get(..4), Some([1, 0, 0, 0].as_slice()));
    assert_eq!(value.get(4..), Some(bytes.as_slice()));
    assert_eq!(NtDescriptor::from_value(&value)?.bytes(), bytes);
    Ok(())
}

#[test]
fn malformed_values_are_rejected() -> Result<(), Error> {
    let value = NtDescriptor::administrators_only()?.to_value()?;
    for length in 0..value.len() {
        assert!(NtDescriptor::from_value(value.get(..length).unwrap_or_default()).is_err());
    }
    let mut version = value;
    if let Some(byte) = version.first_mut() {
        *byte = 2;
    }
    assert_eq!(
        NtDescriptor::from_value(&version).err(),
        Some(Error::InvalidEncoding)
    );
    for incomplete in ["O:BAD:(A;;FA;;;BA)", "G:BAD:(A;;FA;;;BA)"] {
        assert!(NtDescriptor::parse(&image(incomplete)?).is_err());
    }
    Ok(())
}

#[test]
fn general_grants_are_withheld_without_losing_individual_entries() -> Result<(), Error> {
    for (before, after) in [
        (
            "O:BAG:BAD:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)",
            "O:BAG:BAD:PAI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)",
        ),
        (
            "O:BAG:BAD:(A;;FR;;;WD)(A;;FR;;;AU)(A;;FR;;;IU)(A;;FR;;;BG)(A;;FR;;;AC)",
            "O:BAG:BAD:P",
        ),
        (
            "O:BAG:BAD:(D;;FW;;;WD)(A;;FR;;;S-1-5-21-1-2-3-1001)(A;;FR;;;S-1-5-21-1-2-3-513)",
            "O:BAG:BAD:P(D;;FW;;;WD)(A;;FR;;;S-1-5-21-1-2-3-1001)",
        ),
        (
            "O:BAG:BAD:(A;OICIIO;FA;;;CO)(A;;FA;;;S-1-5-80-1-2-3-4-5)(A;;FR;;;S-1-22-1-1000)(A;;FR;;;S-1-22-2-100)",
            "O:BAG:BAD:P(A;OICIIO;FA;;;CO)(A;;FA;;;S-1-5-80-1-2-3-4-5)(A;;FR;;;S-1-22-1-1000)",
        ),
        // A conditional grant to everyone is still a general grant.
        (
            "O:BAG:BAD:(XA;;FR;;;WD;(Member_of {SID(BA)}))(A;;FA;;;SY)",
            "O:BAG:BAD:P(A;;FA;;;SY)",
        ),
        // No access list at all grants everything to everyone.
        (
            "O:SYG:SYD:NO_ACCESS_CONTROL",
            "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        ),
    ] {
        let withheld = NtDescriptor::parse(&image(before)?)?.withhold_general_access()?;
        assert_eq!(sddl(&withheld)?, after, "{before}");
        assert!(NtDescriptor::parse(withheld.bytes()).is_ok(), "{before}");
    }
    Ok(())
}
