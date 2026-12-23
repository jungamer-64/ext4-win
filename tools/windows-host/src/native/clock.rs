//! Conversion of stored Unix times to the configured time zone.
use std::io;
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx},
};

/// Wall-clock fields in the time zone rules that applied at that instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalTime {
    /// Full year.
    pub year: u16,
    /// Month from 1.
    pub month: u16,
    /// Day of the month from 1.
    pub day: u16,
    /// Day of the week from Sunday, which is 0.
    pub weekday: u16,
    /// Hour from 0 to 23.
    pub hour: u16,
    /// Minute.
    pub minute: u16,
    /// Second.
    pub second: u16,
}

/// Converts Unix seconds with the system's historical daylight saving rules.
/// # Errors
/// Reports instants outside the Windows calendar.
pub fn local_time(seconds: i64) -> io::Result<LocalTime> {
    // Seconds from the Windows epoch in 1601 to the Unix epoch.
    let ticks = seconds
        .checked_add(11_644_473_600)
        .and_then(|seconds| u64::try_from(seconds).ok())
        .and_then(|seconds| seconds.checked_mul(10_000_000))
        .ok_or_else(|| io::Error::other("time is outside the Windows calendar"))?;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = ticks.to_le_bytes();
    let stamp = FILETIME {
        dwLowDateTime: u32::from_le_bytes([b0, b1, b2, b3]),
        dwHighDateTime: u32::from_le_bytes([b4, b5, b6, b7]),
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    let converted = unsafe {
        // SAFETY: Both pointers address initialized locals of the declared types.
        FileTimeToSystemTime(&stamp, &mut utc)
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let converted = unsafe {
        // SAFETY: A null zone selects the current one; the times are initialized locals.
        SystemTimeToTzSpecificLocalTimeEx(core::ptr::null(), &utc, &mut local)
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalTime {
        year: local.wYear,
        month: local.wMonth,
        day: local.wDay,
        weekday: local.wDayOfWeek,
        hour: local.wHour,
        minute: local.wMinute,
        second: local.wSecond,
    })
}
