//! Stored times in the calendar form of the offline reports.

/// Uses the Windows calendar and time zone rules of the stored instant.
#[cfg(windows)]
fn calendar(seconds: u64) -> Option<String> {
    let local = windows_host::local_time(seconds).ok()?;
    let weekday =
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].get(usize::from(local.weekday))?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .get(usize::from(local.month.checked_sub(1)?))?;
    Some(format!(
        "{weekday} {month} {:>2} {:02}:{:02}:{:02} {}",
        local.day, local.hour, local.minute, local.second, local.year
    ))
}

/// Prints a Unix time as a local date. A damaged value outside the calendar stays a number, as
/// does every value on hosts without the Windows time zone database.
pub fn time(seconds: u64) -> String {
    #[cfg(windows)]
    if let Some(text) = calendar(seconds) {
        return text;
    }
    format!("{seconds} seconds since 1970-01-01 UTC")
}
