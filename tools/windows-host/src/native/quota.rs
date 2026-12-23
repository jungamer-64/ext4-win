//! Quota observation and administration on mounted filesystems selected before any request.
use super::attributes::{self, ChangeError, submit};
use super::identity::{ManagementFailure, with_volume_management};
use super::{FileHandle, completed, control, volume::VolumeTarget};
use ext4_control::quota::{
    LIST_QUOTA_FSCTL, ListedQuota, PAGE_HEADER_BYTES, PAGE_RECORDS, QUERY_OWN_QUOTA_FSCTL,
    QuotaUpdate, RECORD_BYTES, SET_QUOTA_FSCTL, decode_page, encode_subject,
};
use ext4_core::{QuotaGrace, QuotaKind, QuotaSubject};
use ext4_security::PrincipalQuery;
use std::io;

/// Records of one domain with the grace periods they are judged by.
#[derive(Debug)]
pub struct QuotaListing {
    /// Periods shared by the whole domain.
    pub grace: QuotaGrace,
    /// Records in ascending numeric order. Each page is a separate committed observation.
    pub records: Vec<ListedQuota>,
}

/// Requests one page.
/// # Errors
/// Reports a filesystem without this accounting domain as unsupported.
fn page(file: &FileHandle, code: u32, input: &[u8], records: usize) -> io::Result<QuotaListing> {
    let length = records
        .checked_mul(RECORD_BYTES)
        .and_then(|bytes| bytes.checked_add(PAGE_HEADER_BYTES))
        .ok_or_else(|| io::Error::other("quota page length overflow"))?;
    let mut output = vec![0; length];
    let length = control::exchange(file, code, input, &mut output).map_err(|error| {
        // ERROR_INVALID_FUNCTION also comes from a filesystem other than ext4-win.
        if error.raw_os_error() == Some(1) {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "this quota is not enabled on the filesystem",
            )
        } else {
            error
        }
    })?;
    output.truncate(length);
    let invalid = |_| io::Error::other("invalid quota reply");
    let (grace, records) = decode_page(&output).map_err(invalid)?;
    Ok(QuotaListing {
        grace,
        records: records.collect::<Result<_, _>>().map_err(invalid)?,
    })
}

/// Runs a query with the volume-management privilege enabled on a private token.
/// # Errors
/// Reports a requestor without the privilege, the query failure or a failed reversion.
fn observe<T: Send>(
    volume: &VolumeTarget,
    query: impl FnOnce(&FileHandle) -> io::Result<T> + Send,
) -> io::Result<T> {
    let (result, reversion) = with_volume_management(|| {
        let file = volume.open_root()?;
        let result = query(&file);
        completed(result, file.close())
    })
    .map_err(|failure| match failure {
        ManagementFailure::Preparation(error) | ManagementFailure::Unacknowledged(error) => error,
    })?;
    completed(result, reversion)
}

/// Lists every record of one domain.
/// # Errors
/// Requires the volume-management privilege. A filesystem without the domain is unsupported.
pub fn list_quotas(volume: &VolumeTarget, kind: QuotaKind) -> io::Result<QuotaListing> {
    observe(volume, |file| {
        let mut listing = page(
            file,
            LIST_QUOTA_FSCTL,
            &encode_subject(kind.subject(0)),
            PAGE_RECORDS,
        )?;
        let mut full = listing.records.len() == PAGE_RECORDS;
        while full {
            let Some(next) = listing
                .records
                .last()
                .and_then(|record| record.id.checked_add(1))
            else {
                break;
            };
            let page = page(
                file,
                LIST_QUOTA_FSCTL,
                &encode_subject(kind.subject(next)),
                PAGE_RECORDS,
            )?;
            if page.records.first().is_some_and(|first| first.id < next) {
                return Err(io::Error::other("quota listing did not advance"));
            }
            full = page.records.len() == PAGE_RECORDS;
            listing.records.extend(page.records);
        }
        Ok(listing)
    })
}

/// Reads one subject, whose record is absent until it is first charged or limited.
/// # Errors
/// Requires the volume-management privilege. A filesystem without the domain is unsupported.
pub fn query_quota(
    volume: &VolumeTarget,
    subject: QuotaSubject,
) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
    observe(volume, |file| {
        let listing = page(file, LIST_QUOTA_FSCTL, &encode_subject(subject), 1)?;
        let record = listing
            .records
            .into_iter()
            .find(|record| record.id == subject.id());
        Ok((listing.grace, record))
    })
}

/// Reads the record of a user or group held by the caller's own token.
/// # Errors
/// The driver denies any other account. A filesystem without the domain is unsupported.
pub fn query_own_quota(
    volume: &VolumeTarget,
    account: PrincipalQuery,
) -> io::Result<(QuotaGrace, Option<ListedQuota>)> {
    let input = account
        .encode()
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let file = volume.open_root()?;
    let result = page(&file, QUERY_OWN_QUOTA_FSCTL, &input, 1)
        .map(|listing| (listing.grace, listing.records.into_iter().next()));
    completed(result, file.close())
}

/// Interprets a Windows account on one filesystem. An unmapped account has no number.
/// # Errors
/// Reports open, transport and reply failures.
pub fn resolve_principal(
    volume: &VolumeTarget,
    account: PrincipalQuery,
) -> io::Result<Option<u32>> {
    let file = volume.open_root()?;
    let result = attributes::resolve(&file, account);
    completed(result, file.close())
}

/// Submits one policy change without retrying it.
/// # Errors
/// Separates a missing privilege, an unknown outcome and a failure after acknowledgement.
pub fn change_quota(volume: &VolumeTarget, update: QuotaUpdate) -> Result<(), ChangeError> {
    let bytes = update
        .encode()
        .map_err(|_| ChangeError::Preparation(io::Error::other("quota value out of range")))?;
    let (result, reversion) = with_volume_management(|| {
        let file = volume.open_root().map_err(ChangeError::Preparation)?;
        submit(file, SET_QUOTA_FSCTL, &bytes)
    })
    .map_err(|failure| match failure {
        ManagementFailure::Preparation(error) => ChangeError::Preparation(error),
        ManagementFailure::Unacknowledged(source) => ChangeError::Unacknowledged {
            source,
            release: None,
        },
    })?;
    result?;
    reversion.map_err(ChangeError::Release)
}
