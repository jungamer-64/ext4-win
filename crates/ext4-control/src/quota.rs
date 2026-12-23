//! Numeric quota administration for every accounting domain, and project assignment.
//!
//! Listing and changing policy require the volume-management privilege. A requestor without it
//! names one SID of its own token, which the driver checks before resolving the numeric identity.
use crate::{Error, field};
use core::num::NonZeroU64;
use ext4_core::{
    Ext4ProjectId, ProjectEdit, QuotaBlocks, QuotaEdit, QuotaGrace, QuotaInodeLimits, QuotaInodes,
    QuotaKind, QuotaRecord, QuotaSpaceLimits, QuotaSubject,
};

/// Read a page of records at or above one subject.
pub const LIST_QUOTA_FSCTL: u32 = 0x0009_2444;
/// Read the record of one SID held by the requestor's token.
pub const QUERY_OWN_QUOTA_FSCTL: u32 = 0x0009_2448;
/// Change limits, deadlines or grace periods.
pub const SET_QUOTA_FSCTL: u32 = 0x0009_244c;
/// Change the project assignment of the opened inode.
pub const SET_PROJECT_FSCTL: u32 = 0x0009_2450;

/// Grace periods preceding the records of one page.
pub const PAGE_HEADER_BYTES: usize = 8;
/// One subject with usage, limits and deadlines.
pub const RECORD_BYTES: usize = 72;
/// Records that the driver returns for one request, whatever the buffer size.
pub const PAGE_RECORDS: usize = 113;
/// Largest limit with a signed 64-bit byte or inode count.
const MAX_LIMIT: u64 = i64::MAX.unsigned_abs();

/// Tags one accounting domain.
const fn kind_tag(kind: QuotaKind) -> u32 {
    match kind {
        QuotaKind::User => 0,
        QuotaKind::Group => 1,
        QuotaKind::Project => 2,
    }
}

/// # Errors
/// Rejects an unknown accounting domain.
const fn kind_from_tag(tag: u32) -> Result<QuotaKind, Error> {
    match tag {
        0 => Ok(QuotaKind::User),
        1 => Ok(QuotaKind::Group),
        2 => Ok(QuotaKind::Project),
        _ => Err(Error::MalformedEncoding),
    }
}

/// Serializes the first subject of a requested page.
pub fn encode_subject(subject: QuotaSubject) -> [u8; 8] {
    let mut bytes = [0; 8];
    fill(
        &mut bytes,
        [kind_tag(subject.kind()), subject.id()]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    bytes
}

/// # Errors
/// Rejects an unknown domain or a payload of another length.
pub fn decode_subject(bytes: &[u8]) -> Result<QuotaSubject, Error> {
    if bytes.len() != 8 {
        return Err(Error::MalformedEncoding);
    }
    let kind = kind_from_tag(u32::from_le_bytes(field(bytes, 0)?))?;
    Ok(kind.subject(u32::from_le_bytes(field(bytes, 4)?)))
}

/// Writes consecutive values into a fixed record.
fn fill(bytes: &mut [u8], values: impl Iterator<Item = u8>) {
    for (to, from) in bytes.iter_mut().zip(values) {
        *to = from;
    }
}

/// Serializes grace periods ahead of their domain's records.
pub fn encode_grace(grace: QuotaGrace) -> [u8; PAGE_HEADER_BYTES] {
    let mut bytes = [0; PAGE_HEADER_BYTES];
    fill(
        &mut bytes,
        [grace.space_seconds, grace.inode_seconds]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    bytes
}

/// Serializes one record. Zero stands for an absent limit or deadline.
pub fn encode_record(subject: QuotaSubject, record: &QuotaRecord) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    let words = [
        u64::from(subject.id()),
        record.space_used.as_u64(),
        record.inodes_used.as_u64(),
        record.space_soft_limit.map_or(0, QuotaBlocks::as_u64),
        record.space_hard_limit.map_or(0, QuotaBlocks::as_u64),
        record.inode_soft_limit.map_or(0, QuotaInodes::as_u64),
        record.inode_hard_limit.map_or(0, QuotaInodes::as_u64),
        record.space_deadline.map_or(0, NonZeroU64::get),
        record.inode_deadline.map_or(0, NonZeroU64::get),
    ];
    fill(&mut bytes, words.into_iter().flat_map(u64::to_le_bytes));
    bytes
}

/// One listed subject. Usage counters stay numeric because only the core measures them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListedQuota {
    /// Numeric identity within the requested domain.
    pub id: u32,
    /// Charged bytes.
    pub space_used: u64,
    /// Charged inode units.
    pub inodes_used: u64,
    /// Current space limits.
    pub space: QuotaSpaceLimits,
    /// Current inode limits.
    pub inodes: QuotaInodeLimits,
    /// Space deadline in Unix seconds, when started.
    pub space_deadline: Option<NonZeroU64>,
    /// Inode deadline in Unix seconds, when started.
    pub inode_deadline: Option<NonZeroU64>,
}

/// # Errors
/// Rejects a partial header or record.
pub fn decode_page(
    bytes: &[u8],
) -> Result<
    (
        QuotaGrace,
        impl Iterator<Item = Result<ListedQuota, Error>> + '_,
    ),
    Error,
> {
    let grace = QuotaGrace {
        space_seconds: u32::from_le_bytes(field(bytes, 0)?),
        inode_seconds: u32::from_le_bytes(field(bytes, 4)?),
    };
    let (records, partial) = bytes
        .get(PAGE_HEADER_BYTES..)
        .ok_or(Error::MalformedEncoding)?
        .as_chunks::<RECORD_BYTES>();
    if !partial.is_empty() {
        return Err(Error::MalformedEncoding);
    }
    Ok((
        grace,
        records.iter().map(|bytes| {
            let word = |offset| field(bytes, offset).map(u64::from_le_bytes);
            Ok(ListedQuota {
                id: u32::try_from(word(0)?).map_err(|_| Error::MalformedEncoding)?,
                space_used: word(8)?,
                inodes_used: word(16)?,
                space: space_limits(word(24)?, word(32)?),
                inodes: inode_limits(word(40)?, word(48)?),
                space_deadline: NonZeroU64::new(word(56)?),
                inode_deadline: NonZeroU64::new(word(64)?),
            })
        }),
    ))
}

/// Interprets zero as an absent limit.
fn space_limits(soft: u64, hard: u64) -> QuotaSpaceLimits {
    let limit = |kib| NonZeroU64::new(kib).map(QuotaBlocks::from_nonzero_kib);
    QuotaSpaceLimits {
        soft: limit(soft),
        hard: limit(hard),
    }
}

/// Interprets zero as an absent limit.
fn inode_limits(soft: u64, hard: u64) -> QuotaInodeLimits {
    let limit = |count| NonZeroU64::new(count).map(QuotaInodes::from_nonzero);
    QuotaInodeLimits {
        soft: limit(soft),
        hard: limit(hard),
    }
}

/// One administrative change, applied in one journal transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaUpdate {
    /// Change one subject.
    Subject(QuotaSubject, QuotaEdit),
    /// Change the periods shared by one domain.
    Grace(QuotaKind, QuotaGrace),
}

/// Fixed request size of every update.
pub const UPDATE_BYTES: usize = 48;

impl QuotaUpdate {
    /// # Errors
    /// Rejects limits outside the kernel's range. A space-only edit has no numeric request,
    /// because it is submitted through the native quota interface.
    pub fn encode(self) -> Result<[u8; UPDATE_BYTES], Error> {
        let (tag, kind, id, words) = match self {
            Self::Subject(subject, QuotaEdit::Limits { space, inodes }) => {
                let words = [
                    space.soft.map_or(0, QuotaBlocks::as_u64),
                    space.hard.map_or(0, QuotaBlocks::as_u64),
                    inodes.soft.map_or(0, QuotaInodes::as_u64),
                    inodes.hard.map_or(0, QuotaInodes::as_u64),
                ];
                (0, subject.kind(), subject.id(), words)
            }
            Self::Subject(subject, QuotaEdit::Deadlines { space, inodes }) => {
                let word = |deadline: Option<NonZeroU64>| deadline.map_or(0, NonZeroU64::get);
                (
                    1,
                    subject.kind(),
                    subject.id(),
                    [word(space), word(inodes), 0, 0],
                )
            }
            Self::Subject(_, QuotaEdit::Space(_)) => return Err(Error::MalformedEncoding),
            Self::Grace(kind, grace) => (
                2,
                kind,
                0,
                [
                    u64::from(grace.space_seconds),
                    u64::from(grace.inode_seconds),
                    0,
                    0,
                ],
            ),
        };
        let mut bytes = [0; UPDATE_BYTES];
        fill(
            &mut bytes,
            [tag, kind_tag(kind), id, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .chain(words.into_iter().flat_map(u64::to_le_bytes)),
        );
        // The decoder owns the accepted ranges for both ends of the request.
        Self::decode(&bytes).map(|_| bytes)
    }

    /// # Errors
    /// Rejects unknown operations or domains, nonzero unused fields and unrepresentable values.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != UPDATE_BYTES {
            return Err(Error::MalformedEncoding);
        }
        let head = |offset| field(bytes, offset).map(u32::from_le_bytes);
        let word = |offset| field(bytes, offset).map(u64::from_le_bytes);
        let kind = kind_from_tag(head(4)?)?;
        let id = head(8)?;
        let words = [word(16)?, word(24)?, word(32)?, word(40)?];
        if head(12)? != 0 || words.iter().any(|word| *word > MAX_LIMIT) {
            return Err(Error::MalformedEncoding);
        }
        match (head(0)?, words) {
            (0, [soft, hard, inode_soft, inode_hard]) if soft.max(hard) <= MAX_LIMIT / 1024 => {
                Ok(Self::Subject(
                    kind.subject(id),
                    QuotaEdit::Limits {
                        space: space_limits(soft, hard),
                        inodes: inode_limits(inode_soft, inode_hard),
                    },
                ))
            }
            (1, [space, inodes, 0, 0]) => Ok(Self::Subject(
                kind.subject(id),
                QuotaEdit::Deadlines {
                    space: NonZeroU64::new(space),
                    inodes: NonZeroU64::new(inodes),
                },
            )),
            (2, [space, inodes, 0, 0]) if id == 0 => {
                let seconds = |value| u32::try_from(value).map_err(|_| Error::MalformedEncoding);
                Ok(Self::Grace(
                    kind,
                    QuotaGrace {
                        space_seconds: seconds(space)?,
                        inode_seconds: seconds(inodes)?,
                    },
                ))
            }
            _ => Err(Error::MalformedEncoding),
        }
    }
}

/// Fixed request size of a project edit.
pub const PROJECT_EDIT_BYTES: usize = 8;

/// Serializes the presence of both fields independently of their values.
pub fn encode_project_edit(edit: ProjectEdit) -> [u8; PROJECT_EDIT_BYTES] {
    let mut bytes = [0; PROJECT_EDIT_BYTES];
    let tags = u32::from(edit.id.is_some())
        | match edit.inherit {
            None => 0,
            Some(false) => 2,
            Some(true) => 6,
        };
    fill(
        &mut bytes,
        [tags, edit.id.map_or(0, Ext4ProjectId::as_u32)]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    bytes
}

/// # Errors
/// Rejects an empty edit, unknown tags and a value for an absent project.
pub fn decode_project_edit(bytes: &[u8]) -> Result<ProjectEdit, Error> {
    if bytes.len() != PROJECT_EDIT_BYTES {
        return Err(Error::MalformedEncoding);
    }
    let tags = u32::from_le_bytes(field(bytes, 0)?);
    let id = u32::from_le_bytes(field(bytes, 4)?);
    let inherit = match tags >> 1 {
        0 => None,
        1 => Some(false),
        3 => Some(true),
        _ => return Err(Error::MalformedEncoding),
    };
    let id = match (tags & 1, id) {
        (1, id) => Some(Ext4ProjectId::from_u32(id)),
        (_, 0) if inherit.is_some() => None,
        _ => return Err(Error::MalformedEncoding),
    };
    Ok(ProjectEdit { id, inherit })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Errors
    /// Propagates rejection of a valid update.
    /// # Panics
    /// Every representable update must survive the boundary, and nothing else may.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "round trips are asserted separately from encoder rejection"
    )]
    fn updates_keep_domain_and_range() -> Result<(), Error> {
        let subject = QuotaKind::Project.subject(7);
        let limits = |soft, hard| {
            QuotaUpdate::Subject(
                subject,
                QuotaEdit::Limits {
                    space: space_limits(soft, hard),
                    inodes: inode_limits(0, MAX_LIMIT),
                },
            )
        };
        let deadlines = QuotaUpdate::Subject(
            QuotaKind::User.subject(u32::MAX),
            QuotaEdit::Deadlines {
                space: None,
                inodes: NonZeroU64::new(9),
            },
        );
        let grace = QuotaUpdate::Grace(
            QuotaKind::Group,
            QuotaGrace {
                space_seconds: u32::MAX,
                inode_seconds: 0,
            },
        );
        for update in [limits(5, MAX_LIMIT / 1024), deadlines, grace] {
            assert_eq!(QuotaUpdate::decode(&update.encode()?), Ok(update));
        }
        assert!(limits(MAX_LIMIT, 0).encode().is_err());
        let space = QuotaEdit::Space(QuotaSpaceLimits::default());
        assert!(QuotaUpdate::Subject(subject, space).encode().is_err());
        for (offset, value) in [(0, 3), (4, 3), (8, 1), (12, 1), (23, 0x80), (40, 1)] {
            let mut bytes = grace.encode()?;
            if let Some(byte) = bytes.get_mut(offset) {
                *byte = value;
            }
            assert!(QuotaUpdate::decode(&bytes).is_err(), "offset {offset}");
        }
        Ok(())
    }

    /// # Errors
    /// Propagates rejection of a complete page.
    /// # Panics
    /// A truncated record must not be reported as the end of the domain.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "decoded fields are asserted separately from page rejection"
    )]
    fn pages_hold_complete_records() -> Result<(), Error> {
        let grace = QuotaGrace {
            space_seconds: 1,
            inode_seconds: 2,
        };
        let mut page = [0; PAGE_HEADER_BYTES + RECORD_BYTES];
        let words = [9_u64, 4096, 2, 3, 0, 0, 5, 0, 8];
        fill(
            &mut page,
            encode_grace(grace)
                .into_iter()
                .chain(words.into_iter().flat_map(u64::to_le_bytes)),
        );
        let (decoded, mut records) = decode_page(&page)?;
        assert_eq!(decoded, grace);
        assert_eq!(
            records.next(),
            Some(Ok(ListedQuota {
                id: 9,
                space_used: 4096,
                inodes_used: 2,
                space: space_limits(3, 0),
                inodes: inode_limits(0, 5),
                space_deadline: None,
                inode_deadline: NonZeroU64::new(8),
            }))
        );
        assert!(records.next().is_none());
        assert!(
            page.get(..79)
                .is_some_and(|page| decode_page(page).is_err())
        );
        assert!(page.get(..7).is_some_and(|page| decode_page(page).is_err()));
        for subject in [
            QuotaKind::User.subject(0),
            QuotaKind::Project.subject(u32::MAX),
        ] {
            assert_eq!(decode_subject(&encode_subject(subject)), Ok(subject));
        }
        assert!(decode_subject(&[3, 0, 0, 0, 0, 0, 0, 0]).is_err());
        Ok(())
    }

    /// # Panics
    /// Omitted fields must stay distinguishable from an explicit zero or false.
    #[test]
    fn project_edits_name_only_changed_fields() {
        for (id, inherit) in [(Some(0), None), (None, Some(false)), (Some(9), Some(true))] {
            let edit = ProjectEdit {
                id: id.map(Ext4ProjectId::from_u32),
                inherit,
            };
            assert_eq!(decode_project_edit(&encode_project_edit(edit)), Ok(edit));
        }
        for invalid in [
            [0; 8],
            [2, 0, 0, 0, 1, 0, 0, 0],
            [4, 0, 0, 0, 0, 0, 0, 0],
            [9, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(decode_project_edit(&invalid).is_err());
        }
    }
}
