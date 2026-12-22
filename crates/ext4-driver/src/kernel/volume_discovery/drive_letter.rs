//! Drive-letter assignment policy for a recognized Linux data volume.
//!
//! Mount Manager owns the namespace and its persistent database. This policy decides when to
//! ask it for a letter, which letter to try, and which replies end the attempt.

use wdk_sys::{
    NTSTATUS, STATUS_DEVICE_DATA_ERROR, STATUS_DEVICE_NOT_READY, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_TOO_MANY_NAMES,
};

/// Pauses admitted before an unregistered arrival is reported as not ready.
const REGISTRATION_PAUSES: u32 = 40;

/// Length of each registration pause.
const REGISTRATION_PAUSE_MILLISECONDS: u32 = 50;

/// System-wide automount policy, which governs every letter request made by discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AutoMount {
    /// New volumes must not receive a letter automatically.
    Disabled,
    /// New volumes may receive a letter automatically.
    Enabled,
}

impl AutoMount {
    /// Decodes the state reported by Mount Manager.
    /// # Errors
    /// A state other than the two defined ones is a device data error, not a default policy.
    pub(super) const fn decode(state: u32) -> Result<Self, NTSTATUS> {
        match state {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::Enabled),
            _ => Err(STATUS_DEVICE_DATA_ERROR),
        }
    }
}

/// Upper-case ASCII drive letter, the only form Mount Manager accepts in a link name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DriveLetter(u8);

impl DriveLetter {
    /// Letters discovery may claim itself; A and B stay conventional floppy names.
    fn candidates() -> impl Iterator<Item = Self> {
        (b'C'..=b'Z').map(Self)
    }

    /// Character used by the native link-name encoder.
    pub(super) const fn ascii(self) -> u8 {
        self.0
    }
}

/// Outcome of asking Mount Manager to retain or choose a letter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NextLetter {
    /// The volume already had a letter or has just received one.
    Present,
    /// The request succeeded without a letter, as for a volume once classified as hidden.
    Absent,
}

impl NextLetter {
    /// Decodes the reply's assignment flag and letter.
    /// # Errors
    /// A letter outside A through Z, or an assignment without a letter, is a device data error.
    pub(super) const fn decode(assigned: bool, letter: u8) -> Result<Self, NTSTATUS> {
        match (assigned, letter) {
            (_, b'A'..=b'Z') => Ok(Self::Present),
            (false, 0) => Ok(Self::Absent),
            _ => Err(STATUS_DEVICE_DATA_ERROR),
        }
    }
}

/// Waits until Mount Manager lists the volume. An interface can be enabled before its arrival is
/// processed, and a link created in that window would purge the volume's recorded letter.
/// `query` returns the number of names listed for the volume; `pause` ends early on shutdown.
/// # Errors
/// Only absence is retried. Exhausting the pauses reports `STATUS_DEVICE_NOT_READY`; any other
/// query failure and an interrupted pause are returned unchanged.
pub(super) fn await_registration(
    mut query: impl FnMut() -> Result<u32, NTSTATUS>,
    mut pause: impl FnMut(u32) -> Result<(), NTSTATUS>,
) -> Result<(), NTSTATUS> {
    let mut pauses = 0..REGISTRATION_PAUSES;
    loop {
        match query() {
            Ok(0) | Err(STATUS_INVALID_PARAMETER | STATUS_OBJECT_NAME_NOT_FOUND) => {}
            Ok(_) => return Ok(()),
            Err(status) => return Err(status),
        }
        if pauses.next().is_none() {
            return Err(STATUS_DEVICE_NOT_READY);
        }
        pause(REGISTRATION_PAUSE_MILLISECONDS)?;
    }
}

/// Gives a registered volume a letter when automount permits it. Mount Manager chooses first.
/// Creating a link can take over the name of an offline volume, so letters `recorded` in the
/// persistent database are skipped as well as those that `create` finds in active use.
/// # Errors
/// Only `STATUS_OBJECT_NAME_COLLISION` from `create` advances to the next letter. Any other
/// failure may have taken effect and is returned without trying another letter. Exhausting the
/// letters reports `STATUS_TOO_MANY_NAMES`.
pub(super) fn assign(
    auto_mount: AutoMount,
    next: impl FnOnce() -> Result<NextLetter, NTSTATUS>,
    mut recorded: impl FnMut(DriveLetter) -> Result<bool, NTSTATUS>,
    mut create: impl FnMut(DriveLetter) -> Result<(), NTSTATUS>,
) -> Result<(), NTSTATUS> {
    if auto_mount == AutoMount::Disabled || next()? == NextLetter::Present {
        return Ok(());
    }
    for letter in DriveLetter::candidates() {
        if recorded(letter)? {
            continue;
        }
        match create(letter) {
            Err(STATUS_OBJECT_NAME_COLLISION) => {}
            outcome => return outcome,
        }
    }
    Err(STATUS_TOO_MANY_NAMES)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "each assignment scenario reports a mismatch by panicking into the test harness, which is its only caller"
)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use wdk_sys::{
        STATUS_ACCESS_DENIED, STATUS_CANCELLED, STATUS_INFO_LENGTH_MISMATCH, STATUS_IO_TIMEOUT,
    };

    /// Runs registration against scripted replies whose last entry repeats, counting pauses.
    fn registration(
        replies: &[Result<u32, NTSTATUS>],
        paused: Result<(), NTSTATUS>,
    ) -> (Result<(), NTSTATUS>, u32) {
        let mut pauses = 0_u32;
        let mut replies = replies.iter().copied();
        let mut last = Ok(0);
        let outcome = await_registration(
            || {
                last = replies.next().unwrap_or(last);
                last
            },
            |_| {
                pauses = pauses.saturating_add(1);
                paused
            },
        );
        (outcome, pauses)
    }

    /// Assigns with fixed replies, returning the outcome and every letter whose link was tried.
    fn assignment(
        next: Result<NextLetter, NTSTATUS>,
        recorded: impl Fn(u8) -> Result<bool, NTSTATUS>,
        create: impl Fn(u8) -> Result<(), NTSTATUS>,
    ) -> (Result<(), NTSTATUS>, Vec<u8>) {
        let mut tried = Vec::new();
        let outcome = assign(
            AutoMount::Enabled,
            || next,
            |letter| recorded(letter.ascii()),
            |letter| {
                tried.push(letter.ascii());
                create(letter.ascii())
            },
        );
        (outcome, tried)
    }

    #[test]
    fn registration_retries_only_absence_and_stops_with_its_owner() {
        assert_eq!(registration(&[Ok(1)], Ok(())), (Ok(()), 0));
        let late = [
            Err(STATUS_INVALID_PARAMETER),
            Err(STATUS_OBJECT_NAME_NOT_FOUND),
            Ok(0),
            Ok(2),
        ];
        assert_eq!(registration(&late, Ok(())), (Ok(()), 3));
        assert_eq!(
            registration(&[Ok(0)], Ok(())),
            (Err(STATUS_DEVICE_NOT_READY), REGISTRATION_PAUSES)
        );
        assert_eq!(
            registration(&[Ok(0)], Err(STATUS_CANCELLED)),
            (Err(STATUS_CANCELLED), 1)
        );
        assert_eq!(
            registration(&[Err(STATUS_INFO_LENGTH_MISMATCH)], Ok(())),
            (Err(STATUS_INFO_LENGTH_MISMATCH), 0)
        );
    }

    #[test]
    fn disabled_automount_requests_nothing() {
        let mut requests = 0_u32;
        let outcome = assign(
            AutoMount::Disabled,
            || {
                requests = requests.saturating_add(1);
                Ok(NextLetter::Absent)
            },
            |_| Ok(false),
            |_| Err(STATUS_ACCESS_DENIED),
        );
        assert_eq!((outcome, requests), (Ok(()), 0));
    }

    #[test]
    fn a_letter_chosen_by_mount_manager_is_kept() {
        let present = assignment(Ok(NextLetter::Present), |_| Ok(false), |_| Ok(()));
        assert_eq!(present, (Ok(()), Vec::new()));
        let unacknowledged = assignment(Err(STATUS_IO_TIMEOUT), |_| Ok(false), |_| Ok(()));
        assert_eq!(unacknowledged, (Err(STATUS_IO_TIMEOUT), Vec::new()));
    }

    #[test]
    fn explicit_assignment_skips_recorded_and_colliding_letters() {
        let (outcome, tried) = assignment(
            Ok(NextLetter::Absent),
            |letter| Ok(letter <= b'D'),
            |letter| match letter {
                b'E' => Err(STATUS_OBJECT_NAME_COLLISION),
                _ => Ok(()),
            },
        );
        assert_eq!((outcome, tried.as_slice()), (Ok(()), b"EF".as_slice()));
    }

    #[test]
    fn exhaustion_covers_c_through_z() {
        let collided = assignment(
            Ok(NextLetter::Absent),
            |_| Ok(false),
            |_| Err(STATUS_OBJECT_NAME_COLLISION),
        );
        assert_eq!(collided.0, Err(STATUS_TOO_MANY_NAMES));
        assert_eq!(collided.1.as_slice(), b"CDEFGHIJKLMNOPQRSTUVWXYZ");
        let recorded = assignment(Ok(NextLetter::Absent), |_| Ok(true), |_| Ok(()));
        assert_eq!(recorded, (Err(STATUS_TOO_MANY_NAMES), Vec::new()));
    }

    #[test]
    fn an_uncertain_failure_tries_no_other_letter() {
        let created = assignment(
            Ok(NextLetter::Absent),
            |_| Ok(false),
            |_| Err(STATUS_IO_TIMEOUT),
        );
        assert_eq!(
            (created.0, created.1.as_slice()),
            (Err(STATUS_IO_TIMEOUT), b"C".as_slice())
        );
        let unread = assignment(
            Ok(NextLetter::Absent),
            |_| Err(STATUS_ACCESS_DENIED),
            |_| Ok(()),
        );
        assert_eq!(unread, (Err(STATUS_ACCESS_DENIED), Vec::new()));
    }

    #[test]
    fn undefined_replies_are_not_policy() {
        assert_eq!(AutoMount::decode(0), Ok(AutoMount::Disabled));
        assert_eq!(AutoMount::decode(1), Ok(AutoMount::Enabled));
        assert_eq!(AutoMount::decode(2), Err(STATUS_DEVICE_DATA_ERROR));
        assert_eq!(NextLetter::decode(false, b'X'), Ok(NextLetter::Present));
        assert_eq!(NextLetter::decode(true, b'H'), Ok(NextLetter::Present));
        assert_eq!(NextLetter::decode(false, 0), Ok(NextLetter::Absent));
        assert_eq!(NextLetter::decode(true, 0), Err(STATUS_DEVICE_DATA_ERROR));
        assert_eq!(
            NextLetter::decode(false, b'c'),
            Err(STATUS_DEVICE_DATA_ERROR)
        );
    }
}
