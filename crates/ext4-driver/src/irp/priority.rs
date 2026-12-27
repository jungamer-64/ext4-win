//! Urgency that lower-storage requests inherit from the Windows request they serve.

use wdk_sys::{_IO_PRIORITY_HINT, IO_PRIORITY_HINT};

/// Windows I/O priority, ordered from background to memory-manager critical.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct IoPriority(IO_PRIORITY_HINT);

impl IoPriority {
    /// Urgency of work that no single Windows request asked for.
    pub(crate) const NORMAL: Self = Self(_IO_PRIORITY_HINT::IoPriorityNormal);

    /// Accepts a native hint; one outside the documented range carries no urgency to preserve.
    pub(crate) fn from_native(hint: IO_PRIORITY_HINT) -> Self {
        if (_IO_PRIORITY_HINT::IoPriorityVeryLow.._IO_PRIORITY_HINT::MaxIoPriorityTypes)
            .contains(&hint)
        {
            Self(hint)
        } else {
            Self::NORMAL
        }
    }

    /// Lifts background urgency while other requests can be waiting for this one to finish.
    pub(crate) fn at_least_normal(self) -> Self {
        self.max(Self::NORMAL)
    }

    /// Returns the hint recorded in a private IRP.
    pub(crate) const fn as_native(self) -> IO_PRIORITY_HINT {
        self.0
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a wrong urgency panics into the test harness, the only caller of these scenarios"
)]
mod tests {
    use super::*;

    #[test]
    fn only_background_urgency_is_lifted_and_only_documented_hints_survive() {
        let background = IoPriority::from_native(_IO_PRIORITY_HINT::IoPriorityVeryLow);
        let critical = IoPriority::from_native(_IO_PRIORITY_HINT::IoPriorityCritical);
        assert_eq!(background.as_native(), _IO_PRIORITY_HINT::IoPriorityVeryLow);
        assert_eq!(background.at_least_normal(), IoPriority::NORMAL);
        assert_eq!(critical.at_least_normal(), critical);
        for hint in [-1, _IO_PRIORITY_HINT::MaxIoPriorityTypes] {
            assert_eq!(IoPriority::from_native(hint), IoPriority::NORMAL);
        }
    }
}
