//! Selects which process a disk transfer is charged to.

use core::ffi::c_void;
use core::ptr::NonNull;

/// `Issuer` value reported while another top-level request encloses this one, as for paging that
/// Cache Manager issues on behalf of a copy. A direct request and the modified-page writer
/// report other values.
const NESTED_ISSUER: u32 = 2;

/// Native observation of one IRP on its issuing thread; mirrors `EXT4WIN_DISK_ORIGIN`.
///
/// Every process is borrowed and stays valid only while dispatch retains the IRP.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(super) struct DiskOrigin {
    /// Process the I/O Manager associates with the request.
    requestor: Option<NonNull<c_void>>,
    /// Process of the thread recorded in the IRP, absent for a system thread.
    request_user: Option<NonNull<c_void>>,
    /// Process of the thread that is dispatching the IRP.
    issuing: Option<NonNull<c_void>>,
    /// The same process, absent when that thread is a system thread.
    issuing_user: Option<NonNull<c_void>>,
    /// Relation of the thread's top-level request to this IRP.
    issuer: u32,
    /// Nonzero for paging I/O.
    paging: u8,
    /// Nonzero for a read.
    read: u8,
}

const _: () = assert!(
    size_of::<DiskOrigin>() == 40 && core::mem::offset_of!(DiskOrigin, issuer) == 32,
    "DiskOrigin must match EXT4WIN_DISK_ORIGIN"
);

impl DiskOrigin {
    /// Chooses the process charged for an ordinary dispatch.
    ///
    /// An inline page fault keeps its user origin, even inside a nested cached read. Other nested
    /// paging returns `None` because Cache Manager already charges the enclosing request. The
    /// modified-page writer has no enclosing charge and is attributed like any other request.
    pub(super) fn charged_process(&self) -> Option<NonNull<c_void>> {
        if self.paging != 0 {
            let faulting = self.request_user.or(self.issuing_user);
            if self.read != 0 && faulting.is_some() {
                return faulting;
            }
            if self.issuer == NESTED_ISSUER {
                return None;
            }
        }
        self.paging_file_process()
    }

    /// Chooses the process charged for a paging-file transfer, which no cached request encloses.
    pub(super) fn paging_file_process(&self) -> Option<NonNull<c_void>> {
        self.requestor.or(self.issuing)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a wrong attribution panics into the test harness, the only caller of these scenarios"
)]
mod tests {
    use super::*;

    /// Distinct process identities; the selection never dereferences them.
    static PROCESSES: [u8; 3] = [0; 3];

    /// Names one process identity.
    fn process(index: usize) -> Option<NonNull<c_void>> {
        PROCESSES
            .get(index)
            .map(|process| NonNull::from(process).cast())
    }

    /// A paging read nested in another request, with only system threads involved.
    fn nested_background_read() -> DiskOrigin {
        DiskOrigin {
            requestor: process(0),
            issuing: process(1),
            issuer: NESTED_ISSUER,
            paging: 1,
            read: 1,
            ..DiskOrigin::default()
        }
    }

    #[test]
    fn ordinary_requests_charge_the_requestor_before_the_issuing_thread() {
        let ordinary = DiskOrigin {
            paging: 0,
            request_user: process(2),
            ..nested_background_read()
        };
        assert_eq!(ordinary.charged_process(), process(0));
        let unassociated = DiskOrigin {
            requestor: None,
            ..ordinary
        };
        assert_eq!(unassociated.charged_process(), process(1));
    }

    #[test]
    fn nested_background_paging_is_left_to_cache_manager() {
        let nested = nested_background_read();
        assert_eq!(nested.charged_process(), None);
        for issuer in [0, 1] {
            let independent = DiskOrigin { issuer, ..nested };
            assert_eq!(independent.charged_process(), process(0));
        }
        let user_write = DiskOrigin {
            read: 0,
            request_user: process(2),
            issuing_user: process(1),
            ..nested
        };
        assert_eq!(user_write.charged_process(), None);
    }

    #[test]
    fn page_faults_keep_their_user_origin_inside_a_cached_read() {
        let dispatched = DiskOrigin {
            issuing_user: process(1),
            ..nested_background_read()
        };
        assert_eq!(dispatched.charged_process(), process(1));
        let recorded = DiskOrigin {
            request_user: process(2),
            ..dispatched
        };
        assert_eq!(recorded.charged_process(), process(2));
    }

    #[test]
    fn paging_file_transfers_are_never_left_uncharged() {
        assert_eq!(nested_background_read().paging_file_process(), process(0));
    }
}
