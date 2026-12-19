//! Cancel-safe pending queues, terminal reservations and scheduler admission.

use super::*;

/// Selector borrowed only during a locked pending-queue traversal.
#[derive(Clone, Copy, Debug)]
pub(super) enum PendingIrpSelection<'scan> {
    /// Cleanup may cancel only eligible ordinary requests on its FILE_OBJECT.
    Cleanup(KernelFileObject),
    /// Admit work only from the class whose execution and notification reserves are available.
    Execution(ExecutionClass),
    /// Synchronous overflow scan retaining neither IRPs nor scheduler authority after removal.
    Writeback(&'scan WritebackOrder<'scan>),
}

/// A write must not overtake an earlier ordinary request on the same FILE_OBJECT.
/// Each ordinary queue entry can contribute at most one identity under the queue lock.
#[derive(Debug)]
pub(super) struct WritebackOrder<'scan> {
    /// Immutable during the sole actor's synchronous CSQ selection.
    scheduler: &'scan Scheduler,
    /// Earlier ordinary requests skipped during this traversal.
    earlier: [core::cell::Cell<Option<crate::irp::scheduler::HandleId>>; MAX_OPERATIONS],
}

impl WritebackOrder<'_> {
    /// The CSQ traverses in FIFO order. An ineligible write remains queued until its
    /// predecessor retires or ordinary service can install its handle dependency.
    fn select(
        &self,
        class: ExecutionClass,
        handle: Option<crate::irp::scheduler::HandleId>,
    ) -> bool {
        let Some(handle) = handle else { return false };
        match class {
            ExecutionClass::Ordinary => {
                for entry in &self.earlier {
                    if entry.get().is_none() || entry.get() == Some(handle) {
                        entry.set(Some(handle));
                        break;
                    }
                }
                false
            }
            ExecutionClass::Writeback => {
                self.scheduler.writeback_turn_available(handle)
                    && !self.earlier.iter().any(|entry| entry.get() == Some(handle))
            }
            _ => false,
        }
    }
}

impl PendingIrpSelection<'_> {
    /// Selects ordinary requests that Cleanup owns cancellation authority over.
    pub(super) const fn cleanup(file_object: KernelFileObject) -> Self {
        Self::Cleanup(file_object)
    }
}

/// Pending-queue admission rolled back on drop unless transferred to queue-owned bookkeeping.
#[derive(Debug)]
struct OperationReservation<'counter> {
    /// Counter retained by its borrow until rollback or queue publication.
    pending: &'counter AtomicUsize,
}

impl<'counter> OperationReservation<'counter> {
    /// Reserves one request in this independent pending queue budget.
    /// # Errors
    ///
    /// Returns [`DriverError::DeviceBusy`] when this finite pending queue budget is exhausted.
    pub(super) fn acquire(pending: &'counter AtomicUsize) -> DriverResult<Self> {
        pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(1)
                    .filter(|next| *next <= MAX_OPERATIONS)
            })
            .map_err(|_| DriverError::DeviceBusy)?;
        Ok(Self { pending })
    }

    /// Moves this reservation into queue-owned context bookkeeping.
    fn publish(self) {
        core::mem::forget(self);
    }
}

impl Drop for OperationReservation<'_> {
    fn drop(&mut self) {
        release_operation_reservation(self.pending);
    }
}

/// Releases one operation capacity unit.
pub(super) fn release_operation_reservation(admitted: &AtomicUsize) {
    if admitted.fetch_sub(1, Ordering::AcqRel) == 0 {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    }
}

/// CSQ insertion callback.
/// # Safety
///
/// `csq` must be the first field of a live reactor and `irp` an unlinked pending IRP.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue invokes this insertion callback with raw CSQ and IRP pointers under its lock"
)]
pub(super) unsafe extern "C" fn csq_insert_irp(csq: PIO_CSQ, irp: PIRP) {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    unsafe {
        // SAFETY: The CSQ calls insertion with its lock held and an unlinked live IRP.
        reactor.insert_irp(irp);
    }
}

/// CSQ removal callback.
/// # Safety
///
/// `irp` must currently be linked in this reactor's pending list under the CSQ lock.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue invokes this removal callback with raw CSQ and IRP pointers under its lock"
)]
pub(super) unsafe extern "C" fn csq_remove_irp(csq: PIO_CSQ, irp: PIRP) {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    unsafe {
        // SAFETY: The CSQ calls removal with its lock held and this IRP still linked.
        reactor.remove_irp(irp);
    }
}

/// CSQ FIFO peek callback.
/// # Safety
///
/// A non-null `irp` must be linked in this queue and `context` is an optional FILE_OBJECT key.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue invokes this peek callback with raw CSQ, IRP and context pointers under its lock"
)]
pub(super) unsafe extern "C" fn csq_peek_next_irp(csq: PIO_CSQ, irp: PIRP, context: PVOID) -> PIRP {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    unsafe {
        // SAFETY: The CSQ holds the queue lock and validates the optional starting IRP.
        reactor.peek_next_irp(irp, context)
    }
}

/// CSQ spin-lock acquisition callback.
/// # Safety
///
/// `irql` must point to writable saved-IRQL storage supplied by the I/O Manager.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue invokes this lock callback with raw CSQ and IRQL storage pointers"
)]
pub(super) unsafe extern "C" fn csq_acquire_lock(csq: PIO_CSQ, irql: wdk_sys::PKIRQL) {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let Some(irql) = (unsafe {
        // SAFETY: The CSQ framework supplies writable storage for this callback.
        irql.as_mut()
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    *irql = unsafe {
        // SAFETY: Stable reactor-owned lock.
        ffi::KeAcquireSpinLockRaiseToDpc(reactor.lock.get())
    };
}

/// CSQ spin-lock release callback.
/// # Safety
///
/// `irql` must be the value returned by the matching acquisition callback.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue invokes this unlock callback with the raw CSQ pointer and saved IRQL"
)]
pub(super) unsafe extern "C" fn csq_release_lock(csq: PIO_CSQ, irql: wdk_sys::KIRQL) {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    unsafe {
        // SAFETY: Releases the matching CSQ acquisition.
        ffi::KeReleaseSpinLock(reactor.lock.get(), irql);
    }
}

/// CSQ cancellation callback owning terminal completion of one never-started IRP.
/// # Safety
///
/// The CSQ framework must have atomically removed `irp` before invoking this callback.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the cancel-safe queue hands an exclusively removed canceled IRP to this callback as a raw pointer"
)]
pub(super) unsafe extern "C" fn csq_complete_canceled_irp(csq: PIO_CSQ, irp: PIRP) {
    let Some(reactor) = (unsafe {
        // SAFETY: Native initialization binds this callback to the first-field CSQ.
        reactor_from_csq(csq)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    let owned = unsafe {
        // SAFETY: The CSQ removed this live IRP exclusively before invoking cancellation.
        OwnedIrp::from_queued_raw(
            reactor.device,
            irp,
            #[cfg(not(test))]
            crate::irp::notification::IrpNotification::Dispatch,
        )
    };
    release_operation_reservation(reactor.pending_budget(owned.execution_class()));
    let _status = owned.prepare_cancelled().notify();
}

/// Recovers a reactor from its first-field CSQ pointer.
/// # Safety
///
/// `csq` must identify a live reactor initialized by `CompletionReactor::initialize_at`.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "CSQ callbacks receive only the embedded IO_CSQ address, so the reactor is recovered from its repr(C) first field"
)]
unsafe fn reactor_from_csq<'reactor>(csq: PIO_CSQ) -> Option<&'reactor CompletionReactor> {
    let reactor = NonNull::new(csq.cast::<CompletionReactor>())?;
    Some(unsafe {
        // SAFETY: `repr(C)` first-field layout makes both addresses identical.
        reactor.as_ref()
    })
}

/// Initializes one intrusive list head.
/// # Safety
///
/// `head` must point to exclusive writable storage that remains live for the list lifetime.
#[expect(
    unsafe_code,
    reason = "the pending list is an intrusive LIST_ENTRY chain whose head self-links are written through raw pointers"
)]
pub(super) unsafe fn initialize_list_head(head: PLIST_ENTRY) {
    unsafe {
        // SAFETY: Caller supplies writable stable storage; retaining the raw pointer keeps
        // both self-links usable by later list operations without a whole-node reborrow.
        (*head).Flink = head;
    };
    unsafe {
        // SAFETY: The same exclusive storage owns the backward self-link.
        (*head).Blink = head;
    }
}

/// Returns whether one initialized intrusive list is empty.
/// # Safety
///
/// `head` must identify a live initialized list protected against concurrent mutation.
#[expect(
    unsafe_code,
    reason = "observes an intrusive LIST_ENTRY head through its raw link pointer"
)]
pub(super) unsafe fn list_is_empty(head: PLIST_ENTRY) -> bool {
    unsafe {
        // SAFETY: Caller retains the initialized head for this single pointer observation.
        (*head).Flink == head
    }
}

/// Removes and returns the head entry of a nonempty intrusive list.
/// # Safety
///
/// `head` must identify a live initialized list whose owning lock is held by the caller.
#[expect(
    unsafe_code,
    reason = "unlinks the first node of an intrusive LIST_ENTRY chain under a lock that only the caller holds"
)]
pub(super) unsafe fn remove_head_list(head: PLIST_ENTRY) -> Option<NonNull<LIST_ENTRY>> {
    let entry = unsafe {
        // SAFETY: Caller holds the list's owning lock.
        (*head).Flink
    };
    if entry == head {
        return None;
    }
    unsafe {
        // SAFETY: `entry` is the first linked node under the caller-held list lock.
        remove_entry_list(entry);
    }
    NonNull::new(entry)
}

/// Inserts an unlinked entry at one intrusive list tail.
/// # Safety
///
/// The caller must hold the list lock; both pointers must be live and `entry` must be unlinked.
#[expect(
    unsafe_code,
    reason = "links a node into an intrusive LIST_ENTRY chain whose tail may alias the head, under a lock the caller holds"
)]
pub(super) unsafe fn insert_tail_list(head: PLIST_ENTRY, entry: PLIST_ENTRY) {
    let previous = unsafe {
        // SAFETY: The caller holds the initialized list's lock. Its tail may be the head itself.
        (*head).Blink
    };
    unsafe {
        // SAFETY: The caller exclusively supplies this unlinked node, distinct from the head.
        (*entry).Flink = head;
    };
    unsafe {
        // SAFETY: The same unlinked node owns its backward link.
        (*entry).Blink = previous;
    }
    unsafe {
        // SAFETY: Previous is the live tail of the same initialized list.
        (*previous).Flink = entry;
    }
    unsafe {
        // SAFETY: The locked head remains writable even when `previous` aliases it.
        (*head).Blink = entry;
    }
}

/// Removes one entry from its initialized intrusive list.
/// # Safety
///
/// The caller must hold the list lock and `entry` must be a live linked member.
#[expect(
    unsafe_code,
    reason = "unlinks a node from an intrusive LIST_ENTRY chain by rewriting both neighbors' raw links under the caller's lock"
)]
unsafe fn remove_entry_list(entry: PLIST_ENTRY) {
    let previous = unsafe {
        // SAFETY: Entry remains linked under its owning lock; no node reference invalidates links.
        (*entry).Blink
    };
    let next = unsafe {
        // SAFETY: The same locked entry retains its initialized forward link.
        (*entry).Flink
    };
    unsafe {
        // SAFETY: Previous remains live in the same locked list.
        (*previous).Flink = next;
    }
    unsafe {
        // SAFETY: Next remains live in the same locked list.
        (*next).Blink = previous;
    }
    unsafe {
        // SAFETY: Removal now uniquely owns the detached entry for self-link initialization.
        initialize_list_head(entry);
    }
}

/// Embedded pending-list entry for one top-level IRP.
/// # Safety
///
/// A non-null `irp` must be live and exclusively retained by the CSQ operation.
#[expect(
    unsafe_code,
    reason = "projects the IRP's embedded list entry by raw field address so cancellation-owned fields stay unborrowed"
)]
pub(super) unsafe fn irp_list_entry(irp: PIRP) -> Option<PLIST_ENTRY> {
    let irp = NonNull::new(irp)?;
    let entry = unsafe {
        // SAFETY: CSQ ownership retains this IRP allocation and its in-bounds list entry. The
        // projection creates no reference to fields independently accessed by cancellation.
        irp.byte_add(IRP_LIST_ENTRY_OFFSET)
    };
    Some(entry.cast().as_ptr())
}

/// Byte offset of `IRP.Tail.Overlay.ListEntry`.
const IRP_LIST_ENTRY_OFFSET: usize = core::mem::offset_of!(wdk_sys::IRP, Tail)
    + core::mem::offset_of!(wdk_sys::_IRP__bindgen_ty_4__bindgen_ty_1, __bindgen_anon_2)
    + core::mem::offset_of!(
        wdk_sys::_IRP__bindgen_ty_4__bindgen_ty_1__bindgen_ty_2,
        ListEntry
    );

/// Recovers an IRP from its embedded pending-list entry.
/// # Safety
///
/// `entry` must be the embedded list node of a live WDK IRP.
#[expect(
    unsafe_code,
    reason = "recovers the IRP from its embedded list entry by containing-record pointer conversion"
)]
pub(super) unsafe fn irp_from_list_entry(entry: PLIST_ENTRY) -> PIRP {
    entry
        .cast::<u8>()
        .wrapping_sub(IRP_LIST_ENTRY_OFFSET)
        .cast::<wdk_sys::IRP>()
}

/// Tests one queued IRP against the synchronous selector under the CSQ lock.
/// # Safety
///
/// `irp` must be a live queued IRP whose context cannot change while the queue lock is held.
#[expect(
    unsafe_code,
    reason = "selection compares the context published in a queued IRP's raw driver slot while the queue lock retains it"
)]
unsafe fn queued_irp_matches_context(irp: PIRP, context: PVOID) -> bool {
    let Some(irp) = (unsafe {
        // SAFETY: The caller retains the live queued IRP for this context observation.
        KernelIrp::from_raw(irp)
    }) else {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
    };
    if context.is_null() {
        return unsafe {
            // SAFETY: Queue membership retains the published context throughout this comparison.
            irp.published_queue_context_matches(core::ptr::null_mut(), false, |_, _| true)
        };
    }
    let selection = unsafe {
        // SAFETY: `remove_next_irp` lends this exact selector for the synchronous CSQ traversal.
        &*context.cast::<PendingIrpSelection<'_>>()
    };
    match selection {
        PendingIrpSelection::Cleanup(file_object) => unsafe {
            // SAFETY: The queue lock retains the captured request throughout this comparison.
            irp.published_queue_context_matches(file_object.as_ptr().cast(), true, |_, _| true)
        },
        PendingIrpSelection::Execution(class) => unsafe {
            // SAFETY: The queue lock retains the captured execution class throughout selection.
            irp.published_queue_context_matches(core::ptr::null_mut(), false, |request, _| {
                class.accepts(request)
            })
        },
        PendingIrpSelection::Writeback(order) => unsafe {
            // SAFETY: The synchronous selection and queue lock retain the order and the capture.
            irp.published_queue_context_matches(core::ptr::null_mut(), false, |class, handle| {
                order.select(class, handle)
            })
        },
    }
}

impl CompletionReactor {
    /// Returns the embedded CSQ address.
    #[cfg(not(test))]
    pub(super) fn csq_ptr(&self) -> PIO_CSQ {
        core::ptr::addr_of!(self.csq).cast_mut()
    }

    /// Captures a request under the device owner's dispatch lease and emits its admission event.
    pub(crate) fn receive(&self, received: ReceivedIrp, major: DispatchMajor) -> NTSTATUS {
        if self.state() != ReactorState::Running {
            return received.complete_result(Err(DriverError::InvalidDeviceRequest));
        }
        let pending = match PendingIrp::capture(received, major) {
            Ok(pending) => pending,
            Err(status) => return status,
        };
        let class = pending.execution_class();
        let reservation = if class == ExecutionClass::Finalization {
            None
        } else {
            match OperationReservation::acquire(self.pending_budget(class)) {
                Ok(reservation) => Some(reservation),
                Err(error) => return pending.reject(error),
            }
        };
        let status = pending.dispatch_status();
        self.enqueue(pending, reservation, class);
        status
    }

    /// Removes and completes every queued ordinary request for one FILE_OBJECT.
    #[expect(
        unsafe_code,
        reason = "removes pending IRPs for a closing FILE_OBJECT through the native cancel-safe queue"
    )]
    pub(super) fn cancel_pending_ordinary(&self, file_object: KernelFileObject) {
        let selection = PendingIrpSelection::cleanup(file_object);
        loop {
            let irp = self.remove_next_irp(Some(&selection));
            if irp.is_null() {
                return;
            }
            let owned = unsafe {
                // SAFETY: CSQ removal returned this live IRP with exclusive queue ownership.
                OwnedIrp::from_queued_raw(
                    self.device,
                    irp,
                    #[cfg(not(test))]
                    crate::irp::notification::IrpNotification::Deferred(NonNull::from(self)),
                )
            };
            release_operation_reservation(self.pending_budget(owned.execution_class()));
            let _status = owned.prepare_cancelled().notify();
        }
    }

    /// Queues finalization on the separate terminal FIFO and other requests on the CSQ, then wakes
    /// the reactor for admission.
    #[expect(
        unsafe_code,
        reason = "enqueueing moves a raw IRP into the native cancel-safe queue or the lock-protected terminal FIFO"
    )]
    fn enqueue(
        &self,
        pending: PendingIrp,
        reservation: Option<OperationReservation<'_>>,
        class: ExecutionClass,
    ) {
        let irp = pending.publish();
        if let Some(reservation) = reservation {
            reservation.publish();
        }
        if class == ExecutionClass::Finalization {
            self.terminal_pending.fetch_add(1, Ordering::AcqRel);
            #[cfg(not(test))]
            let queue_lock = self.lock_queues();
            let entry = unsafe {
                // SAFETY: Pending ownership retains this live IRP and its unlinked node.
                irp_list_entry(irp)
            }
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            unsafe {
                // SAFETY: The queue lock owns transfer of this unlinked IRP into the terminal FIFO.
                insert_tail_list(self.terminal_head.get(), entry);
            }
            #[cfg(not(test))]
            drop(queue_lock);
            self.wake();
            return;
        }
        #[cfg(not(test))]
        unsafe {
            // SAFETY: Context and reservation ownership transfer before CSQ insertion; inline
            // cancellation may consume the IRP, so it is not touched afterward.
            ffi::IoCsqInsertIrp(
                self.csq_ptr(),
                irp,
                core::ptr::null_mut::<wdk_sys::IO_CSQ_IRP_CONTEXT>(),
            );
        }
        #[cfg(test)]
        unsafe {
            // SAFETY: The isolated test queue owns this live unlinked fixture IRP.
            self.insert_irp(irp);
        }
        self.wake();
    }

    /// Removes a matching CSQ request. The non-cancellable terminal FIFO is separate.
    #[expect(
        unsafe_code,
        reason = "removal takes the next raw IRP from the native cancel-safe queue, or from the test list under the test reactor"
    )]
    pub(super) fn remove_next_irp(&self, selection: Option<&PendingIrpSelection<'_>>) -> PIRP {
        let context = selection.map_or(core::ptr::null_mut(), |selection| {
            core::ptr::from_ref(selection).cast_mut().cast::<c_void>()
        });
        #[cfg(not(test))]
        unsafe {
            // SAFETY: The CSQ serializes removal with insertion and cancellation.
            ffi::IoCsqRemoveNextIrp(self.csq_ptr(), context)
        }
        #[cfg(test)]
        {
            let irp = unsafe {
                // SAFETY: The isolated test reactor serializes its pending-list access.
                self.peek_next_irp(core::ptr::null_mut(), context)
            };
            if !irp.is_null() {
                unsafe {
                    // SAFETY: The preceding peek returned this still-linked fixture IRP.
                    self.remove_irp(irp);
                }
            }
            irp
        }
    }

    /// Inserts one IRP at the pending FIFO tail while the CSQ lock is held.
    /// # Safety
    ///
    /// The caller must hold the queue lock and `irp` must be live and currently unlinked.
    #[expect(
        unsafe_code,
        reason = "inserts a raw IRP's intrusive list entry into the locked pending list on behalf of the CSQ callback"
    )]
    unsafe fn insert_irp(&self, irp: PIRP) {
        let Some(entry) = (unsafe {
            // SAFETY: The caller retains exclusive queue ownership of this live IRP.
            irp_list_entry(irp)
        }) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        unsafe {
            // SAFETY: The queue lock protects the initialized head and unlinked entry.
            insert_tail_list(self.pending_head.get(), entry);
        }
    }

    /// Removes one pending IRP while the CSQ lock is held.
    /// # Safety
    ///
    /// The caller must hold the queue lock and `irp` must be live and linked in this queue.
    #[expect(
        unsafe_code,
        reason = "removes a raw IRP's intrusive list entry from the locked pending list on behalf of the CSQ callback"
    )]
    unsafe fn remove_irp(&self, irp: PIRP) {
        let Some(entry) = (unsafe {
            // SAFETY: The caller retains exclusive queue ownership of this linked IRP.
            irp_list_entry(irp)
        }) else {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
        };
        unsafe {
            // SAFETY: The queue lock protects the linked entry and its neighbors.
            remove_entry_list(entry);
        }
    }

    /// Finds the next pending IRP matching an optional FILE_OBJECT identity.
    /// # Safety
    ///
    /// The caller must hold the queue lock; a non-null `irp` must be live and linked in this queue.
    #[expect(
        unsafe_code,
        reason = "walks the locked intrusive pending list through raw IRP list entries on behalf of the CSQ peek callback"
    )]
    unsafe fn peek_next_irp(&self, irp: PIRP, context: PVOID) -> PIRP {
        let head = self.pending_head.get();
        let mut entry = if irp.is_null() {
            unsafe {
                // SAFETY: Initialized list is held under the CSQ lock.
                (*head).Flink
            }
        } else {
            let Some(entry) = (unsafe {
                // SAFETY: The caller proves this non-null IRP is live and linked.
                irp_list_entry(irp)
            }) else {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            };
            unsafe {
                // SAFETY: The supplied IRP remains linked under the CSQ lock.
                (*entry).Flink
            }
        };
        while entry != head {
            let candidate = unsafe {
                // SAFETY: `entry` is a live IRP list node protected by the queue lock.
                irp_from_list_entry(entry)
            };
            if unsafe {
                // SAFETY: The same queue ownership retains the candidate and its context.
                queued_irp_matches_context(candidate, context)
            } {
                return candidate;
            }
            entry = unsafe {
                // SAFETY: Current entry remains linked under the CSQ lock.
                (*entry).Flink
            };
        }
        core::ptr::null_mut()
    }

    /// Chooses the finite pending budget while terminal lifetime supplies its own bound.
    pub(super) fn pending_budget(&self, class: ExecutionClass) -> &AtomicUsize {
        match class {
            ExecutionClass::Ordinary => &self.ordinary_pending,
            ExecutionClass::Writeback => &self.writeback_pending,
            ExecutionClass::Release => &self.release_pending,
            ExecutionClass::Verification => &self.verification_pending,
            ExecutionClass::Paging => &self.paging_pending,
            ExecutionClass::Finalization => &self.terminal_pending,
        }
    }

    /// Removes one non-cancellable handle-finalization request under the queue lock.
    #[expect(
        unsafe_code,
        reason = "the shared native queue lock grants exclusive terminal FIFO ownership"
    )]
    pub(super) fn remove_terminal_irp(&self) -> PIRP {
        #[cfg(not(test))]
        let queue_lock = self.lock_queues();
        let node = unsafe {
            // SAFETY: Native lock or isolated single-threaded fixture owns this terminal FIFO.
            remove_head_list(self.terminal_head.get())
        };
        #[cfg(not(test))]
        drop(queue_lock);
        node.map_or(core::ptr::null_mut(), |node| unsafe {
            // SAFETY: This removed node belongs to one uniquely owned pending IRP.
            irp_from_list_entry(node.as_ptr())
        })
    }

    /// Ordinary service consumes the shared FIFO first. Under oplock pressure only a
    /// runnable write or flush may borrow the independent writeback notification and slot.
    pub(super) fn remove_for_execution(&self, class: ExecutionClass) -> PIRP {
        match class {
            ExecutionClass::Finalization => self.remove_terminal_irp(),
            ExecutionClass::Writeback => self.with_scheduler(|scheduler| {
                if !scheduler.has_oplock_wait() {
                    return core::ptr::null_mut();
                }
                let order = WritebackOrder {
                    scheduler,
                    earlier: [const { core::cell::Cell::new(None) }; MAX_OPERATIONS],
                };
                self.remove_next_irp(Some(&PendingIrpSelection::Writeback(&order)))
            }),
            _ => self.remove_next_irp(Some(&PendingIrpSelection::Execution(class))),
        }
    }

    /// Associates native accounting and cancellation with the exact reserved execution slot.
    #[cfg(not(test))]
    fn bind_active_irp(
        &self,
        index: usize,
        class: ExecutionClass,
        mut owned: OwnedIrp,
    ) -> OwnedIrp {
        let accounting = owned.take_disk_accounting();
        self.with_slots(|slots| {
            let slot = slots.payloads.get_mut(index).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            if slot.disk_accounting.is_some() {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            slot.disk_accounting = Some(accounting);
        });
        if class != ExecutionClass::Finalization {
            let envelope = self.cancel_envelopes.get(index).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            owned.install_active_cancellation(NonNull::from(envelope));
        }
        owned
    }

    /// Admits queued IRPs while their class has capacity. Native workers reserve notification
    /// before removal. The synchronous host actor delivers completions inline.
    pub(super) fn admit_pending_requests(&self) -> bool {
        self.admit_pending_requests_at(crate::kernel::time::current_ext4_timestamp)
    }

    /// Offers the ordinary lane before its available slots can be refilled by a continuous FIFO.
    #[expect(
        unsafe_code,
        reason = "removal from either queue gives the actor one live IRP to pair with its pre-reserved worker notification"
    )]
    pub(super) fn admit_pending_requests_at(
        &self,
        timestamp: impl Fn() -> DriverResult<ext4_core::Ext4Timestamp>,
    ) -> bool {
        if self.state() != ReactorState::Running {
            self.with_scheduler(Scheduler::begin_drain);
        }
        let mut admitted_any = false;
        for class in [
            ExecutionClass::Finalization,
            ExecutionClass::Verification,
            ExecutionClass::Release,
            ExecutionClass::Paging,
            ExecutionClass::Ordinary,
            ExecutionClass::Writeback,
        ] {
            if class == ExecutionClass::Ordinary {
                // Finalization, verification, release and paging have already been offered
                // their own capacity; Ready reclaim takes at most one ordinary vacancy.
                admitted_any |= self.maintain_retained_reclaim(&timestamp);
            }
            if class == ExecutionClass::Writeback
                && self.writeback_pending.load(Ordering::Acquire) == 0
            {
                continue;
            }
            while self.with_scheduler(|scheduler| scheduler.available(class)) {
                #[cfg(not(test))]
                let notification = match self.notifications.reserve(&self.completion_rundown, class)
                {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let irp = self.remove_for_execution(class);
                if irp.is_null() {
                    break;
                }
                admitted_any = true;
                let owned = unsafe {
                    // SAFETY: Removal transfers exclusive ownership of this live IRP and its capture.
                    OwnedIrp::from_queued_raw(
                        self.device,
                        irp,
                        #[cfg(not(test))]
                        crate::irp::notification::IrpNotification::Worker(notification),
                    )
                };
                // Ordinary service can remove a writeback capture. Its queue reservation
                // always belongs to the captured class, independent of the execution slot.
                release_operation_reservation(self.pending_budget(owned.execution_class()));
                let index = self.reserve_active_slot(class).unwrap_or_else(|_| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                #[cfg(not(test))]
                let owned = self.bind_active_irp(index, class, owned);
                let Some(completion) = self.admit_at(index, owned) else {
                    continue;
                };
                self.retire_cancel_slot(index);
                #[cfg(not(test))]
                self.release_disk_accounting(index);
                let identity = self
                    .with_scheduler(|scheduler| scheduler.identity(index))
                    .unwrap_or_else(|| {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                    });
                if !self.with_scheduler(|scheduler| scheduler.complete(identity)) {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
                }
                let _status = completion.notify();
            }
        }
        admitted_any
    }
}
