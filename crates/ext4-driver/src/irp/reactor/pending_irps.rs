//! Cancel-safe pending queues, terminal reservations and scheduler admission.

use super::*;

/// Service order across the terminal FIFO and the pending FIFO.
const ADMISSION_ORDER: [ExecutionClass; 6] = [
    ExecutionClass::Finalization,
    ExecutionClass::Verification,
    ExecutionClass::Release,
    ExecutionClass::Paging,
    ExecutionClass::Ordinary,
    ExecutionClass::Writeback,
];

/// Selection retained only during one actor-owned FIFO traversal.
#[derive(Clone, Copy, Debug)]
pub(super) enum PendingIrpSelection<'scan> {
    /// Native cancellation took the pending route before admission.
    Cancelled,
    /// No waiting request can enter execution after drain.
    Drain,
    /// Cleanup may cancel only eligible ordinary requests on its FILE_OBJECT.
    Cleanup(KernelFileObject),
    /// Admit work only from the class whose execution and notification reserves are available.
    Execution(ExecutionClass),
    /// Synchronous overflow scan retaining neither IRPs nor scheduler authority after removal.
    Writeback(&'scan WritebackOrder<'scan>),
}

/// A write must not overtake an earlier ordinary request on the same FILE_OBJECT.
/// Each ordinary queue entry can contribute at most one identity during one traversal.
#[derive(Debug)]
pub(super) struct WritebackOrder<'scan> {
    /// Immutable during the sole actor's synchronous selection.
    scheduler: &'scan Scheduler,
    /// Earlier ordinary requests skipped during this traversal.
    earlier: [core::cell::Cell<Option<crate::irp::scheduler::HandleId>>; MAX_OPERATIONS],
}

impl WritebackOrder<'_> {
    /// The actor traverses in FIFO order. An ineligible write remains queued until its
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

#[cfg(not(test))]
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

#[cfg(not(test))]
/// Removes and returns the head entry of a nonempty intrusive list.
/// # Safety
///
/// `head` must identify a live initialized list exclusively owned by the actor.
#[expect(
    unsafe_code,
    reason = "unlinks the first node of an intrusive LIST_ENTRY chain from the actor-owned notification backlog"
)]
pub(super) unsafe fn remove_head_list(head: PLIST_ENTRY) -> Option<NonNull<LIST_ENTRY>> {
    let entry = unsafe {
        // SAFETY: The actor owns this list until the detached node is handed off.
        (*head).Flink
    };
    if entry == head {
        return None;
    }
    unsafe {
        // SAFETY: `entry` is the first linked node under exclusive actor ownership.
        remove_entry_list(entry);
    }
    NonNull::new(entry)
}

/// Inserts an unlinked entry at one intrusive list tail.
/// # Safety
///
/// The caller must have exclusive list access; both pointers must be live and `entry` must be unlinked.
#[expect(
    unsafe_code,
    reason = "links a node into an intrusive LIST_ENTRY chain whose tail may alias the head, under sole actor ownership"
)]
pub(super) unsafe fn insert_tail_list(head: PLIST_ENTRY, entry: PLIST_ENTRY) {
    let previous = unsafe {
        // SAFETY: The actor owns the initialized list. Its tail may be the head itself.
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
        // SAFETY: The exclusively owned head remains writable even when `previous` aliases it.
        (*head).Blink = entry;
    }
}

/// Removes one entry from its initialized intrusive list.
/// # Safety
///
/// The caller must have exclusive list access and `entry` must be a live linked member.
#[expect(
    unsafe_code,
    reason = "unlinks a node from an intrusive LIST_ENTRY chain by rewriting both neighbors' raw links under sole actor ownership"
)]
unsafe fn remove_entry_list(entry: PLIST_ENTRY) {
    let previous = unsafe {
        // SAFETY: Entry remains linked under the actor's ownership; no node reference invalidates links.
        (*entry).Blink
    };
    let next = unsafe {
        // SAFETY: The same linked entry retains its initialized forward link.
        (*entry).Flink
    };
    unsafe {
        // SAFETY: Previous remains live in the same actor-owned list.
        (*previous).Flink = next;
    }
    unsafe {
        // SAFETY: Next remains live in the same actor-owned list.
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
/// A non-null `irp` must be live with its list entry owned by the caller or its queue.
#[expect(
    unsafe_code,
    reason = "projects the IRP's embedded list entry by raw field address so cancellation-owned fields stay unborrowed"
)]
pub(super) unsafe fn irp_list_entry(irp: PIRP) -> Option<PLIST_ENTRY> {
    let irp = NonNull::new(irp)?;
    let entry = unsafe {
        // SAFETY: Queue ownership retains this IRP allocation and its in-bounds list entry. The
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

/// Applies one actor-owned selection without borrowing an IRP across removal.
/// # Safety
/// The actor retains the request in its private FIFO until this comparison returns.
#[expect(
    unsafe_code,
    reason = "only the sole actor can retain the captured context and its registration during a selection"
)]
unsafe fn matches_selection(irp: KernelIrp, selection: PendingIrpSelection<'_>) -> bool {
    match selection {
        PendingIrpSelection::Drain => true,
        PendingIrpSelection::Cancelled => unsafe {
            // SAFETY: The pending FIFO owns the registration until removal.
            super::super::cancel::cancelled_while_pending(irp)
        },
        PendingIrpSelection::Cleanup(file_object) => unsafe {
            // SAFETY: Only the actor can take the queue capture.
            irp.published_queue_context_matches(file_object.as_ptr().cast(), true, |_, _| true)
        },
        PendingIrpSelection::Execution(class) => unsafe {
            // SAFETY: The actor retains the captured class throughout selection.
            irp.published_queue_context_matches(core::ptr::null_mut(), false, |request, _| {
                class.accepts(request)
            })
        },
        PendingIrpSelection::Writeback(order) => unsafe {
            // SAFETY: Synchronous selection retains the ordering observations and capture.
            irp.published_queue_context_matches(core::ptr::null_mut(), false, |class, handle| {
                order.select(class, handle)
            })
        },
    }
}

impl CompletionReactor {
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

    /// Cleanup also covers nonordinary execution classes with the same file key.
    pub(super) fn cancel_pending_ordinary(&self, file_object: KernelFileObject) {
        self.cancel_waiting(PendingIrpSelection::cleanup(file_object));
    }

    /// Pending cancellation needs neither a free execution slot nor a worker
    /// notification permit. An exhausted pool defers delivery on the actor.
    #[expect(
        unsafe_code,
        reason = "only a detached IRP transfers the capture and cancellation registration to completion"
    )]
    pub(super) fn cancel_waiting(&self, selection: PendingIrpSelection<'_>) {
        // Only consume this snapshot. Continuous arrivals (including already
        // cancelled IRPs) must not prevent active operations making progress.
        self.collect_incoming();
        loop {
            let irp = self.remove_waiting(selection);
            if irp.is_null() {
                return;
            }
            let owned = unsafe {
                // SAFETY: Actor removal returned this live IRP with exclusive queue ownership.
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

    /// Finalization keeps a separate, non-cancellable FIFO and admission budget.
    #[expect(
        unsafe_code,
        reason = "dispatch transfers the intrusive IRP node and pins the registration through the matching actor handoff"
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
            // A normal kernel APC can initiate a synchronous close on this same thread.
            // Exclude it through the link publication and the wakeup it owes the reactor.
            #[cfg(not(test))]
            let _region = {
                // SAFETY: Current IRQL is observable at every dispatch level.
                let level = unsafe { wdk_sys::ntddk::KeGetCurrentIrql() };
                (level == 0).then(|| {
                    // SAFETY: PASSIVE_LEVEL admits entry. The guard stays on this thread
                    // until after wakeup, without any lower call or wait in this scope.
                    unsafe { wdk::file_system::CriticalRegionGuard::enter() }
                })
            };
            self.terminal_pending.fetch_add(1, Ordering::AcqRel);
            let node = unsafe {
                // SAFETY: The pended finalization IRP owns its unlinked queue storage.
                irp_list_entry(irp)
            }
            .and_then(NonNull::new)
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            unsafe {
                // SAFETY: Cleanup and Close have no cancel routine. Only the reactor can
                // retire this IRP, and only after popping the transferred entry.
                self.finalization_queue.push(node);
            }
            self.wake();
            return;
        }
        let request = KernelIrp {
            irp: NonNull::new(irp).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }),
        };
        // SAFETY: This request has just transferred its exclusive queue linkage.
        let node = unsafe { irp_list_entry(irp) }
            .and_then(NonNull::new)
            .unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
        // SAFETY: The reservation outlives publication. Dispatch keeps the device
        // live until wakeup, then the queued request pins it until cancellation rundown.
        unsafe { self.incoming.submit(request, node, &self.pending_cancel) };
        self.wake();
    }

    /// Takes a finite snapshot of incoming requests before each selection.
    /// Previous batches precede new arrivals, including disjoint admission classes.
    #[expect(
        unsafe_code,
        reason = "the actor alone splices detached IRP links into its private FIFO"
    )]
    fn collect_incoming(&self) {
        let head = self.pending_head.get();
        let mut batch = self.incoming.take();
        while let Some(node) = batch {
            // SAFETY: The actor owns this detached node and its remaining chain.
            batch = NonNull::new(unsafe { (*node.as_ptr()).Flink });
            // SAFETY: The forward link is consumed and the private FIFO is initialized.
            unsafe { insert_tail_list(head, node.as_ptr()) };
        }
    }

    /// Includes preceding publications before offering a free execution slot.
    pub(super) fn remove_next_irp(&self, selection: PendingIrpSelection<'_>) -> PIRP {
        self.collect_incoming();
        self.remove_waiting(selection)
    }

    /// Detaches one matching IRP from the actor's finite snapshot.
    #[expect(
        unsafe_code,
        reason = "only the actor traverses and removes native list entries after dispatch transfers them"
    )]
    fn remove_waiting(&self, selection: PendingIrpSelection<'_>) -> PIRP {
        let head = self.pending_head.get();
        // SAFETY: The sole actor owns the initialized FIFO throughout selection.
        let mut entry = unsafe { (*head).Flink };
        while entry != head {
            // SAFETY: Every non-head node belongs to a distinct retained IRP.
            let raw = unsafe { irp_from_list_entry(entry) };
            let candidate = KernelIrp {
                irp: NonNull::new(raw).unwrap_or_else(|| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                }),
            };
            // SAFETY: Neither dispatch nor the cancel callback can unlink this candidate.
            if unsafe { matches_selection(candidate, selection) } {
                // SAFETY: Only the selecting actor can detach the live node.
                unsafe { remove_entry_list(entry) };
                return raw;
            }
            // SAFETY: A skipped node stays linked throughout this scan.
            entry = unsafe { (*entry).Flink };
        }
        core::ptr::null_mut()
    }

    /// The charged class is fixed at capture, independent of the executing slot.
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

    /// Ordinary service consumes the shared FIFO first. Under oplock pressure only a
    /// runnable write or flush may borrow the independent writeback notification and slot.
    #[expect(
        unsafe_code,
        reason = "a detached finalization node returns the enclosing pended IRP to its sole reactor"
    )]
    pub(super) fn remove_for_execution(&self, class: ExecutionClass) -> PIRP {
        match class {
            ExecutionClass::Finalization => {
                self.finalization_queue
                    .pop()
                    .map_or(core::ptr::null_mut(), |node| unsafe {
                        // SAFETY: Every published node is the list entry of a retained terminal IRP.
                        irp_from_list_entry(node.as_ptr())
                    })
            }
            ExecutionClass::Writeback => self.with_scheduler(|scheduler| {
                if !scheduler.has_oplock_wait() {
                    return core::ptr::null_mut();
                }
                let order = WritebackOrder {
                    scheduler,
                    earlier: [const { core::cell::Cell::new(None) }; MAX_OPERATIONS],
                };
                self.remove_next_irp(PendingIrpSelection::Writeback(&order))
            }),
            _ => self.remove_next_irp(PendingIrpSelection::Execution(class)),
        }
    }

    /// The issued request and its original process leave the pending queue together.
    #[cfg(not(test))]
    fn bind_accounting(&self, index: usize, mut owned: OwnedIrp) -> OwnedIrp {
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
            self.cancel_waiting(PendingIrpSelection::Drain);
        } else if self.pending_cancel_ready.swap(false, Ordering::AcqRel) {
            self.cancel_waiting(PendingIrpSelection::Cancelled);
        }
        let mut admitted_any = false;
        for class in ADMISSION_ORDER {
            if class == ExecutionClass::Ordinary {
                // Finalization, verification, release and paging have already been offered
                // their own capacity; Ready reclaim takes at most one ordinary vacancy.
                admitted_any |= self.maintain_retained_reclaim(&timestamp);
            }
            // Each queued IRP retains its own reservation until removal. A producer
            // racing an empty observation signals the actor after insertion. Positive
            // counts can include in-flight enqueues, so only removal grants ownership.
            while ADMISSION_ORDER.into_iter().any(|request| {
                class.accepts(request) && self.pending_budget(request).load(Ordering::Acquire) != 0
            }) && self.with_scheduler(|scheduler| scheduler.available(class))
            {
                #[cfg(not(test))]
                let notification = match self.notifications.reserve(
                    &self.completion_rundown,
                    crate::irp::notification::NotificationClass::Operation(class),
                ) {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let Some(irp) = NonNull::new(self.remove_for_execution(class)) else {
                    break;
                };
                admitted_any = true;
                let owned = unsafe {
                    // SAFETY: Removal transfers exclusive ownership of this live IRP and its capture.
                    OwnedIrp::from_queued_raw(
                        self.device,
                        irp.as_ptr(),
                        #[cfg(not(test))]
                        crate::irp::notification::IrpNotification::Reserved(notification),
                    )
                };
                // Ordinary service can remove a writeback capture. Its queue reservation
                // always belongs to the captured class, independent of the execution slot.
                release_operation_reservation(self.pending_budget(owned.execution_class()));
                let index = self.reserve_active_slot(class).unwrap_or_else(|_| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                #[cfg(not(test))]
                let owned = self.bind_accounting(index, owned);
                let admitted = class == ExecutionClass::Finalization || {
                    let active = self.cancel_envelopes.get(index).unwrap_or_else(|| {
                        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                    });
                    // SAFETY: Selection retained this IRP and its registration. The reserved
                    // slot cannot retire until the registration has joined any callback.
                    unsafe {
                        super::super::cancel::activate(
                            KernelIrp { irp },
                            &self.pending_cancel,
                            active,
                        )
                    }
                };
                let completion = if admitted {
                    self.admit_at(index, owned)
                } else {
                    Some(owned.prepare_cancelled())
                };
                let Some(completion) = completion else {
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
