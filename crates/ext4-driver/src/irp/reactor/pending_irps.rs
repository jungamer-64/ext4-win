//! Cancel-safe pending queues and scheduler admission.

use super::*;

/// Service order across the terminal FIFO and the pending FIFOs.
const ADMISSION_ORDER: [ExecutionClass; 6] = [
    ExecutionClass::Finalization,
    ExecutionClass::Verification,
    ExecutionClass::Release,
    ExecutionClass::Paging,
    ExecutionClass::Ordinary,
    ExecutionClass::Writeback,
];

/// Waiting requests that leave without entering execution.
#[derive(Clone, Copy, Debug)]
pub(super) enum PendingIrpSelection {
    /// Native cancellation took the pending route before admission.
    Cancelled,
    /// No waiting request can enter execution after drain.
    Drain,
    /// Cleanup may cancel only eligible ordinary requests on its FILE_OBJECT.
    Cleanup(KernelFileObject),
}

/// Actor-private FIFOs using `IRP.Tail.Overlay.ListEntry`.
///
/// Each waiting IRP supplies its own node, so waiting has no capacity of its own. Callers
/// submit overlapped requests without expecting a busy status. Memory pressure is reported
/// when a request is captured, before it can wait.
///
/// Classes with their own execution slots wait apart from ordinary work. Paging that ordinary
/// work depends on is found without traversing an arbitrarily deep ordinary backlog.
pub(super) struct PendingFifos {
    /// Ordinary and writeback requests share one arrival order because ordinary slots serve both.
    ordered: UnsafeCell<LIST_ENTRY>,
    /// Oplock acknowledgements and byte-range unlocks.
    release: UnsafeCell<LIST_ENTRY>,
    /// Kernel-origin volume verification.
    verification: UnsafeCell<LIST_ENTRY>,
    /// Cache and Memory Manager I/O.
    paging: UnsafeCell<LIST_ENTRY>,
}

impl PendingFifos {
    /// Creates heads that [`Self::initialize`] must link at their final address.
    pub(super) const fn unlinked() -> Self {
        const HEAD: LIST_ENTRY = LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        };
        Self {
            ordered: UnsafeCell::new(HEAD),
            release: UnsafeCell::new(HEAD),
            verification: UnsafeCell::new(HEAD),
            paging: UnsafeCell::new(HEAD),
        }
    }

    /// Links every head to itself.
    /// # Safety
    ///
    /// This must run once at the final address, before any request can be published.
    #[expect(
        unsafe_code,
        reason = "each FIFO head becomes self-referential only once the reactor stops moving"
    )]
    pub(super) unsafe fn initialize(&self) {
        for head in self.heads() {
            unsafe {
                // SAFETY: The caller holds the unpublished heads exclusively at their final address.
                initialize_list_head(head);
            }
        }
    }

    /// Every FIFO, for removals that ignore the execution class.
    const fn heads(&self) -> [PLIST_ENTRY; 4] {
        [
            self.ordered.get(),
            self.release.get(),
            self.verification.get(),
            self.paging.get(),
        ]
    }

    /// FIFO holding a captured class. Finalization uses its own non-cancellable queue.
    fn head(&self, class: ExecutionClass) -> PLIST_ENTRY {
        match class {
            ExecutionClass::Ordinary | ExecutionClass::Writeback => self.ordered.get(),
            ExecutionClass::Release => self.release.get(),
            ExecutionClass::Verification => self.verification.get(),
            ExecutionClass::Paging => self.paging.get(),
            ExecutionClass::Finalization => {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            }
        }
    }
}

/// Oldest waiting write or flush on one handle, examined during a single traversal.
#[derive(Clone, Copy)]
struct WritebackCandidate {
    /// Handle whose arrival order the write must keep.
    handle: HandleId,
    /// Node still linked in the ordered FIFO.
    entry: PLIST_ENTRY,
    /// An ordinary request on the same handle arrived first.
    overtakes: bool,
}

/// Distinct handles examined together. Further handles take another traversal, so this
/// bounds actor stack use without limiting which writes can be found.
const WRITEBACK_CANDIDATES: usize = 32;

/// Finds the oldest write or flush that can run without overtaking its own handle.
///
/// A write behind an earlier ordinary request on the same FILE_OBJECT stays queued until that
/// predecessor retires or ordinary service can install its handle dependency.
/// # Safety
///
/// `head` must be the initialized ordered FIFO, owned by the actor until this returns.
#[expect(
    unsafe_code,
    reason = "ordering is decided by walking intrusive links whose IRPs the actor retains"
)]
unsafe fn runnable_writeback(head: PLIST_ENTRY, scheduler: &Scheduler) -> Option<PLIST_ENTRY> {
    let mut cursor = unsafe {
        // SAFETY: The actor owns the initialized head.
        (*head).Flink
    };
    loop {
        let mut candidates = [None::<WritebackCandidate>; WRITEBACK_CANDIDATES];
        while cursor != head {
            let Some(vacant) = candidates.iter().position(Option::is_none) else {
                break;
            };
            let (class, handle) = unsafe {
                // SAFETY: Every non-head node belongs to a distinct retained IRP.
                queued_identity(cursor)
            };
            if let (ExecutionClass::Writeback, Some(handle)) = (class, handle)
                && !candidates
                    .iter()
                    .flatten()
                    .any(|seen| seen.handle == handle)
                && scheduler.writeback_turn_available(handle)
                && let Some(slot) = candidates.get_mut(vacant)
            {
                *slot = Some(WritebackCandidate {
                    handle,
                    entry: cursor,
                    overtakes: false,
                });
            }
            cursor = unsafe {
                // SAFETY: Traversal leaves every node linked.
                (*cursor).Flink
            };
        }
        // Without a candidate the previous traversal reached the end of the FIFO.
        candidates.iter().flatten().next()?;
        let mut entry = unsafe {
            // SAFETY: The head stays initialized and owned by the actor.
            (*head).Flink
        };
        while entry != cursor {
            let (class, handle) = unsafe {
                // SAFETY: The traversal ends before the head and unlinks nothing.
                queued_identity(entry)
            };
            if let Some(candidate) = candidates
                .iter_mut()
                .flatten()
                .find(|candidate| Some(candidate.handle) == handle)
            {
                if class == ExecutionClass::Ordinary {
                    candidate.overtakes = true;
                } else if candidate.entry == entry && !candidate.overtakes {
                    return Some(entry);
                }
            }
            entry = unsafe {
                // SAFETY: The current node is still linked.
                (*entry).Flink
            };
        }
    }
}

/// Records that one request left its pending queue.
pub(super) fn retire_pending(waiting: &AtomicUsize) {
    if waiting.fetch_sub(1, Ordering::AcqRel) == 0 {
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

/// Recovers a waiting request from its list node.
/// # Safety
///
/// `entry` must be the list node of a live IRP owned by the actor, never a FIFO head.
#[expect(
    unsafe_code,
    reason = "every request node lies inside the pended IRP that supplied it"
)]
unsafe fn queued_irp(entry: PLIST_ENTRY) -> KernelIrp {
    let raw = unsafe {
        // SAFETY: The caller supplies the list entry of one retained IRP.
        irp_from_list_entry(entry)
    };
    KernelIrp {
        irp: NonNull::new(raw).unwrap_or_else(|| {
            KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
        }),
    }
}

/// Reads the class and handle fixed when a waiting request was captured.
/// # Safety
///
/// `entry` must be the list node of a retained, captured request that the actor owns until this
/// returns.
#[expect(
    unsafe_code,
    reason = "the capture stays published in the IRP while the actor keeps the request queued"
)]
unsafe fn queued_identity(entry: PLIST_ENTRY) -> (ExecutionClass, Option<HandleId>) {
    let irp = unsafe {
        // SAFETY: The caller supplies the embedded node of one retained IRP.
        queued_irp(entry)
    };
    let mut identity = None;
    let _matched = unsafe {
        // SAFETY: The caller retains the capture. A null key accepts every request.
        irp.published_queue_context_matches(core::ptr::null_mut(), false, |class, handle| {
            identity = Some((class, handle));
            true
        })
    };
    identity.unwrap_or_else(|| {
        KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
    })
}

/// Applies one actor-owned selection to a waiting request.
/// # Safety
/// The actor retains the request in its private FIFO until this comparison returns.
#[expect(
    unsafe_code,
    reason = "only the sole actor can retain the captured context and its registration during a selection"
)]
unsafe fn matches_selection(irp: KernelIrp, selection: PendingIrpSelection) -> bool {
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
    }
}

/// Keeps this thread running from a terminal publication through the wakeup it owes the
/// reactor. A normal kernel APC could otherwise suspend it in between, or start another
/// synchronous close on the same thread.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the native critical region may only be entered at PASSIVE_LEVEL"
)]
fn exclude_normal_apc() -> Option<wdk::file_system::CriticalRegionGuard> {
    let level = unsafe {
        // SAFETY: Current IRQL is observable at every dispatch level.
        wdk_sys::ntddk::KeGetCurrentIrql()
    };
    (level == 0).then(|| unsafe {
        // SAFETY: PASSIVE_LEVEL admits entry. The guard stays on this thread until after the
        // wakeup, without any lower call or wait in its scope.
        wdk::file_system::CriticalRegionGuard::enter()
    })
}

impl CompletionReactor {
    /// Captures a request under the device owner's dispatch lease and emits its admission event.
    pub(crate) fn receive(
        &self,
        received: ReceivedIrp,
        entry: impl Into<RequestEntry>,
    ) -> NTSTATUS {
        let entry = entry.into();
        let received = if entry == RequestEntry::Dispatch(DispatchMajor::Close) {
            match self.receive_close(received) {
                Ok(status) => return status,
                Err(received) => received,
            }
        } else {
            received
        };
        if self.state() != ReactorState::Running {
            return received.complete_result(Err(DriverError::InvalidDeviceRequest));
        }
        let pending = match PendingIrp::capture(received, entry) {
            Ok(pending) => pending,
            Err(status) => return status,
        };
        let class = pending.execution_class();
        let status = pending.dispatch_status();
        self.enqueue(pending, class);
        status
    }

    /// Completes the Close of a cleaned handle in the calling thread. The contexts are published
    /// first, so a request this caller issues next finds them released.
    /// # Errors
    /// Returns a cancelled open unchanged. Only the reactor can remove its share claim.
    fn receive_close(&self, mut received: ReceivedIrp) -> Result<NTSTATUS, ReceivedIrp> {
        use crate::request::file_info::CloseAdmission;
        match received.with_active(|active| crate::request::file_info::admit_close(active)) {
            Ok(CloseAdmission::Unopened) => {}
            Ok(CloseAdmission::Detached(handle)) => {
                #[cfg(not(test))]
                let _region = exclude_normal_apc();
                self.closed_handles.push(handle);
                self.wake();
            }
            Ok(CloseAdmission::CancelledOpen) => return Err(received),
            Err(error) => return Ok(received.complete_result(Err(error))),
        }
        Ok(received.complete(crate::irp::IrpCompletion::EMPTY))
    }

    /// Releases the handles closed since the last scan. Requests waiting for a stream to leave
    /// the ledger are reconsidered afterwards.
    pub(super) fn release_closed_handles(&self) -> bool {
        if self.closed_handles.is_empty() {
            return false;
        }
        self.with_mounted_access(|access| {
            for handle in self.closed_handles.take() {
                crate::request::file_info::release_closed_handle(handle, access);
            }
        });
        self.grant_all_available_waits();
        true
    }

    /// Cleanup also covers nonordinary execution classes with the same file key.
    pub(super) fn cancel_pending_ordinary(&self, file_object: KernelFileObject) {
        self.cancel_waiting(PendingIrpSelection::Cleanup(file_object));
    }

    /// Pending cancellation needs neither a free execution slot nor a worker
    /// notification permit. An exhausted pool defers delivery on the actor.
    #[expect(
        unsafe_code,
        reason = "only a detached IRP transfers the capture and cancellation registration to completion"
    )]
    pub(super) fn cancel_waiting(&self, selection: PendingIrpSelection) {
        // Only consume this snapshot. Continuous arrivals (including already
        // cancelled IRPs) must not prevent active operations making progress.
        self.collect_incoming();
        for head in self.pending.heads() {
            let mut entry = unsafe {
                // SAFETY: The sole actor owns every initialized FIFO.
                (*head).Flink
            };
            while entry != head {
                let irp = unsafe {
                    // SAFETY: Every non-head node belongs to a distinct retained IRP.
                    queued_irp(entry)
                };
                let selected = entry;
                entry = unsafe {
                    // SAFETY: The node is linked. Its successor outlives this step because
                    // completion can only publish to the incoming list, never unlink here.
                    (*selected).Flink
                };
                if !unsafe {
                    // SAFETY: Neither dispatch nor the cancel callback can unlink this request.
                    matches_selection(irp, selection)
                } {
                    continue;
                }
                unsafe {
                    // SAFETY: Only the selecting actor can detach the live node.
                    remove_entry_list(selected);
                }
                let owned = unsafe {
                    // SAFETY: Actor removal gave this live IRP one exclusive owner.
                    OwnedIrp::from_queued_raw(
                        self.device,
                        irp.as_ptr(),
                        #[cfg(not(test))]
                        crate::irp::notification::IrpNotification::Deferred(NonNull::from(self)),
                    )
                };
                retire_pending(self.waiting(owned.execution_class()));
                let _status = owned.prepare_cancelled().notify();
            }
        }
    }

    /// Finalization keeps a separate, non-cancellable FIFO.
    #[expect(
        unsafe_code,
        reason = "dispatch transfers the intrusive IRP node and pins the registration through the matching actor handoff"
    )]
    fn enqueue(&self, pending: PendingIrp, class: ExecutionClass) {
        let irp = pending.publish();
        if class == ExecutionClass::Finalization {
            #[cfg(not(test))]
            let _region = exclude_normal_apc();
            self.waiting(class).fetch_add(1, Ordering::AcqRel);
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
        // The actor cannot stop while this publication is in progress.
        self.waiting(class).fetch_add(1, Ordering::AcqRel);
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
        // SAFETY: The waiting count precedes publication. Dispatch keeps the device
        // live until wakeup, then the queued request pins it until cancellation rundown.
        unsafe { self.incoming.submit(request, node, &self.pending_cancel) };
        self.wake();
    }

    /// Takes a finite snapshot of incoming requests before each selection.
    /// Previous batches precede new arrivals within each FIFO.
    #[expect(
        unsafe_code,
        reason = "the actor alone splices detached IRP links into its private FIFOs"
    )]
    fn collect_incoming(&self) {
        let mut batch = self.incoming.take();
        while let Some(node) = batch {
            // SAFETY: The actor owns this detached node and its remaining chain.
            batch = NonNull::new(unsafe { (*node.as_ptr()).Flink });
            // SAFETY: Dispatch published this node inside a captured, retained IRP.
            let (class, _) = unsafe { queued_identity(node.as_ptr()) };
            // SAFETY: The forward link is consumed and the private FIFO is initialized.
            unsafe { insert_tail_list(self.pending.head(class), node.as_ptr()) };
        }
    }

    /// Requests waiting in one class, fixed at capture and independent of the executing slot.
    pub(super) fn waiting(&self, class: ExecutionClass) -> &AtomicUsize {
        match class {
            ExecutionClass::Ordinary => &self.ordinary_pending,
            ExecutionClass::Writeback => &self.writeback_pending,
            ExecutionClass::Release => &self.release_pending,
            ExecutionClass::Verification => &self.verification_pending,
            ExecutionClass::Paging => &self.paging_pending,
            ExecutionClass::Finalization => &self.terminal_pending,
        }
    }

    /// Ordinary service consumes the ordered FIFO first. Under oplock pressure only a
    /// runnable write or flush may borrow the independent writeback notification and slot.
    #[expect(
        unsafe_code,
        reason = "a detached node returns the enclosing pended IRP to its sole reactor"
    )]
    pub(super) fn remove_for_execution(&self, class: ExecutionClass) -> PIRP {
        let node = match class {
            ExecutionClass::Finalization => self.finalization_queue.pop(),
            ExecutionClass::Writeback => {
                self.collect_incoming();
                self.with_scheduler(|scheduler| {
                    if !scheduler.has_oplock_wait() {
                        return None;
                    }
                    let entry = unsafe {
                        // SAFETY: The actor owns the FIFO throughout this synchronous selection.
                        runnable_writeback(self.pending.head(class), scheduler)
                    }?;
                    unsafe {
                        // SAFETY: Selection returned a node that is still linked.
                        remove_entry_list(entry);
                    }
                    NonNull::new(entry)
                })
            }
            ExecutionClass::Ordinary
            | ExecutionClass::Release
            | ExecutionClass::Verification
            | ExecutionClass::Paging => {
                self.collect_incoming();
                unsafe {
                    // SAFETY: The actor owns the initialized FIFO of this class.
                    remove_head_list(self.pending.head(class))
                }
            }
        };
        node.map_or(core::ptr::null_mut(), |node| unsafe {
            // SAFETY: Every published node is the list entry of a retained IRP.
            irp_from_list_entry(node.as_ptr())
        })
    }

    /// The issued request leaves the pending queue with its original charge and urgency.
    #[cfg(not(test))]
    fn bind_requestor_io(&self, index: usize, mut owned: OwnedIrp) -> OwnedIrp {
        let requestor_io = owned.take_requestor_io();
        self.with_slots(|slots| {
            let slot = slots.payloads.get_mut(index).unwrap_or_else(|| {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
            });
            if slot.requestor_io.is_some() {
                KernelWideInconsistency::completion_reactor_state_corruption().bugcheck();
            }
            slot.requestor_io = Some(requestor_io);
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
            // Each queued IRP is counted until removal. A producer
            // racing an empty observation signals the actor after insertion. Positive
            // counts can include in-flight enqueues, so only removal grants ownership.
            while ADMISSION_ORDER.into_iter().any(|request| {
                class.accepts(request) && self.waiting(request).load(Ordering::Acquire) != 0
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
                // This request may follow a Close that completed after the scan began. Its issuer
                // must not find the closed handle's stream still referenced.
                self.release_closed_handles();
                let owned = unsafe {
                    // SAFETY: Removal transfers exclusive ownership of this live IRP and its capture.
                    OwnedIrp::from_queued_raw(
                        self.device,
                        irp.as_ptr(),
                        #[cfg(not(test))]
                        crate::irp::notification::IrpNotification::Reserved(notification),
                    )
                };
                // Ordinary service can remove a writeback capture. The waiting count
                // follows the captured class, independent of the execution slot.
                retire_pending(self.waiting(owned.execution_class()));
                let index = self.reserve_active_slot(class).unwrap_or_else(|_| {
                    KernelWideInconsistency::completion_reactor_state_corruption().bugcheck()
                });
                #[cfg(not(test))]
                let owned = self.bind_requestor_io(index, owned);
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
                self.release_requestor_io(index);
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
