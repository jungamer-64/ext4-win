#pragma once

#define EXT4WIN_OPEN_QUERY_POOL_TAG ((ULONG)0x4F743445UL)

extern NTSTATUS NTAPI ext4win_queue_open_query(_In_ PDEVICE_OBJECT device, _Inout_ PIRP irp);

/* The actor writes the record from another thread, so it cannot live in pageable storage. */
typedef struct _EXT4WIN_OPEN_QUERY {
    KEVENT Completed;
    FILE_NETWORK_OPEN_INFORMATION Information;
} EXT4WIN_OPEN_QUERY, *PEXT4WIN_OPEN_QUERY;

/* The issuer owns the private IRP again as soon as the event is set. */
static IO_COMPLETION_ROUTINE ext4win_open_query_complete;
static NTSTATUS NTAPI
ext4win_open_query_complete(
    _In_ PDEVICE_OBJECT device, _In_ PIRP irp, _In_reads_opt_(_Inexpressible_("varies")) PVOID context)
{
    PEXT4WIN_OPEN_QUERY query = context;
    UNREFERENCED_PARAMETER(device);
    UNREFERENCED_PARAMETER(irp);
    if (query != NULL) { (VOID)KeSetEvent(&query->Completed, IO_NO_INCREMENT, FALSE); }
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* Copies the create parameters into a driver-owned IRP. Queueing marks an IRP pending and uses
 * its cancel routine and driver context; the I/O Manager may still dispatch the original one. */
_Must_inspect_result_
static PIRP
ext4win_open_query_irp(
    _In_ PIRP original, _In_ PDEVICE_OBJECT device, _In_ PEXT4WIN_OPEN_QUERY query)
{
    PIO_STACK_LOCATION stack;
    PIRP irp = IoAllocateIrp(1, FALSE);
    if (irp == NULL) { return NULL; }
    irp->RequestorMode = original->RequestorMode;
    irp->Tail.Overlay.Thread = original->Tail.Overlay.Thread;
    irp->UserBuffer = &query->Information;
    stack = IoGetNextIrpStackLocation(irp);
    *stack = *IoGetCurrentIrpStackLocation(original);
    stack->DeviceObject = device;
    IoSetCompletionRoutine(irp, ext4win_open_query_complete, query, TRUE, TRUE, TRUE);
    IoSetNextIrpStackLocation(irp);
    return irp;
}

/* Issues the private IRP and returns its final status once the actor has released it. The actor
 * reads the create's security context and FILE_OBJECT, which can be in this thread's stack. */
static NTSTATUS
ext4win_open_query_execute(
    _In_ PIRP original, _In_ PDEVICE_OBJECT device, _Inout_ PIRP irp, _Inout_ PEXT4WIN_OPEN_QUERY query)
{
    BOOLEAN swappable = KeSetKernelStackSwapEnable(FALSE);
    (VOID)ext4win_queue_open_query(device, irp);
    if (FsRtlCancellableWaitForSingleObject(&query->Completed, NULL, original) != STATUS_SUCCESS) {
        (VOID)IoCancelIrp(irp);
        (VOID)KeWaitForSingleObject(&query->Completed, Executive, KernelMode, FALSE, NULL);
    }
    (VOID)KeSetKernelStackSwapEnable(swappable);
    return irp->IoStatus.Status;
}

/* Answers an attribute query in one request instead of a create, query, cleanup and close.
 * TRUE makes the original IRP's status block the final result. Only an answer, or a name that
 * does not exist, is final here: FALSE has no side effect and lets the I/O Manager open the
 * file, which owns reparse, access-denied, media and cancellation handling. */
_Success_((return != FALSE) && NT_SUCCESS(irp->IoStatus.Status))
static BOOLEAN NTAPI
ext4win_fast_io_query_open(
    _Inout_ PIRP irp, _Out_ PFILE_NETWORK_OPEN_INFORMATION information, _In_ PDEVICE_OBJECT device)
{
    PEXT4WIN_OPEN_QUERY query;
    PIRP request;
    NTSTATUS status;
    BOOLEAN final = FALSE;

    if ((information == NULL) || (KeGetCurrentIrql() != PASSIVE_LEVEL)) { return FALSE; }
    query = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*query), EXT4WIN_OPEN_QUERY_POOL_TAG);
    if (query == NULL) { return FALSE; }
    KeInitializeEvent(&query->Completed, NotificationEvent, FALSE);
    request = ext4win_open_query_irp(irp, device, query);
    if (request != NULL) {
        status = ext4win_open_query_execute(irp, device, request, query);
        IoFreeIrp(request);
        if (status == STATUS_SUCCESS) {
            ext4win_fast_io_query_publish(information, &query->Information,
                (ULONG)sizeof(query->Information), &irp->IoStatus);
            final = TRUE;
        }
        else if ((status == STATUS_OBJECT_NAME_NOT_FOUND) || (status == STATUS_OBJECT_PATH_NOT_FOUND)) {
            irp->IoStatus.Status = status;
            irp->IoStatus.Information = 0;
            final = TRUE;
        }
    }
    ExFreePoolWithTag(query, EXT4WIN_OPEN_QUERY_POOL_TAG);
    return final;
}
