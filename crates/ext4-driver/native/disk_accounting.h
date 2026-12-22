#pragma once

/* Called before handing the private request to storage; records issued physical bytes,
 * including retries, independently of the logical request's eventual completion. */
VOID NTAPI ext4win_account_lower_io(PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetNextIrpStackLocation(irp);
    if (stack->MajorFunction == IRP_MJ_READ) {
        FsRtlUpdateDiskCounters(stack->Parameters.Read.Length, 0);
    } else if (stack->MajorFunction == IRP_MJ_WRITE) {
        FsRtlUpdateDiskCounters(0, stack->Parameters.Write.Length);
    }
}

#define EXT4WIN_DISK_ISSUER_DIRECT 0UL
#define EXT4WIN_DISK_ISSUER_MODIFIED_WRITER 1UL
#define EXT4WIN_DISK_ISSUER_NESTED 2UL

/* Facts from which Rust selects the charged process; mirrored by DiskOrigin. Process
 * pointers are borrowed for the dispatch that retains the IRP and its issuing thread. */
typedef struct _EXT4WIN_DISK_ORIGIN {
    PEPROCESS Requestor;
    PEPROCESS RequestUser;  /* NULL without a request thread or for a system thread. */
    PEPROCESS Issuing;
    PEPROCESS IssuingUser;  /* NULL for a system thread. */
    ULONG Issuer;
    BOOLEAN Paging;
    BOOLEAN Read;
} EXT4WIN_DISK_ORIGIN;
C_ASSERT(sizeof(EXT4WIN_DISK_ORIGIN) == 40 && FIELD_OFFSET(EXT4WIN_DISK_ORIGIN, Issuer) == 32);

VOID NTAPI ext4win_observe_disk_origin(PIRP irp, EXT4WIN_DISK_ORIGIN *origin)
{
    PIRP top = IoGetTopLevelIrp();
    PETHREAD issuing = PsGetCurrentThread();
    PETHREAD request = irp->Tail.Overlay.Thread;
    origin->Requestor = IoGetRequestorProcess(irp);
    origin->RequestUser = request != NULL && !IoIsSystemThread(request)
        ? PsGetThreadProcess(request) : NULL;
    origin->Issuing = PsGetThreadProcess(issuing);
    origin->IssuingUser = IoIsSystemThread(issuing) ? NULL : origin->Issuing;
    origin->Issuer = top == (PIRP)FSRTL_MOD_WRITE_TOP_LEVEL_IRP ? EXT4WIN_DISK_ISSUER_MODIFIED_WRITER :
        top == NULL || top == irp ? EXT4WIN_DISK_ISSUER_DIRECT : EXT4WIN_DISK_ISSUER_NESTED;
    origin->Paging = (irp->Flags & IRP_PAGING_IO) != 0;
    origin->Read = IoGetCurrentIrpStackLocation(irp)->MajorFunction == IRP_MJ_READ;
}

VOID NTAPI ext4win_account_process_io(PVOID process, ULONG64 read, ULONG64 written, ULONG flush)
{
    if (!PsIsDiskCountersEnabled()) { return; }
    PsUpdateDiskCounters((PEPROCESS)process, read, written, read != 0, written != 0, flush);
}
