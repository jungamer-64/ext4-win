#pragma once

/* Resolves the urgency Windows assigned to a request, which only its issuing thread can still
 * supply once the request is queued. A create has no handle yet, so its FILE_OBJECT carries no
 * hint and may not be fully initialized. An unresolved priority is normal. */
IO_PRIORITY_HINT NTAPI ext4win_requestor_io_priority(PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PFILE_OBJECT file = stack->MajorFunction == IRP_MJ_CREATE ? NULL : stack->FileObject;
    IO_PRIORITY_INFO priority;
    IoInitializePriorityInfo(&priority);
    if (!NT_SUCCESS(IoRetrievePriorityInfo(irp, file, PsGetCurrentThread(), &priority))) {
        return IoPriorityNormal;
    }
    return priority.IoPriority;
}
