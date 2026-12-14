#pragma once

#include "requestor_access.h"
#include "requestor_context.h"

/* The caller must lock the returned output in this dispatch context before deferring. */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS NTAPI ext4win_requestor_output_address(_In_ PIRP irp, _Out_ PVOID *address)
{
    NTSTATUS status;
    *address = NULL;
    if (KeGetCurrentIrql() > APC_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    status = ext4win_require_requestor_process(irp);
    if (!NT_SUCCESS(status)) { return status; }
    if (irp->UserBuffer == NULL) { return STATUS_INVALID_USER_BUFFER; }
    *address = irp->UserBuffer;
    return STATUS_SUCCESS;
}

/* Fixed Type3 input is snapshotted in requestor context before actor admission. Only a
 * volume-bitmap input long enough for STARTING_LCN_INPUT_BUFFER_EX carries flags; the whole
 * record is then copied once so the coordinate and flags come from one requestor snapshot. */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS NTAPI ext4win_capture_allocation_start(
    _In_ PIRP irp,
    _Out_ PLONGLONG value,
    _Out_ PULONG flags)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status;
    PVOID source;
    if (KeGetCurrentIrql() > APC_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    if ((value == NULL) || (flags == NULL) ||
        (stack->MajorFunction != IRP_MJ_FILE_SYSTEM_CONTROL) ||
        ((stack->Parameters.FileSystemControl.FsControlCode != FSCTL_GET_RETRIEVAL_POINTERS) &&
         (stack->Parameters.FileSystemControl.FsControlCode != FSCTL_GET_RETRIEVAL_POINTER_COUNT) &&
         (stack->Parameters.FileSystemControl.FsControlCode != FSCTL_GET_VOLUME_BITMAP)) ||
        (stack->Parameters.FileSystemControl.InputBufferLength < sizeof(*value))) {
        return STATUS_INVALID_PARAMETER;
    }
    *flags = 0;
    status = ext4win_require_requestor_process(irp);
    if (!NT_SUCCESS(status)) { return status; }
    source = stack->Parameters.FileSystemControl.Type3InputBuffer;
    if (source == NULL) { return STATUS_INVALID_USER_BUFFER; }
    if ((stack->Parameters.FileSystemControl.FsControlCode == FSCTL_GET_VOLUME_BITMAP) &&
        (stack->Parameters.FileSystemControl.InputBufferLength >=
            sizeof(STARTING_LCN_INPUT_BUFFER_EX))) {
        STARTING_LCN_INPUT_BUFFER_EX input;
        status = ext4win_requestor_read(irp->RequestorMode, source, &input, sizeof(input),
            TYPE_ALIGNMENT(STARTING_LCN_INPUT_BUFFER_EX));
        if (!NT_SUCCESS(status)) { return status; }
        *value = input.StartingLcn.QuadPart;
        *flags = input.Flags;
    } else {
        status = ext4win_requestor_read(irp->RequestorMode, source, value, sizeof(*value),
            TYPE_ALIGNMENT(LONGLONG));
        if (!NT_SUCCESS(status)) { return status; }
    }
    if (*value < 0) { return STATUS_INVALID_PARAMETER; }
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(APC_LEVEL)
NTSTATUS NTAPI ext4win_capture_allocated_range(_In_ PIRP irp, _Out_writes_bytes_(2 * sizeof(LONGLONG)) PLONGLONG pair)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status;
    if (KeGetCurrentIrql() > APC_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    if ((stack->MajorFunction != IRP_MJ_FILE_SYSTEM_CONTROL) ||
        (stack->Parameters.FileSystemControl.FsControlCode != FSCTL_QUERY_ALLOCATED_RANGES) ||
        (stack->Parameters.FileSystemControl.InputBufferLength < 2 * sizeof(*pair))) {
        return STATUS_INVALID_PARAMETER;
    }
    status = ext4win_require_requestor_process(irp);
    if (!NT_SUCCESS(status)) { return status; }
    return ext4win_requestor_read(irp->RequestorMode,
        stack->Parameters.FileSystemControl.Type3InputBuffer, pair,
        2 * sizeof(*pair), TYPE_ALIGNMENT(LONGLONG));
}
