#include <ntifs.h>

#define EXT4WIN_SECURITY_POOL_TAG ((ULONG)0x53773445UL)

#define EXT4WIN_CATCH_EXPECTED_EXCEPTIONS                                      \
    (FsRtlIsNtstatusExpected((NTSTATUS)GetExceptionCode())                     \
         ? EXCEPTION_EXECUTE_HANDLER                                           \
         : EXCEPTION_CONTINUE_SEARCH)

/* Requestor output mappings and Type3 input are probed in their original context.
 * I/O Manager input snapshots have a separate native ownership contract. */
#include "io_manager_input.h"
#include "input_validation.h"
#include "cluster_control_capture.h"
#include "requestor_buffer.h"

/* QueryQuota selectors are captured by the I/O manager. Snapshot them while
 * dispatch still retains the IRP and never send either address to the actor. */
NTSTATUS NTAPI
ext4win_copy_quota_selectors(PIRP irp, PUCHAR destination, ULONG capacity, PULONG copied)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    ULONG length;
    PVOID source;
    *copied = 0;
    if (stack->MajorFunction != IRP_MJ_QUERY_QUOTA) { return STATUS_INVALID_DEVICE_REQUEST; }
    length = stack->Parameters.QueryQuota.SidListLength;
    source = stack->Parameters.QueryQuota.SidList;
    __try {
        if (length == 0) {
            UCHAR header[2];
            source = stack->Parameters.QueryQuota.StartSid;
            if (source == NULL) { return STATUS_SUCCESS; }
            RtlCopyVolatileMemory(header, source, sizeof(header));
            if (header[0] != SID_REVISION || header[1] > SID_MAX_SUB_AUTHORITIES) {
                return STATUS_INVALID_SID;
            }
            length = RtlLengthRequiredSid(header[1]);
        }
        if (source == NULL || length > capacity) { return STATUS_QUOTA_LIST_INCONSISTENT; }
        RtlCopyVolatileMemory(destination, source, length);
        *copied = length;
    }
    __except (EXT4WIN_CATCH_EXPECTED_EXCEPTIONS) {
        return (NTSTATUS)GetExceptionCode();
    }
    return STATUS_SUCCESS;
}
