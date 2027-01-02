#ifndef EXT4WIN_REQUESTOR_SUBJECT_H
#define EXT4WIN_REQUESTOR_SUBJECT_H

#include "requestor_context.h"

typedef struct _EXT4WIN_REQUESTOR_SUBJECT {
    SECURITY_SUBJECT_CONTEXT Subject;
    PIO_WORKITEM ReleaseWork;
} EXT4WIN_REQUESTOR_SUBJECT, *PEXT4WIN_REQUESTOR_SUBJECT;

/* FsRtl releases and pool-frees this prefix after notification ownership transfers. */
C_ASSERT(FIELD_OFFSET(EXT4WIN_REQUESTOR_SUBJECT, Subject) == 0);

/* A retained issuing thread does not retain the token it used at submission.
 * Capture on its dispatch stack before any deferred execution. */
static NTSTATUS ext4win_capture_irp_subject(PIRP irp, PSECURITY_SUBJECT_CONTEXT subject)
{
    NTSTATUS status = ext4win_require_requestor_process(irp);
    if (!NT_SUCCESS(status)) { return status; }
    if (irp->RequestorMode == UserMode && irp->Tail.Overlay.Thread != PsGetCurrentThread()) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    SeCaptureSubjectContext(subject);
    return STATUS_SUCCESS;
}

/* STATUS_PRIVILEGE_NOT_HELD alone reports a completed check that failed. A kernel requestor
 * holds every privilege. */
NTSTATUS NTAPI ext4win_require_requestor_privilege(PIRP irp, ULONG privilege)
{
    SECURITY_SUBJECT_CONTEXT subject;
    NTSTATUS status;
    BOOLEAN allowed;
    PRIVILEGE_SET required = {0};
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    if (irp->RequestorMode == KernelMode) { return STATUS_SUCCESS; }
    status = ext4win_capture_irp_subject(irp, &subject);
    if (!NT_SUCCESS(status)) { return status; }
    required.PrivilegeCount = 1;
    required.Control = PRIVILEGE_SET_ALL_NECESSARY;
    required.Privilege[0].Luid = RtlConvertUlongToLuid(privilege);
    allowed = SePrivilegeCheck(&required, &subject, UserMode);
    SeReleaseSubjectContext(&subject);
    return allowed ? STATUS_SUCCESS : STATUS_PRIVILEGE_NOT_HELD;
}

/* The security runtime judges a new owner or integrity label by the current token, which only the
 * issuing thread has. Applying the modification to a placeholder takes that decision before the
 * request is deferred. It covers every requestor mode, because a server acts for its client in
 * kernel mode. The handle already proves access to the system list. */
NTSTATUS NTAPI ext4win_require_permitted_modification(
    PIRP irp,
    SECURITY_INFORMATION information,
    PSECURITY_DESCRIPTOR modification)
{
    /* Self-relative, owned by the system, without access lists. */
    static const struct {
        SECURITY_DESCRIPTOR_RELATIVE Header;
        UCHAR System[12];
    } placeholder = {
        { SECURITY_DESCRIPTOR_REVISION, 0, SE_SELF_RELATIVE, 20, 20, 0, 0 },
        { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }
    };
    PSECURITY_DESCRIPTOR object = (PSECURITY_DESCRIPTOR)&placeholder;
    NTSTATUS status;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    status = ext4win_require_requestor_process(irp);
    if (!NT_SUCCESS(status)) { return status; }
    status = SeSetSecurityDescriptorInfoEx(NULL, &information, modification, &object,
        SEF_AVOID_PRIVILEGE_CHECK, PagedPool, IoGetFileObjectGenericMapping());
    if (object != (PSECURITY_DESCRIPTOR)&placeholder) { (VOID)SeDeassignSecurity(&object); }
    return status;
}

/* The work item references the device until PASSIVE_LEVEL token retirement completes.
 * Queue cancellation may transfer this unique cleanup owner at DISPATCH_LEVEL. */
static VOID ext4win_subject_destroy(PEXT4WIN_REQUESTOR_SUBJECT subject)
{
    SeReleaseSubjectContext(&subject->Subject);
    IoFreeWorkItem(subject->ReleaseWork);
    ExFreePool(subject);
}

static IO_WORKITEM_ROUTINE ext4win_subject_release_worker;

_Use_decl_annotations_
static VOID ext4win_subject_release_worker(PDEVICE_OBJECT device, PVOID context)
{
    UNREFERENCED_PARAMETER(device);
    ext4win_subject_destroy((PEXT4WIN_REQUESTOR_SUBJECT)context);
}

NTSTATUS NTAPI ext4win_subject_capture(PDEVICE_OBJECT device, PIRP irp, PVOID *output)
{
    SECURITY_SUBJECT_CONTEXT captured;
    PEXT4WIN_REQUESTOR_SUBJECT subject;
    NTSTATUS status;
    *output = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    status = ext4win_capture_irp_subject(irp, &captured);
    if (!NT_SUCCESS(status)) { return status; }
    subject = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*subject), 'sR4E');
    if (subject == NULL) {
        SeReleaseSubjectContext(&captured);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    subject->ReleaseWork = IoAllocateWorkItem(device);
    if (subject->ReleaseWork == NULL) {
        ExFreePool(subject);
        SeReleaseSubjectContext(&captured);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    subject->Subject = captured;
    *output = subject;
    return STATUS_SUCCESS;
}

VOID ext4win_subject_release(PVOID context)
{
    PEXT4WIN_REQUESTOR_SUBJECT subject = context;
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        ext4win_subject_destroy(subject);
    } else {
        IoQueueWorkItem(subject->ReleaseWork, ext4win_subject_release_worker, DelayedWorkQueue, subject);
    }
}

/* Preparation/cancellation retain the work item. FsRtl takes only the pool allocation
 * and token references; no Rust or work-item destruction obligation follows transfer. */
PSECURITY_SUBJECT_CONTEXT ext4win_subject_transfer_notification(PVOID context)
{
    PEXT4WIN_REQUESTOR_SUBJECT subject = context;
    PAGED_CODE();
    IoFreeWorkItem(subject->ReleaseWork);
    subject->ReleaseWork = NULL;
    return &subject->Subject;
}

#endif
