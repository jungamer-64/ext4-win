/* Production subject ownership with an independent effective-token and IRQL oracle. */
#include <stddef.h>
#define assert(condition) do { if (!(condition)) { __builtin_trap(); } } while (0)
#define PASSIVE_LEVEL 0
#define DISPATCH_LEVEL 2
#define POOL_FLAG_NON_PAGED 1
#define STATUS_SUCCESS 0
#define STATUS_INVALID_DEVICE_STATE (-1)
#define STATUS_INSUFFICIENT_RESOURCES (-2)
#define STATUS_ACCESS_DENIED (-3)
#define STATUS_INVALID_PARAMETER (-4)
#define STATUS_PRIVILEGE_NOT_HELD (-5)
#define STATUS_INVALID_OWNER (-6)
#define SEF_AVOID_PRIVILEGE_CHECK 8
#define PagedPool 1
#define SE_SELF_RELATIVE 0x8000
#define SECURITY_DESCRIPTOR_REVISION 1
#define KernelMode 0
#define UserMode 1
#define SE_MANAGE_VOLUME_PRIVILEGE 28
#define PRIVILEGE_SET_ALL_NECESSARY 1
#define NT_SUCCESS(status) ((status) >= 0)
#define FIELD_OFFSET(type, field) offsetof(type, field)
#define C_ASSERT(condition) _Static_assert(condition, #condition)
#define TRUE 1
#define DelayedWorkQueue 0
#define PAGED_CODE() assert(irql == PASSIVE_LEVEL)
#define VOID void
#define NTAPI
#define _Use_decl_annotations_
#define _IRQL_requires_max_(level)
#define UNREFERENCED_PARAMETER(value) ((void)(value))
typedef int NTSTATUS, KPROCESSOR_MODE, BOOLEAN;
typedef unsigned ULONG;
typedef void *PVOID;
typedef PVOID PSECURITY_DESCRIPTOR;
typedef struct { unsigned identity; } GENERIC_MAPPING, *PGENERIC_MAPPING;
typedef unsigned char UCHAR;
typedef ULONG SECURITY_INFORMATION, *PSECURITY_INFORMATION;
typedef struct {
    UCHAR Revision, Sbz1;
    unsigned short Control;
    ULONG Owner, Group, Sacl, Dacl;
} SECURITY_DESCRIPTOR_RELATIVE;
typedef struct { unsigned token; } SECURITY_SUBJECT_CONTEXT;
typedef SECURITY_SUBJECT_CONTEXT *PSECURITY_SUBJECT_CONTEXT;
typedef struct { unsigned identity; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct { unsigned identity; } EPROCESS, *PEPROCESS;
typedef struct { unsigned token; PEPROCESS process; } ETHREAD, *PETHREAD;
typedef struct {
    struct { struct { PETHREAD Thread; } Overlay; } Tail;
    KPROCESSOR_MODE RequestorMode;
    PEPROCESS process;
} IRP, *PIRP;
typedef struct {
    unsigned PrivilegeCount, Control;
    struct { unsigned Luid; } Privilege[1];
} PRIVILEGE_SET;
typedef VOID IO_WORKITEM_ROUTINE(PDEVICE_OBJECT, PVOID);
typedef IO_WORKITEM_ROUTINE *PIO_WORKITEM_ROUTINE;
typedef struct { PIO_WORKITEM_ROUTINE routine; PVOID context; } IO_WORKITEM, *PIO_WORKITEM;
static DEVICE_OBJECT device;
static int irql, pools, works, subjects, fail_pool, fail_work;
static const unsigned caller_token = 99;
static int management_privilege;
static PETHREAD current_thread;
static PEPROCESS current_process;
static PIO_WORKITEM queued;
static _Alignas(16) unsigned char pool[256];
static IO_WORKITEM release_work;
static int KeGetCurrentIrql(void) { return irql; }
static unsigned RtlConvertUlongToLuid(unsigned privilege_id) { return privilege_id; }
static PEPROCESS IoGetRequestorProcess(PIRP irp) { return irp->process; }
static PEPROCESS PsGetThreadProcess(PETHREAD thread) { return thread->process; }
static PEPROCESS PsGetCurrentProcess(void) { return current_process; }
static PETHREAD PsGetCurrentThread(void) { return current_thread; }
static BOOLEAN SePrivilegeCheck(PRIVILEGE_SET *required, PSECURITY_SUBJECT_CONTEXT subject, KPROCESSOR_MODE mode)
{
    assert(irql == PASSIVE_LEVEL && mode == UserMode);
    assert(required->PrivilegeCount == 1 && required->Control == PRIVILEGE_SET_ALL_NECESSARY);
    if (subject->token == caller_token) { return TRUE; }
    assert(subject->token == 77);
    assert(required->Privilege[0].Luid == SE_MANAGE_VOLUME_PRIVILEGE);
    return management_privilege;
}
static GENERIC_MAPPING file_mapping;
static unsigned assignable_owner;
static int assigned_descriptors;
static PGENERIC_MAPPING IoGetFileObjectGenericMapping(void) { return &file_mapping; }
/* The owner is valid only for the thread's effective token. */
static NTSTATUS SeSetSecurityDescriptorInfoEx(PVOID target, PSECURITY_INFORMATION information,
    PSECURITY_DESCRIPTOR modification, PSECURITY_DESCRIPTOR *object, ULONG flags, int pool_type,
    PGENERIC_MAPPING mapping)
{
    const SECURITY_DESCRIPTOR_RELATIVE *header = *object;
    const UCHAR *sid = (const UCHAR *)header + header->Owner;
    assert(irql == PASSIVE_LEVEL && target == NULL && *information == 1 && mapping == &file_mapping);
    assert(flags == SEF_AVOID_PRIVILEGE_CHECK && pool_type == PagedPool);
    assert(header->Revision == 1 && header->Control == SE_SELF_RELATIVE && header->Group == 20);
    assert(header->Owner == sizeof(*header) && header->Sacl == 0 && header->Dacl == 0);
    assert(sid[0] == 1 && sid[1] == 1 && sid[7] == 5 && sid[8] == 18);
    if (*(unsigned *)modification != assignable_owner) { return STATUS_INVALID_OWNER; }
    assigned_descriptors++;
    *object = modification;
    return STATUS_SUCCESS;
}
static NTSTATUS SeDeassignSecurity(PSECURITY_DESCRIPTOR *assigned)
{
    assert(assigned_descriptors == 1 && *assigned != NULL);
    assigned_descriptors--;
    *assigned = NULL;
    return STATUS_SUCCESS;
}
static PVOID ExAllocatePool2(int flags, size_t bytes, unsigned tag)
{
    assert(flags == POOL_FLAG_NON_PAGED && tag != 0);
    if (fail_pool) { return NULL; }
    assert(pools == 0 && bytes <= sizeof(pool));
    pools++;
    return pool;
}
static void ExFreePool(PVOID memory) { assert(pools == 1 && memory == pool); pools--; }
static PIO_WORKITEM IoAllocateWorkItem(PDEVICE_OBJECT observed)
{
    assert(observed == &device);
    if (fail_work) { return NULL; }
    assert(works == 0);
    works++;
    return &release_work;
}
static void IoFreeWorkItem(PIO_WORKITEM work) { assert(works == 1 && work == &release_work); works--; }
static void IoQueueWorkItem(PIO_WORKITEM work, PIO_WORKITEM_ROUTINE routine, int queue, PVOID context)
{
    assert(irql == DISPATCH_LEVEL && queue == DelayedWorkQueue && queued == NULL);
    work->routine = routine; work->context = context; queued = work;
}
static void SeCaptureSubjectContext(SECURITY_SUBJECT_CONTEXT *subject)
{
    assert(irql == PASSIVE_LEVEL && current_thread != NULL);
    subjects++;
    subject->token = current_thread->token;
}
static void SeReleaseSubjectContext(SECURITY_SUBJECT_CONTEXT *subject)
{ assert(irql == PASSIVE_LEVEL && subject->token == 77 && subjects == 1); subjects--; }
#include "requestor_subject.h"

int main(void)
{
    PVOID subject = NULL;
    EPROCESS process = {1}, unrelated = {2};
    ETHREAD thread = {77, &process};
    ETHREAD worker = {99, &process};
    IRP request = {{{&thread}}, UserMode, &process};
    current_thread = &thread;
    current_process = &process;
    fail_pool = 1;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INSUFFICIENT_RESOURCES);
    assert(subject == NULL && pools == 0 && works == 0);
    fail_pool = 0; fail_work = 1;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INSUFFICIENT_RESOURCES);
    assert(subject == NULL && pools == 0 && works == 0);
    fail_work = 0;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_SUCCESS);
    ext4win_subject_release(subject);
    assert(subjects == 0 && works == 0 && pools == 0);
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_SUCCESS);
    irql = DISPATCH_LEVEL;
    ext4win_subject_release(subject);
    assert(subjects == 1 && works == 1 && pools == 1 && queued != NULL);
    irql = PASSIVE_LEVEL;
    {
        PIO_WORKITEM owner = queued;
        queued = NULL;
        owner->routine(&device, owner->context);
    }
    assert(subjects == 0 && works == 0 && pools == 0);

    request.RequestorMode = 2;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INVALID_PARAMETER);
    assert(subject == NULL && subjects == 0 && pools == 0);
    request.RequestorMode = KernelMode;
    assert(ext4win_require_requestor_privilege(&request, SE_MANAGE_VOLUME_PRIVILEGE) == STATUS_SUCCESS);
    assert(subjects == 0);
    request.RequestorMode = UserMode;
    request.Tail.Overlay.Thread = NULL;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INVALID_DEVICE_STATE);
    assert(ext4win_require_requestor_privilege(&request, SE_MANAGE_VOLUME_PRIVILEGE)
        == STATUS_INVALID_DEVICE_STATE);
    request.Tail.Overlay.Thread = &thread;
    request.process = &unrelated;
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INVALID_DEVICE_STATE);
    assert(subject == NULL && subjects == 0);
    request.process = &process;
    assert(ext4win_require_requestor_privilege(&request, SE_MANAGE_VOLUME_PRIVILEGE)
        == STATUS_PRIVILEGE_NOT_HELD);

    {
        unsigned own = 5, other = 6;
        assignable_owner = own;
        assert(ext4win_require_permitted_modification(&request, 1, &own) == STATUS_SUCCESS);
        assert(ext4win_require_permitted_modification(&request, 1, &other) == STATUS_INVALID_OWNER);
        /* A server that acts for a client is held to the client's rights. */
        request.RequestorMode = KernelMode;
        assert(ext4win_require_permitted_modification(&request, 1, &own) == STATUS_SUCCESS);
        assert(ext4win_require_permitted_modification(&request, 1, &other) == STATUS_INVALID_OWNER);
        assert(subjects == 0 && assigned_descriptors == 0);
        request.RequestorMode = UserMode;
    }

    /* A same-process worker cannot use either its own token or the issuing thread's new token. */
    current_thread = &worker;
    thread.token = caller_token;
    assert(ext4win_require_requestor_privilege(&request, SE_MANAGE_VOLUME_PRIVILEGE)
        == STATUS_INVALID_DEVICE_STATE);
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_INVALID_DEVICE_STATE);
    assert(subject == NULL && subjects == 0 && works == 0 && pools == 0);
    current_thread = &thread;
    thread.token = 77;

    management_privilege = 1;
    assert(ext4win_require_requestor_privilege(&request, SE_MANAGE_VOLUME_PRIVILEGE) == STATUS_SUCCESS);
    assert(ext4win_subject_capture(&device, &request, &subject) == STATUS_SUCCESS);
    {
        PSECURITY_SUBJECT_CONTEXT transferred = ext4win_subject_transfer_notification(subject);
        assert(transferred == (PSECURITY_SUBJECT_CONTEXT)pool && transferred->token == 77);
        assert(works == 0 && subjects == 1 && pools == 1);
        /* FsRtl alone now consumes the context and the matching pool allocation. */
        SeReleaseSubjectContext(transferred);
        ExFreePool(transferred);
    }
    assert(subjects == 0 && works == 0 && pools == 0);
    return 0;
}
