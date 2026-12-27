/* Exercise the production attribute query by create name. The I/O Manager still owns the original
 * create: only a final answer may reach it, and every other outcome must leave it untouched. */
#include <stddef.h>
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
#define assert(value) do { if (!(value)) { ExitProcess(__LINE__); } } while (0)
#define _In_
#define _Out_
#define _Inout_
#define _Success_(condition)
#define _Must_inspect_result_
#define _In_reads_opt_(length)
#define NTAPI
#define VOID void
#define FALSE 0
#define TRUE 1
#define PASSIVE_LEVEL 0
#define APC_LEVEL 1
#define IO_NO_INCREMENT 0
#define POOL_FLAG_NON_PAGED 0x40ULL
#define SL_INVOKE_ALL 0xE0
#define UNREFERENCED_PARAMETER(value) ((void)(value))
#define NT_SUCCESS(status) ((status) >= 0)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_PENDING ((NTSTATUS)0x103L)
#define STATUS_REPARSE ((NTSTATUS)0x104L)
#define STATUS_VERIFY_REQUIRED ((NTSTATUS)0x80000016L)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#define STATUS_CANCELLED ((NTSTATUS)0xC0000120L)
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xC0000016L)
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned char BOOLEAN;
typedef unsigned char UCHAR;
typedef char CCHAR;
typedef char KPROCESSOR_MODE;
typedef unsigned long long ULONG_PTR;
typedef void *PVOID;
typedef struct { unsigned identity; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct { unsigned identity; } FILE_OBJECT, *PFILE_OBJECT;
typedef struct { BOOLEAN signalled; } KEVENT, *PKEVENT;
typedef struct { unsigned long long values[6]; ULONG attributes; } FILE_NETWORK_OPEN_INFORMATION,
    *PFILE_NETWORK_OPEN_INFORMATION;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
struct _IRP;
typedef NTSTATUS IO_COMPLETION_ROUTINE(PDEVICE_OBJECT, struct _IRP *, PVOID);
typedef struct {
    UCHAR MajorFunction, Flags, Control;
    struct { PVOID SecurityContext; ULONG Options; } Create;
    PDEVICE_OBJECT DeviceObject;
    PFILE_OBJECT FileObject;
    IO_COMPLETION_ROUTINE *CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef struct _IRP {
    IO_STATUS_BLOCK IoStatus;
    KPROCESSOR_MODE RequestorMode;
    BOOLEAN Cancel;
    PVOID UserBuffer;
    struct { struct { PVOID Thread; } Overlay; } Tail;
    IO_STACK_LOCATION stack[1];
    int current;
} IRP, *PIRP;
enum { NotificationEvent, Executive, KernelMode = 0 };

static DEVICE_OBJECT upper, volume;
static FILE_OBJECT file;
static IRP private_irp;
static PIRP original_irp;
static struct { max_align_t alignment[32]; } storage;
static int thread, pool_live, irp_live, swap_enabled = TRUE, irql;
static int fail_pool, fail_irp, wait_interrupted, cancels, blocked_waits, queued, published;
static NTSTATUS outcome;

static int KeGetCurrentIrql(void) { return irql; }
static PVOID ExAllocatePool2(unsigned long long flags, size_t size, ULONG tag)
{
    assert(flags == POOL_FLAG_NON_PAGED && size <= sizeof(storage) && tag != 0 && !pool_live);
    if (fail_pool) { return NULL; }
    pool_live = 1;
    __builtin_memset(&storage, 0, sizeof(storage));
    return &storage;
}
static void ExFreePoolWithTag(PVOID allocation, ULONG tag)
{
    assert(allocation == &storage && tag != 0 && pool_live && !irp_live);
    pool_live = 0;
}
static void KeInitializeEvent(PKEVENT event, int kind, BOOLEAN state)
{
    assert(kind == NotificationEvent && !state);
    event->signalled = FALSE;
}
static long KeSetEvent(PKEVENT event, int increment, BOOLEAN wait)
{
    assert(increment == IO_NO_INCREMENT && !wait && !event->signalled);
    event->signalled = TRUE;
    return 0;
}
static BOOLEAN KeSetKernelStackSwapEnable(BOOLEAN enable)
{
    BOOLEAN previous = (BOOLEAN)swap_enabled;
    swap_enabled = enable;
    return previous;
}
static PIRP IoAllocateIrp(CCHAR stack_size, BOOLEAN quota)
{
    assert(stack_size == 1 && !quota && !irp_live);
    if (fail_irp) { return NULL; }
    __builtin_memset(&private_irp, 0, sizeof(private_irp));
    private_irp.current = 1;
    irp_live = 1;
    return &private_irp;
}
static void IoFreeIrp(PIRP irp)
{
    assert(irp == &private_irp && irp_live && swap_enabled);
    irp_live = 0;
}
static PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP irp) { return &irp->stack[irp->current]; }
static PIO_STACK_LOCATION IoGetNextIrpStackLocation(PIRP irp) { return &irp->stack[irp->current - 1]; }
static void IoSetNextIrpStackLocation(PIRP irp) { --irp->current; }
static void IoSetCompletionRoutine(PIRP irp, IO_COMPLETION_ROUTINE *routine, PVOID context,
    BOOLEAN success, BOOLEAN error, BOOLEAN cancel)
{
    PIO_STACK_LOCATION next = IoGetNextIrpStackLocation(irp);
    assert(success && error && cancel);
    next->CompletionRoutine = routine;
    next->Context = context;
    next->Control = SL_INVOKE_ALL;
}
/* Models IoCompleteRequest: the routine takes the IRP back before the caller resumes. */
static void complete(PIRP irp, NTSTATUS status)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    assert(irp == &private_irp && irp_live && stack->Control == SL_INVOKE_ALL);
    irp->IoStatus.Status = status;
    assert(stack->CompletionRoutine(NULL, irp, stack->Context) == STATUS_MORE_PROCESSING_REQUIRED);
}
static BOOLEAN IoCancelIrp(PIRP irp)
{
    assert(irp == &private_irp && irp_live);
    ++cancels;
    irp->Cancel = TRUE;
    return TRUE;
}
static NTSTATUS FsRtlCancellableWaitForSingleObject(PVOID event, PVOID timeout, PIRP irp)
{
    assert(timeout == NULL && irp == original_irp && !swap_enabled);
    if (wait_interrupted) { return STATUS_CANCELLED; }
    complete(&private_irp, outcome);
    assert(((PKEVENT)event)->signalled);
    return STATUS_SUCCESS;
}
static NTSTATUS KeWaitForSingleObject(PVOID event, int reason, int mode, BOOLEAN alertable, PVOID timeout)
{
    assert(reason == Executive && mode == KernelMode && !alertable && timeout == NULL);
    assert(!swap_enabled && private_irp.Cancel);
    ++blocked_waits;
    complete(&private_irp, outcome);
    assert(((PKEVENT)event)->signalled);
    return STATUS_SUCCESS;
}
static void ext4win_fast_io_query_publish(PVOID buffer, const void *record, ULONG length,
    PIO_STATUS_BLOCK status)
{
    assert(!irp_live && pool_live && length == sizeof(FILE_NETWORK_OPEN_INFORMATION));
    __builtin_memcpy(buffer, record, length);
    status->Status = STATUS_SUCCESS;
    status->Information = length;
    ++published;
}
#include "open_query.h"

/* Stands in for the actor entry: it owns the private IRP and sees the create's own parameters. */
NTSTATUS NTAPI ext4win_queue_open_query(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PFILE_NETWORK_OPEN_INFORMATION output = irp->UserBuffer;
    assert(device == &volume && irp == &private_irp && !swap_enabled);
    assert(stack->DeviceObject == &volume && stack->FileObject == &file);
    assert(stack->Create.SecurityContext == &thread && stack->Create.Options == 0x01200000);
    assert(stack->Flags == 0x81 && irp->RequestorMode == 1 && irp->Tail.Overlay.Thread == &thread);
    assert((PVOID)output >= (PVOID)&storage && (PVOID)(output + 1) <= (PVOID)(&storage + 1));
    output->values[5] = 3;
    output->attributes = 0x20;
    ++queued;
    return STATUS_PENDING;
}

static BOOLEAN query(PIRP original, PFILE_NETWORK_OPEN_INFORMATION information, NTSTATUS status)
{
    BOOLEAN final;
    outcome = status;
    original_irp = original;
    final = ext4win_fast_io_query_open(original, information, &volume);
    assert(!pool_live && !irp_live && swap_enabled);
    return final;
}

int main(void)
{
    static const NTSTATUS fallback[] = { STATUS_REPARSE, STATUS_VERIFY_REQUIRED,
        STATUS_ACCESS_DENIED, STATUS_CANCELLED };
    static const NTSTATUS missing[] = { STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND };
    FILE_NETWORK_OPEN_INFORMATION information = {{0}, 0};
    IRP pristine = {0}, original;
    unsigned index;

    pristine.IoStatus.Status = STATUS_PENDING;
    pristine.RequestorMode = 1;
    pristine.Tail.Overlay.Thread = &thread;
    pristine.stack[0].Flags = 0x81;
    pristine.stack[0].Create.SecurityContext = &thread;
    pristine.stack[0].Create.Options = 0x01200000;
    pristine.stack[0].DeviceObject = &upper;
    pristine.stack[0].FileObject = &file;

    /* Outcomes that belong to an ordinary open leave the original create as it was. */
    for (index = 0; index < sizeof(fallback) / sizeof(fallback[0]); ++index) {
        original = pristine;
        assert(!query(&original, &information, fallback[index]));
        assert(__builtin_memcmp(&original, &pristine, sizeof(original)) == 0);
    }
    assert(queued == 4 && published == 0 && cancels == 0 && information.attributes == 0);

    /* Neither a failed allocation nor a raised IRQL reaches the actor. */
    original = pristine;
    fail_pool = 1;
    assert(!query(&original, &information, STATUS_SUCCESS));
    fail_pool = 0;
    fail_irp = 1;
    assert(!query(&original, &information, STATUS_SUCCESS));
    fail_irp = 0;
    irql = APC_LEVEL;
    assert(!query(&original, &information, STATUS_SUCCESS));
    irql = PASSIVE_LEVEL;
    assert(queued == 4 && __builtin_memcmp(&original, &pristine, sizeof(original)) == 0);

    /* A cancelled issuer cancels the private IRP, then waits until the actor has released it. */
    wait_interrupted = 1;
    assert(!query(&original, &information, STATUS_CANCELLED));
    assert(cancels == 1 && blocked_waits == 1);
    assert(__builtin_memcmp(&original, &pristine, sizeof(original)) == 0);
    wait_interrupted = 0;

    /* A missing name is final and carries no record. */
    for (index = 0; index < sizeof(missing) / sizeof(missing[0]); ++index) {
        original = pristine;
        assert(query(&original, &information, missing[index]));
        assert(original.IoStatus.Status == missing[index] && original.IoStatus.Information == 0);
    }
    assert(published == 0 && information.attributes == 0);

    original = pristine;
    assert(query(&original, &information, STATUS_SUCCESS));
    assert(original.IoStatus.Status == STATUS_SUCCESS && published == 1);
    assert(original.IoStatus.Information == sizeof(information));
    assert(information.values[5] == 3 && information.attributes == 0x20);
    ExitProcess(0);
}
