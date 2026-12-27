#include <stddef.h>
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
#define assert(value) do { if (!(value)) { ExitProcess(__LINE__); } } while (0)
#define NTAPI __stdcall
#define IRP_MJ_CREATE 0
#define IRP_MJ_READ 3
#define NT_SUCCESS(status) ((status) >= 0)
typedef long NTSTATUS;
typedef enum { IoPriorityVeryLow, IoPriorityLow, IoPriorityNormal } IO_PRIORITY_HINT;
typedef struct { int initialized; IO_PRIORITY_HINT IoPriority; } IO_PRIORITY_INFO, *PIO_PRIORITY_INFO;
typedef void *PETHREAD;
typedef int FILE_OBJECT, *PFILE_OBJECT;
typedef struct { unsigned char MajorFunction; PFILE_OBJECT FileObject; }
    IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef struct { IO_STACK_LOCATION stack; } IRP, *PIRP;
static int thread;
static PIRP seen_irp;
static PFILE_OBJECT seen_file;
static NTSTATUS result;
static PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP irp) { return &irp->stack; }
static PETHREAD PsGetCurrentThread(void) { return &thread; }
static void IoInitializePriorityInfo(PIO_PRIORITY_INFO info)
{
    info->initialized = 1;
    info->IoPriority = IoPriorityNormal;
}
static NTSTATUS IoRetrievePriorityInfo(
    PIRP irp, PFILE_OBJECT file, PETHREAD issuing, PIO_PRIORITY_INFO info)
{
    assert(info->initialized == 1 && issuing == &thread);
    seen_irp = irp;
    seen_file = file;
    info->IoPriority = IoPriorityVeryLow;
    return result;
}
#include "io_priority.h"
int main(void)
{
    FILE_OBJECT file = 0;
    IRP irp = { { IRP_MJ_READ, &file } };
    assert(ext4win_requestor_io_priority(&irp) == IoPriorityVeryLow);
    assert(seen_irp == &irp && seen_file == &file);
    irp.stack.MajorFunction = IRP_MJ_CREATE;
    assert(ext4win_requestor_io_priority(&irp) == IoPriorityVeryLow);
    assert(seen_file == NULL);
    result = -1;
    assert(ext4win_requestor_io_priority(&irp) == IoPriorityNormal);
    ExitProcess(0);
}
