/* Exercise the production Fast I/O query boundary. Admission and snapshot capture own
 * MainResource; record encoding and the raw requestor copy must run after its release,
 * so a faulting requestor buffer completes the query without retaining the resource. */
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
#define assert(value) do { if (!(value)) { ExitProcess(__LINE__); } } while (0)
#define _In_
#define _Out_
#define _Success_(condition)
#define _Out_writes_bytes_(length)
#define _In_reads_bytes_(length)
#define _IRQL_requires_max_(level)
#define _Must_inspect_result_
#define NTAPI
#define NULL ((void *)0)
#define VOID void
#define FALSE 0
#define UserMode 1
#define TRUE 1
#define UNREFERENCED_PARAMETER(value) ((void)(value))
#define NT_SUCCESS(status) ((status) >= 0)
#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002L)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#define STATUS_IN_PAGE_ERROR ((NTSTATUS)0xC0000006L)
#define STATUS_ILLEGAL_INSTRUCTION ((NTSTATUS)0xC000001DL)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#define STATUS_INSTRUCTION_MISALIGNMENT ((NTSTATUS)0xC00000AAL)
#define STATUS_INVALID_USER_BUFFER ((NTSTATUS)0xC00000E8L)

typedef long NTSTATUS;
typedef long LONG;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned char BOOLEAN;
typedef unsigned char UCHAR;
typedef char KPROCESSOR_MODE;
typedef void *PVOID;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
typedef struct { unsigned identity; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct { BOOLEAN ReadAccess; } FILE_OBJECT, *PFILE_OBJECT;
typedef struct { unsigned held; } ERESOURCE, *PERESOURCE;
typedef struct { unsigned held; } FAST_MUTEX;
typedef struct { long long QuadPart; } LARGE_INTEGER;
enum { FastIoIsQuestionable, FastIoIsPossible };
typedef struct _EXT4WIN_STREAM_CONTEXT {
    ERESOURCE MainResource;
    FAST_MUTEX HeaderMutex;
    LONG MetadataValid;
    LONG NamespaceQueryFallback;
    unsigned PublishedMetadata;
    long long AllocationCharge;
    struct { LARGE_INTEGER FileSize; UCHAR IsFastIoPossible; } Header;
    struct _EXT4WIN_STREAM_CONTEXT *VolumeStream;
    PVOID RustState;
    PVOID SectionState;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;
typedef struct { unsigned Metadata; LARGE_INTEGER AllocationSize, EndOfFile; } EXT4WIN_FAST_IO_QUERY_SNAPSHOT,
    *PEXT4WIN_FAST_IO_QUERY_SNAPSHOT;
typedef struct { unsigned long long times[4]; ULONG attributes; } FILE_BASIC_INFORMATION,
    *PFILE_BASIC_INFORMATION;
typedef struct { unsigned long long sizes[2]; ULONG links; } FILE_STANDARD_INFORMATION,
    *PFILE_STANDARD_INFORMATION;
typedef struct { unsigned long long values[6]; ULONG attributes; } FILE_NETWORK_OPEN_INFORMATION,
    *PFILE_NETWORK_OPEN_INFORMATION;
unsigned long __cdecl _exception_code(void);
#define GetExceptionCode() ((NTSTATUS)_exception_code())
#define RtlZeroMemory(destination, length) __builtin_memset((destination), 0, (length))

static BOOLEAN FsRtlIsNtstatusExpected(NTSTATUS status)
{
    return (status != STATUS_DATATYPE_MISALIGNMENT) && (status != STATUS_ACCESS_VIOLATION) &&
        (status != STATUS_ILLEGAL_INSTRUCTION) && (status != STATUS_INSTRUCTION_MISALIGNMENT);
}
static void ProbeForRead(PVOID address, ULONG length, ULONG alignment)
{
    (void)address; (void)length; (void)alignment;
    assert(0);
}
static void RtlCopyVolatileMemory(volatile void *destination, volatile const void *source,
    unsigned long long length)
{
    volatile unsigned char *output = destination;
    volatile const unsigned char *input = source;
    while (length-- != 0) { *output++ = *input++; }
}
#include "requestor_access.h"

static EXT4WIN_STREAM_CONTEXT volume;
static EXT4WIN_STREAM_CONTEXT stream = { .MetadataValid = TRUE, .PublishedMetadata = 0x5a,
    .AllocationCharge = 4096, .Header = { { 120 }, FastIoIsPossible }, .VolumeStream = &volume };
static FILE_OBJECT file = { TRUE };
static DEVICE_OBJECT device;
static BOOLEAN verifying, contended, promote_on_acquire;
static unsigned acquisitions, releases, encodings;

static BOOLEAN ext4win_stream_fast_io_stream(PFILE_OBJECT observed, PEXT4WIN_STREAM_CONTEXT *stream_out)
{
    assert(observed == &file && stream.MainResource.held == 0);
    *stream_out = &stream;
    return TRUE;
}
static BOOLEAN wdk_sys_acquire_resource_shared(PERESOURCE resource, BOOLEAN wait)
{
    assert(resource == &stream.MainResource && resource->held == 0);
    if (contended) {
        assert(!wait);
        return FALSE;
    }
    if (promote_on_acquire) { stream.Header.IsFastIoPossible = FastIoIsPossible; }
    resource->held = 1;
    ++acquisitions;
    return TRUE;
}
static BOOLEAN ext4win_storage_verify_required(const void *state)
{
    assert(state == volume.RustState && stream.MainResource.held);
    return verifying;
}
static ULONG ext4win_file_flags(PFILE_OBJECT observed) { assert(observed == &file); return 0; }
static UCHAR ext4win_storage_media_state(const void *state) { assert(state == volume.RustState); return 0; }
static UCHAR ext4win_storage_io_policy(const void *state) { assert(state == volume.RustState); return 0; }
static ULONG ext4win_section_phase(const void *state) { assert(state == stream.SectionState); return 0; }
/* Rust owns the decision; this fixture models it from the observations it receives. */
static BOOLEAN ext4win_fast_io_query_admit(ULONG flags, UCHAR read_access, UCHAR possible,
    UCHAR media, UCHAR verify_required, UCHAR section, UCHAR policy)
{
    assert(stream.MainResource.held && flags == 0 && media == 0 && section == 0 && policy == 0);
    assert(verify_required == verifying);
    return read_access && possible && !verify_required;
}
static BOOLEAN ExTryToAcquireFastMutex(FAST_MUTEX *mutex)
{
    assert(mutex == &stream.HeaderMutex && stream.MainResource.held == 1);
    if (mutex->held) { return FALSE; }
    mutex->held = 1;
    return TRUE;
}
static void ExAcquireFastMutex(FAST_MUTEX *mutex)
{
    assert(ExTryToAcquireFastMutex(mutex));
}
static void ExReleaseFastMutex(FAST_MUTEX *mutex)
{
    assert(mutex == &stream.HeaderMutex && mutex->held && stream.MainResource.held == 1);
    mutex->held = 0;
}
static LONG InterlockedCompareExchange(volatile LONG *value, LONG exchange, LONG compare)
{
    LONG prior = *value;
    assert(stream.HeaderMutex.held);
    if (prior == compare) { *value = exchange; }
    return prior;
}
static void wdk_sys_release_resource(PERESOURCE resource)
{
    assert(resource == &stream.MainResource && resource->held == 1);
    resource->held = 0;
    ++releases;
}
static void ext4win_fast_io_basic_record(const EXT4WIN_FAST_IO_QUERY_SNAPSHOT *snapshot,
    PFILE_BASIC_INFORMATION output)
{
    assert(snapshot->Metadata == 0x5a && stream.MainResource.held == 0 && !stream.HeaderMutex.held);
    ++encodings;
    output->attributes = 0x20;
}
static void ext4win_fast_io_standard_record(const EXT4WIN_FAST_IO_QUERY_SNAPSHOT *snapshot,
    PFILE_STANDARD_INFORMATION output)
{
    assert(snapshot->AllocationSize.QuadPart == 4096 && stream.MainResource.held == 0 && !stream.HeaderMutex.held);
    ++encodings;
    output->links = 2;
}
static void ext4win_fast_io_network_record(const EXT4WIN_FAST_IO_QUERY_SNAPSHOT *snapshot,
    PFILE_NETWORK_OPEN_INFORMATION output)
{
    assert(snapshot->EndOfFile.QuadPart == 120 && stream.MainResource.held == 0 && !stream.HeaderMutex.held);
    ++encodings;
    output->attributes = 0x80;
}

#include "fast_io_query.h"

/* Unmapped in every Windows user address space: the first 64 KiB are never allocated. */
#define UNMAPPED_ADDRESS ((void *)(unsigned long long)0x10)

static void assert_balanced(unsigned expected_acquisitions)
{
    assert(acquisitions == expected_acquisitions && releases == expected_acquisitions);
    assert(stream.MainResource.held == 0);
}

int main(void)
{
    IO_STATUS_BLOCK status;
    FILE_BASIC_INFORMATION basic = { { 0 }, 0 };
    FILE_STANDARD_INFORMATION standard = { { 0 }, 0 };
    FILE_NETWORK_OPEN_INFORMATION network = { { 0 }, 0 };

    assert(ext4win_fast_io_query_basic_info(&file, TRUE, &basic, &status, &device));
    assert(status.Status == STATUS_SUCCESS && status.Information == sizeof(basic));
    assert(basic.attributes == 0x20);
    assert_balanced(1);

    /* A raw requestor buffer can fault after the I/O Manager probe. */
    assert(ext4win_fast_io_query_basic_info(&file, TRUE, UNMAPPED_ADDRESS, &status, &device));
    assert(status.Status == STATUS_ACCESS_VIOLATION && status.Information == 0);
    assert_balanced(2);

    assert(ext4win_fast_io_query_standard_info(&file, TRUE, &standard, &status, &device));
    assert(status.Status == STATUS_SUCCESS && status.Information == sizeof(standard));
    assert(standard.links == 2);
    assert(ext4win_fast_io_query_standard_info(&file, TRUE, UNMAPPED_ADDRESS, &status, &device));
    assert(status.Status == STATUS_ACCESS_VIOLATION && status.Information == 0);
    assert_balanced(4);

    assert(ext4win_fast_io_query_network_open_info(&file, TRUE, &network, &status, &device));
    assert(status.Status == STATUS_SUCCESS && status.Information == sizeof(network));
    assert(network.attributes == 0x80);
    assert(ext4win_fast_io_query_network_open_info(&file, TRUE, UNMAPPED_ADDRESS, &status, &device));
    assert(status.Status == STATUS_ACCESS_VIOLATION && status.Information == 0);
    assert_balanced(6);
    assert(encodings == 6);

    /* Rejected snapshots release the resource and fall back without encoding. */
    stream.MetadataValid = FALSE;
    assert(!ext4win_fast_io_query_basic_info(&file, TRUE, &basic, &status, &device));
    assert(status.Status == STATUS_NOT_SUPPORTED && status.Information == 0);
    assert_balanced(7);
    assert(encodings == 6);

    verifying = TRUE;
    assert(!ext4win_fast_io_query_basic_info(&file, TRUE, &basic, &status, &device));
    assert_balanced(8);
    verifying = FALSE;
    stream.MetadataValid = TRUE;
    contended = TRUE;
    assert(!ext4win_fast_io_query_basic_info(&file, FALSE, &basic, &status, &device));
    assert_balanced(8);
    contended = FALSE;

    /* Use the byte-lock projection observed after resource acquisition. */
    stream.Header.IsFastIoPossible = FastIoIsQuestionable;
    assert(!ext4win_fast_io_query_basic_info(&file, FALSE, &basic, &status, &device));
    assert_balanced(9);
    assert(encodings == 6);
    promote_on_acquire = TRUE;
    assert(ext4win_fast_io_query_basic_info(&file, FALSE, &basic, &status, &device));
    assert_balanced(10);
    assert(encodings == 7);
    promote_on_acquire = FALSE;

    stream.HeaderMutex.held = 1;
    assert(!ext4win_fast_io_query_basic_info(&file, FALSE, &basic, &status, &device));
    assert(!ext4win_fast_io_query_standard_info(&file, FALSE, &standard, &status, &device));
    assert(!ext4win_fast_io_query_network_open_info(&file, FALSE, &network, &status, &device));
    assert(status.Status == STATUS_NOT_SUPPORTED && status.Information == 0);
    assert_balanced(13);
    assert(stream.HeaderMutex.held && encodings == 7);
    stream.HeaderMutex.held = 0;
    assert(ext4win_fast_io_query_basic_info(&file, FALSE, &basic, &status, &device));
    assert(status.Status == STATUS_SUCCESS && status.Information == sizeof(basic));
    assert_balanced(14);
    assert(!stream.HeaderMutex.held && encodings == 8);
    ExitProcess(0);
}
