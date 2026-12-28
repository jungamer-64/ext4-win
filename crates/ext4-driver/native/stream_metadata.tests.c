/* Execute header publication and Cc size projection against a cache-map lifetime oracle.
 * Rust selects each transition; this oracle checks that the native commit is conditional on
 * the observed publication identity, stores the selected pending value unchanged and never
 * waits for MainResource. Kernel Cc/MM behavior
 * and actual IRP scheduling remain the live-test contract. */
#define assert(condition) do { if (!(condition)) { __builtin_trap(); } } while (0)
#define _IRQL_requires_max_(level)
#define _Must_inspect_result_
#define _In_
#define _Out_
#define PBOOLEAN BOOLEAN *
#define NTAPI
#define NULL ((void *)0)
#define FALSE 0
#define TRUE 1
#define EXT4WIN_CATCH_EXPECTED_EXCEPTIONS 1
#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER (-1)
#define STATUS_UNSUCCESSFUL (-3)
#define NT_SUCCESS(status) ((status) >= 0)
#define VOID void

typedef int NTSTATUS;
typedef int BOOLEAN;
typedef long LONG;
typedef unsigned ULONG;
typedef unsigned long long ULONGLONG;
typedef unsigned long long ULONG_PTR;
typedef long long LONGLONG;
typedef void *PVOID;
typedef struct { LONGLONG QuadPart; } LARGE_INTEGER;
typedef struct { unsigned held; } FAST_MUTEX;
typedef struct { unsigned readers; unsigned writer; } ERESOURCE;
typedef struct { unsigned references; } FILE_OBJECT, *PFILE_OBJECT;
typedef struct { PFILE_OBJECT SharedCacheMap; } SECTION_OBJECT_POINTERS;
typedef struct {
    LARGE_INTEGER AllocationSize, FileSize, ValidDataLength;
} CC_FILE_SIZES;
typedef struct { ULONGLONG Epoch; ULONG NumberOfLinks, CachedWritableData; } EXT4WIN_PUBLISHED_STREAM_METADATA;
typedef struct {
    CC_FILE_SIZES Header;
    FAST_MUTEX HeaderMutex;
    ERESOURCE MainResource;
    SECTION_OBJECT_POINTERS SectionObjects;
    LONGLONG AllocationCharge;
    LONGLONG CommittedFileSize, AppendLimit;
    ULONG AppendUnit;
    EXT4WIN_PUBLISHED_STREAM_METADATA PublishedMetadata;
    BOOLEAN MetadataValid;
    volatile LONG CacheProjectionPending;
    ULONG Kind;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;

#define GetExceptionCode() ((NTSTATUS)__exception_code())
__declspec(dllimport) void __stdcall RaiseException(ULONG, ULONG, ULONG, const ULONG_PTR *);

static EXT4WIN_STREAM_CONTEXT stream;
static FILE_OBJECT cache_file;
static unsigned cache_calls, reference_calls;
static NTSTATUS cache_result;
static BOOLEAN reference_missing, reference_raises, cache_raises;
static CC_FILE_SIZES cache_sizes;
/* Arbitrary nonzero values: this boundary must not derive policy from them. */
enum { SETTLED = 0, PROJECTED = 41, RETAINED = 42 };
static LONG release_asked;
/* Rust's release policy, reduced to a recorded answer. */
static BOOLEAN ext4win_cache_projection_on_release(LONG pending)
{
    assert(stream.MainResource.writer == 1);
    release_asked = pending;
    return pending == PROJECTED;
}

static PEXT4WIN_STREAM_CONTEXT ext4win_stream_from_header(PVOID header)
{
    assert(header == NULL || header == &stream.Header);
    return header == NULL ? NULL : &stream;
}
/* Every pending-projection transition happens while some thread owns MainResource. */
static LONG InterlockedExchange(volatile LONG *target, LONG value)
{
    LONG previous = *target;
    assert(target == &stream.CacheProjectionPending && stream.MainResource.writer == 1);
    *target = value;
    return previous;
}
static LONG InterlockedCompareExchange(volatile LONG *target, LONG exchange, LONG comparand)
{
    LONG previous = *target;
    assert(target == &stream.CacheProjectionPending);
    if (previous == comparand) { *target = exchange; }
    return previous;
}
static void ExAcquireFastMutex(FAST_MUTEX *mutex)
{
    assert(mutex == &stream.HeaderMutex && mutex->held == 0);
    mutex->held = 1;
}
static void ExReleaseFastMutex(FAST_MUTEX *mutex)
{
    assert(mutex == &stream.HeaderMutex && mutex->held == 1);
    mutex->held = 0;
}
static PFILE_OBJECT CcGetFileObjectFromSectionPtrsRef(SECTION_OBJECT_POINTERS *sections)
{
    assert(sections == &stream.SectionObjects && sections->SharedCacheMap == &cache_file);
    assert(stream.MainResource.writer == 1 && stream.HeaderMutex.held == 0);
    reference_calls++;
    if (reference_raises) { RaiseException((ULONG)STATUS_UNSUCCESSFUL, 0, 0, NULL); }
    if (reference_missing) { return NULL; }
    cache_file.references++;
    return &cache_file;
}
static NTSTATUS CcSetFileSizesEx(PFILE_OBJECT file, const CC_FILE_SIZES *sizes)
{
    assert(file == &cache_file && file->references == 1);
    assert(stream.MainResource.writer == 1 && stream.HeaderMutex.held == 0);
    /* Cc observes an already committed, coherent header tuple. */
    assert(stream.MetadataValid && stream.PublishedMetadata.Epoch != 0);
    assert(sizes->AllocationSize.QuadPart == stream.Header.AllocationSize.QuadPart);
    assert(sizes->FileSize.QuadPart == stream.Header.FileSize.QuadPart);
    assert(sizes->ValidDataLength.QuadPart == stream.Header.ValidDataLength.QuadPart);
    cache_calls++;
    if (cache_raises) { RaiseException((ULONG)STATUS_UNSUCCESSFUL, 0, 0, NULL); }
    if (cache_result == STATUS_SUCCESS) { cache_sizes = *sizes; }
    return cache_result;
}
/* Only deferred deletion is declared: the last reference must never delete the object, and
 * so send IRP_MJ_CLOSE, on the publishing or projecting thread. */
static void ObDereferenceObjectDeferDelete(PFILE_OBJECT file)
{
    assert(file == &cache_file && file->references == 1);
    assert(stream.MainResource.writer == 1 && stream.HeaderMutex.held == 0);
    file->references--;
}

#include "stream_metadata.h"

static void observe(BOOLEAN published, ULONGLONG epoch, LONGLONG allocation, LONGLONG eof,
    LONGLONG charge)
{
    BOOLEAN observed_published = 99;
    ULONGLONG observed_epoch = 99;
    LONGLONG observed_allocation = -1, observed_eof = -1, observed_vdl = -1, observed_charge = -1;
    LONGLONG observed_committed = -1;
    assert(ext4win_stream_observe_publication(&stream.Header, &observed_published, &observed_epoch,
        &observed_allocation, &observed_eof, &observed_vdl, &observed_charge,
        &observed_committed) == STATUS_SUCCESS);
    assert(observed_committed == stream.CommittedFileSize);
    assert(observed_published == published && (!published || observed_epoch == epoch));
    assert(observed_allocation == allocation && observed_eof == eof && observed_vdl == eof);
    assert(observed_charge == charge && stream.HeaderMutex.held == 0);
}

static NTSTATUS commit(BOOLEAN observed_published, ULONGLONG observed_epoch, LONG projection,
    ULONGLONG epoch, LONGLONG allocation, LONGLONG eof, LONGLONG charge)
{
    const EXT4WIN_PUBLISHED_STREAM_METADATA metadata = { epoch, 2, epoch == 1 };
    const unsigned owner = stream.MainResource.writer;
    const unsigned readers = stream.MainResource.readers;
    const NTSTATUS status = ext4win_stream_commit_publication(&stream.Header, observed_published,
        observed_epoch, projection, allocation, eof, eof, charge, eof + 100, 512, &metadata);
    /* Every commit states the end of file of its epoch, whether or not the header moves. */
    assert(status != STATUS_SUCCESS || stream.CommittedFileSize == eof);
    /* Publication never acquires MainResource: its owners may be awaiting the reactor. */
    assert(stream.HeaderMutex.held == 0 && stream.MainResource.writer == owner);
    assert(stream.MainResource.readers == readers && cache_file.references == 0);
    return status;
}

static LONG pending(void)
{
    LONG observed = -1;
    assert(ext4win_stream_observe_projection(&stream.Header, &observed) == STATUS_SUCCESS);
    return observed;
}

int main(void)
{
    stream.Kind = 1;
    stream.Header.AllocationSize.QuadPart = 8192;
    stream.Header.FileSize.QuadPart = 8192;
    stream.Header.ValidDataLength.QuadPart = 8192;
    stream.SectionObjects.SharedCacheMap = &cache_file;
    observe(FALSE, 0, 8192, 8192, 0);

    /* Rename/link/timestamps and physical charge commit while read-ahead awaits paging. */
    stream.MainResource.readers = 1;
    assert(commit(FALSE, 0, SETTLED, 1, 16384, 4096, 4096) == STATUS_SUCCESS);
    observe(TRUE, 1, 8192, 8192, 4096);
    assert(stream.PublishedMetadata.NumberOfLinks == 2 && stream.PublishedMetadata.CachedWritableData);
    assert(commit(TRUE, 1, SETTLED, 2, 8192, 8192, 12288) == STATUS_SUCCESS);
    observe(TRUE, 2, 8192, 8192, 12288);
    assert(!stream.CacheProjectionPending && reference_calls == 0 && cache_calls == 0);

    /* The commits above selected no size change, so they opened no append window. */
    assert(stream.AppendLimit == 0 && stream.AppendUnit == 0);

    /* A publication that did not observe the current identity commits nothing. */
    assert(commit(FALSE, 0, SETTLED, 3, 8192, 8192, 1) == STATUS_INVALID_PARAMETER);
    assert(commit(TRUE, 1, PROJECTED, 3, 16384, 12288, 1) == STATUS_INVALID_PARAMETER);
    observe(TRUE, 2, 8192, 8192, 12288);
    assert(stream.PublishedMetadata.Epoch == 2 && !stream.CacheProjectionPending);
    stream.MainResource.readers = 0;

    /* An exclusive owner commits a new size tuple and brings Cc to that committed tuple. */
    stream.MainResource.writer = 1;
    cache_result = STATUS_SUCCESS;
    assert(commit(TRUE, 2, PROJECTED, 3, 16384, 12288, 8192) == STATUS_SUCCESS);
    observe(TRUE, 3, 16384, 12288, 8192);
    assert(stream.AppendLimit == 12388 && stream.AppendUnit == 512);
    assert(stream.CacheProjectionPending && cache_calls == 0);
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_SUCCESS);
    assert(!stream.CacheProjectionPending && cache_calls == 1 && cache_file.references == 0);
    assert(cache_sizes.AllocationSize.QuadPart == 16384 && cache_sizes.FileSize.QuadPart == 12288);
    assert(cache_sizes.ValidDataLength.QuadPart == 12288);
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_SUCCESS && cache_calls == 1);

    /* Returned and raised Cc failures preserve the commit, release every reference and leave
     * the projection pending for the next exclusive owner. */
    assert(commit(TRUE, 3, PROJECTED, 4, 20480, 16384, 4096) == STATUS_SUCCESS);
    cache_result = STATUS_UNSUCCESSFUL;
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_UNSUCCESSFUL);
    assert(stream.CacheProjectionPending && cache_calls == 2 && cache_file.references == 0);
    cache_raises = TRUE;
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_UNSUCCESSFUL);
    assert(stream.CacheProjectionPending && cache_calls == 3 && cache_file.references == 0);
    cache_raises = FALSE;
    reference_raises = TRUE;
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_UNSUCCESSFUL);
    reference_raises = FALSE;
    assert(stream.CacheProjectionPending && cache_calls == 3 && reference_calls == 4);
    cache_result = STATUS_SUCCESS;
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_SUCCESS);
    assert(!stream.CacheProjectionPending && cache_sizes.FileSize.QuadPart == 16384);
    assert(cache_calls == 4 && reference_calls == 5);

    /* The commit stores exactly the selected value. A section release enters Cc only when Rust
     * answers for that value, and a refused or failed projection stays pending. */
    assert(commit(TRUE, 4, RETAINED, 5, 8192, 5000, 4096) == STATUS_SUCCESS);
    assert(pending() == RETAINED);
    assert(ext4win_stream_project_released_sizes(&stream) == STATUS_SUCCESS);
    assert(release_asked == RETAINED && pending() == RETAINED);
    assert(cache_calls == 4 && reference_calls == 5 && cache_sizes.FileSize.QuadPart == 16384);
    assert(commit(TRUE, 5, PROJECTED, 6, 12288, 12000, 4096) == STATUS_SUCCESS);
    cache_result = STATUS_UNSUCCESSFUL;
    assert(ext4win_stream_project_released_sizes(&stream) == STATUS_UNSUCCESSFUL);
    assert(pending() == PROJECTED && cache_calls == 5 && cache_file.references == 0);
    cache_result = STATUS_SUCCESS;
    assert(ext4win_stream_project_released_sizes(&stream) == STATUS_SUCCESS);
    assert(release_asked == PROJECTED && pending() == SETTLED && cache_calls == 6);
    assert(cache_sizes.FileSize.QuadPart == 12000);

    /* Cache initialization projects any pending value, including one a release must leave. */
    assert(commit(TRUE, 6, RETAINED, 7, 8192, 7000, 4096) == STATUS_SUCCESS);
    assert(ext4win_stream_project_cache_sizes(&stream) == STATUS_SUCCESS);
    assert(pending() == SETTLED && cache_calls == 7 && reference_calls == 8);
    assert(cache_sizes.FileSize.QuadPart == 7000 && cache_file.references == 0);

    /* A map that Cc tears down after the observation leaves no size to correct. */
    assert(commit(TRUE, 7, PROJECTED, 8, 12288, 9000, 4096) == STATUS_SUCCESS);
    reference_missing = TRUE;
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_SUCCESS);
    reference_missing = FALSE;
    assert(pending() == SETTLED && cache_calls == 7 && reference_calls == 9);

    /* Without a cache map there is no Cc observer to bring forward. */
    stream.SectionObjects.SharedCacheMap = NULL;
    assert(commit(TRUE, 8, PROJECTED, 9, 32768, 24576, 8192) == STATUS_SUCCESS);
    assert(!stream.CacheProjectionPending);
    assert(ext4win_stream_cc_project_sizes(&stream.Header) == STATUS_SUCCESS);
    assert(cache_calls == 7 && reference_calls == 9);
    observe(TRUE, 9, 32768, 24576, 8192);

    /* Writeback commits a part of the appended bytes and leaves the header and window alone.
     * Closing the window touches nothing else. */
    assert(commit(TRUE, 9, SETTLED, 10, 8192, 20000, 8192) == STATUS_SUCCESS);
    observe(TRUE, 10, 32768, 24576, 8192);
    assert(stream.AppendLimit == 24676 && stream.CommittedFileSize == 20000);
    assert(ext4win_stream_close_appends(&stream.Header) == STATUS_SUCCESS);
    assert(stream.AppendLimit == 0 && stream.CommittedFileSize == 20000);
    observe(TRUE, 10, 32768, 24576, 8192);
    assert(ext4win_stream_close_appends(NULL) == STATUS_INVALID_PARAMETER);

    assert(ext4win_stream_cc_project_sizes(NULL) == STATUS_INVALID_PARAMETER);
    assert(ext4win_stream_observe_projection(NULL, &release_asked) == STATUS_INVALID_PARAMETER);
    stream.MainResource.writer = 0;
    return 0;
}
