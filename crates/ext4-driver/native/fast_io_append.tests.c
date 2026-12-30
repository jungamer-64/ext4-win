/* Exercise the production append boundary against a header, resource and Cc oracle. Rust tests
 * own the range and admission policy; this oracle checks that the selection is repeated under
 * the resource, that a window closed at any later point refuses the append unchanged, and that
 * Cc copies between the publication of the new end of file and of its valid data length. */
#define assert(condition) do { if (!(condition)) { __builtin_trap(); } } while (0)
#define _In_
#define _Out_
#define _Inout_
#define _Success_(condition)
#define _Must_inspect_result_
#define _In_reads_bytes_(length)
#define FO_SYNCHRONOUS_IO 2
#define NT_SUCCESS(status) ((status) >= 0)
#define STATUS_SUCCESS 0
#define STATUS_UNSUCCESSFUL (-3)
#define STATUS_FAULT (-5)
#define EXT4WIN_TRACE_EVENT_FAST_IO_WRITE 2
#define GetExceptionCode() ((NTSTATUS)__exception_code())
#define PAGE_SIZE 4096
#define NULL ((void *)0)
#define FALSE 0
#define TRUE 1
#define VOID void

typedef int NTSTATUS;
typedef int BOOLEAN;
typedef long LONG;
typedef unsigned char UCHAR;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;
typedef long long LONGLONG;
typedef void *PVOID;
typedef struct { LONGLONG QuadPart; } LARGE_INTEGER, *PLARGE_INTEGER;
typedef struct { unsigned held; } ERESOURCE, FAST_MUTEX;
typedef struct { NTSTATUS Status; ULONG_PTR Information; } IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
typedef struct { LONGLONG Start, Eof, End, AllocationSize; LONG Projection; ULONG AddsPage; } EXT4WIN_APPEND_CLAIM;
typedef struct {
    struct { LARGE_INTEGER AllocationSize, FileSize, ValidDataLength; } Header;
    FAST_MUTEX HeaderMutex;
    ERESOURCE MainResource;
    LONGLONG AppendLimit;
    volatile LONG CacheProjectionPending;
    const void *SectionState;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;
typedef struct { ULONG Flags; LARGE_INTEGER CurrentByteOffset; } FILE_OBJECT, *PFILE_OBJECT;

enum event {
    NOTHING,
    CLOSED_BEFORE_SELECTION,
    CLOSED_BEFORE_ACQUISITION,
    CLOSED_BEFORE_CLAIM,
    GROWN_BEFORE_ACQUISITION,
    THROTTLED_BEFORE_ACQUISITION,
    PROJECTION_FAILS,
    COPY_RAISES,
    COPY_REFUSED
};
enum { EOF_BEFORE = 100, LENGTH = 60, LIMIT = 8192, PROJECTED = 41, KEY = 0x1234 };

static EXT4WIN_STREAM_CONTEXT stream;
static FILE_OBJECT file;
static LARGE_INTEGER offset;
static IO_STATUS_BLOCK status;
static enum event event;
static unsigned selections, throttle_checks, acquisitions, releases, dates, projections, copies;
static unsigned selected, fallbacks, completed;
/* Whether the first and the repeated selection need a further dirty page. */
static BOOLEAN adds_page[2];
static UCHAR buffer[LENGTH];

__declspec(dllimport) void __stdcall RaiseException(ULONG, ULONG, ULONG, const ULONG_PTR *);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, ULONG_PTR, ULONG, ULONG);
__declspec(dllimport) int __stdcall VirtualProtect(void *, ULONG_PTR, ULONG, ULONG *);

static int ext4win_requestor_access_filter(NTSTATUS code)
{ (void)code; return 1; }
static ULONG ext4win_file_flags(PFILE_OBJECT observed)
{ assert(observed == &file); return observed->Flags; }
static void ext4win_trace_selected(PEXT4WIN_STREAM_CONTEXT observed, unsigned traced)
{ assert(observed == &stream && traced == EXT4WIN_TRACE_EVENT_FAST_IO_WRITE); selected++; }
static void ext4win_trace_fallback(PEXT4WIN_STREAM_CONTEXT observed, unsigned traced)
{ assert(observed == &stream && traced == EXT4WIN_TRACE_EVENT_FAST_IO_WRITE); fallbacks++; }
static void ext4win_trace_status(PEXT4WIN_STREAM_CONTEXT observed, unsigned traced, NTSTATUS result)
{
    assert(observed == &stream && traced == EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
    assert(result == status.Status);
    completed++;
}
static void ExAcquireFastMutex(FAST_MUTEX *mutex)
{ assert(mutex == &stream.HeaderMutex && mutex->held == 0); mutex->held = 1; }
static void ExReleaseFastMutex(FAST_MUTEX *mutex)
{ assert(mutex == &stream.HeaderMutex && mutex->held == 1); mutex->held = 0; }
static LONG InterlockedExchange(volatile LONG *target, LONG value)
{
    LONG previous = *target;
    assert(target == &stream.CacheProjectionPending && stream.MainResource.held == 1);
    *target = value;
    return previous;
}
static BOOLEAN wdk_sys_acquire_resource_exclusive(ERESOURCE *resource, BOOLEAN wait)
{
    assert(resource == &stream.MainResource && wait && resource->held == 0);
    acquisitions++;
    if (event == CLOSED_BEFORE_ACQUISITION) { stream.AppendLimit = 0; }
    if (event == GROWN_BEFORE_ACQUISITION) { stream.Header.FileSize.QuadPart += LENGTH; }
    resource->held = 1;
    return TRUE;
}
static void wdk_sys_release_resource(ERESOURCE *resource)
{
    assert(resource == &stream.MainResource && resource->held == 1 && stream.HeaderMutex.held == 0);
    resource->held = 0;
    releases++;
}
static BOOLEAN ext4win_stream_fast_io_stream(PFILE_OBJECT observed, PEXT4WIN_STREAM_CONTEXT *output)
{ assert(observed == &file); *output = &stream; return TRUE; }

/* An exact-offset append, so growth by another handle turns the request into an overwrite. */
static BOOLEAN ext4win_fast_io_select_append(PFILE_OBJECT observed, PLARGE_INTEGER position,
    ULONG length, ULONG key, EXT4WIN_APPEND_CLAIM *claim)
{
    assert(observed == &file && position == &offset && key == KEY);
    assert(stream.MainResource.held == (selections == 0 ? 0U : 1U) && stream.HeaderMutex.held == 0);
    selections++;
    if (position->QuadPart != stream.Header.FileSize.QuadPart ||
        position->QuadPart + (LONGLONG)length > stream.AppendLimit) { return FALSE; }
    claim->Start = position->QuadPart;
    claim->Eof = stream.Header.FileSize.QuadPart;
    claim->End = claim->Start + (LONGLONG)length;
    claim->AllocationSize = PAGE_SIZE;
    claim->Projection = PROJECTED;
    claim->AddsPage = (ULONG)adds_page[selections - 1];
    return TRUE;
}
static BOOLEAN CcCanIWrite(PFILE_OBJECT observed, ULONG length, BOOLEAN wait, BOOLEAN retrying)
{
    assert(observed == &file && length == LENGTH && !wait);
    assert(adds_page[selections - 1] && retrying == (throttle_checks != 0));
    assert(stream.MainResource.held == selections - 1);
    throttle_checks++;
    return !(selections == 2 && event == THROTTLED_BEFORE_ACQUISITION);
}
/* The write is dated before any mutation can observe the end of file that it moves. */
static void ext4win_section_accept_cached_write(const void *state)
{
    assert(state == stream.SectionState && stream.MainResource.held == 1);
    assert(stream.Header.FileSize.QuadPart == EOF_BEFORE);
    dates++;
    if (event == CLOSED_BEFORE_CLAIM) { stream.AppendLimit = 0; }
}
/* Header sizes that Cc and every paging request observe while the bytes are copied. */
static void assert_claimed(void)
{
    assert(stream.MainResource.held == 1 && stream.HeaderMutex.held == 0);
    assert(stream.Header.FileSize.QuadPart == EOF_BEFORE + LENGTH);
    assert(stream.Header.AllocationSize.QuadPart == PAGE_SIZE);
    assert(stream.Header.ValidDataLength.QuadPart == EOF_BEFORE);
}
static NTSTATUS ext4win_stream_project_cache_sizes(PEXT4WIN_STREAM_CONTEXT observed)
{
    assert(observed == &stream && stream.CacheProjectionPending == PROJECTED && copies == 0);
    assert_claimed();
    projections++;
    if (event == PROJECTION_FAILS) { return STATUS_UNSUCCESSFUL; }
    stream.CacheProjectionPending = 0;
    return STATUS_SUCCESS;
}
static BOOLEAN CcCopyWrite(PFILE_OBJECT observed, PLARGE_INTEGER position, ULONG length,
    BOOLEAN wait, PVOID input)
{
    assert(observed == &file && position->QuadPart == EOF_BEFORE && length == LENGTH && wait);
    assert(input == buffer && projections == 1);
    assert_claimed();
    copies++;
    if (event == COPY_RAISES) { RaiseException((ULONG)STATUS_FAULT, 0, 0, NULL); }
    return event != COPY_REFUSED;
}

#include "fast_io_append.h"

static void reset(enum event selected_event)
{
    event = selected_event;
    stream.Header.AllocationSize.QuadPart = PAGE_SIZE;
    stream.Header.FileSize.QuadPart = EOF_BEFORE;
    stream.Header.ValidDataLength.QuadPart = EOF_BEFORE;
    stream.AppendLimit = (event == CLOSED_BEFORE_SELECTION) ? 0 : LIMIT;
    stream.CacheProjectionPending = 0;
    stream.SectionState = &copies;
    file.Flags = FO_SYNCHRONOUS_IO;
    file.CurrentByteOffset.QuadPart = 11;
    offset.QuadPart = EOF_BEFORE;
    status.Status = 77;
    selections = throttle_checks = acquisitions = releases = dates = projections = copies = 0;
    selected = fallbacks = completed = 0;
    adds_page[0] = adds_page[1] = TRUE;
}

static BOOLEAN append(void)
{
    BOOLEAN handled = ext4win_fast_io_append(&file, &offset, LENGTH, KEY, buffer, &status);
    assert(stream.MainResource.held == 0 && acquisitions == releases);
    assert(selected == fallbacks + completed && completed == (handled ? 1U : 0U));
    return handled;
}

static void verify_refusals(void)
{
    enum event refusal;
    for (refusal = CLOSED_BEFORE_SELECTION; refusal <= THROTTLED_BEFORE_ACQUISITION; refusal++) {
        LONGLONG eof = EOF_BEFORE + ((refusal == GROWN_BEFORE_ACQUISITION) ? LENGTH : 0);
        reset(refusal);
        assert(!append());
        assert(acquisitions == (refusal == CLOSED_BEFORE_SELECTION ? 0U : 1U));
        assert(projections == 0 && copies == 0 && stream.CacheProjectionPending == 0);
        assert(stream.Header.FileSize.QuadPart == eof);
        assert(stream.Header.ValidDataLength.QuadPart == EOF_BEFORE);
        assert(file.CurrentByteOffset.QuadPart == 11);
    }
}

/* A throttled Cc is asked exactly when the current selection needs a further dirty page. */
static void verify_admission(void)
{
    unsigned first, second;
    for (first = 0; first <= 1; first++) {
        for (second = 0; second <= 1; second++) {
            reset(THROTTLED_BEFORE_ACQUISITION);
            adds_page[0] = (BOOLEAN)first;
            adds_page[1] = (BOOLEAN)second;
            assert(append() == !second);
            assert(throttle_checks == first + second && copies == (second ? 0U : 1U));
        }
    }
}

/* Once claimed, the new end of file stays, and only success reports bytes or moves a cursor. */
static void verify_completions(void)
{
    static const struct { enum event event; NTSTATUS status; } cases[] = {
        { NOTHING, STATUS_SUCCESS },
        { PROJECTION_FAILS, STATUS_UNSUCCESSFUL },
        { COPY_RAISES, STATUS_FAULT },
        { COPY_REFUSED, STATUS_UNSUCCESSFUL },
    };
    unsigned index, asynchronous;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        for (asynchronous = 0; asynchronous <= 1; asynchronous++) {
            const BOOLEAN success = cases[index].status == STATUS_SUCCESS;
            reset(cases[index].event);
            if (asynchronous) { file.Flags = 0; }
            assert(append());
            assert(dates == 1 && projections == 1);
            assert(copies == (cases[index].event == PROJECTION_FAILS ? 0U : 1U));
            assert(status.Status == cases[index].status);
            assert(status.Information == (success ? LENGTH : 0U));
            assert(stream.Header.FileSize.QuadPart == EOF_BEFORE + LENGTH);
            assert(stream.Header.ValidDataLength.QuadPart == EOF_BEFORE + LENGTH);
            assert(stream.CacheProjectionPending ==
                (cases[index].event == PROJECTION_FAILS ? PROJECTED : 0));
            assert(file.CurrentByteOffset.QuadPart ==
                (success && !asynchronous ? EOF_BEFORE + LENGTH : 11));
        }
    }
}

/* A buffer whose later page faults is refused before anything changes. */
static void verify_unreadable_source(void)
{
    ULONG previous;
    UCHAR *pages = VirtualAlloc(NULL, 2 * PAGE_SIZE, 0x3000, 4);
    assert(pages != NULL && VirtualProtect(pages + PAGE_SIZE, PAGE_SIZE, 1, &previous));
    assert(ext4win_append_source_readable(pages + PAGE_SIZE - LENGTH, LENGTH));
    assert(!ext4win_append_source_readable(pages + PAGE_SIZE - LENGTH, LENGTH + 1));
    assert(!ext4win_append_source_readable((const UCHAR *)~(ULONG_PTR)0, 2));
    reset(NOTHING);
    assert(!ext4win_fast_io_append(&file, &offset, LENGTH, KEY, pages + PAGE_SIZE - 1, &status));
    assert(acquisitions == 0 && stream.Header.FileSize.QuadPart == EOF_BEFORE);
}

int main(void)
{
    verify_refusals();
    verify_admission();
    verify_completions();
    verify_unreadable_source();
    return 0;
}
