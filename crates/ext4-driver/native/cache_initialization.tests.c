#include <stddef.h>
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long long *);
unsigned long __cdecl _exception_code(void);
#define assert(value) do { if (!(value)) { ExitProcess(__LINE__); } } while (0)
#define _IRQL_requires_max_(level)
#define _Must_inspect_result_
#define _In_
#define _Inout_
#define NTAPI __stdcall
#define TRUE 1
#define FALSE 0
#define VOID void
#define STATUS_SUCCESS 0L
#define STATUS_INVALID_PARAMETER ((long)0xc000000dL)
#define STATUS_VERIFY_REQUIRED ((long)0x80000016L)
#define STATUS_IO_DEVICE_ERROR ((long)0xc0000185L)
#define FO_CACHE_SUPPORTED 0x00000040UL
#define CC_ENABLE_DISK_IO_ACCOUNTING 0x00000010UL
#define EXT4WIN_CATCH_EXPECTED_EXCEPTIONS 1
#define GetExceptionCode() ((long)_exception_code())
#define NT_SUCCESS(status) ((status) >= 0)
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned char BOOLEAN;
typedef void *PVOID;
typedef struct { long long AllocationSize, FileSize, ValidDataLength; } CC_FILE_SIZES;
typedef struct { ULONG Flags; PVOID PrivateCacheMap, FsContext; } FILE_OBJECT, *PFILE_OBJECT;
typedef struct _EXT4WIN_STREAM_CONTEXT {
    struct { long long Size; } Header;
    unsigned MainHeld;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;
static EXT4WIN_STREAM_CONTEXT stream;
static FILE_OBJECT file;
static unsigned cache_identity, callbacks_identity;
#define ext4win_cache_callbacks callbacks_identity
static unsigned entries, captures, flag_updates, accounting, projections;
static unsigned accounting_enabled;
static NTSTATUS cc_exception, projection_status;
static PEXT4WIN_STREAM_CONTEXT ext4win_stream_from_header(PVOID header)
{
    return header == &stream.Header ? &stream : NULL;
}
static BOOLEAN ext4win_stream_matches_file_object(PEXT4WIN_STREAM_CONTEXT selected, PFILE_OBJECT selected_file)
{
    return selected == &stream && selected_file == &file && file.FsContext == &stream.Header;
}
static NTSTATUS ext4win_stream_project_cache_sizes(PEXT4WIN_STREAM_CONTEXT selected)
{
    /* A pending requester-held size reaches Cc before this owner's Cc entry. */
    assert(selected == &stream && stream.MainHeld && entries == 0 && captures == 0);
    ++projections;
    return projection_status;
}
static VOID ext4win_capture_cache_sizes(PEXT4WIN_STREAM_CONTEXT selected, CC_FILE_SIZES *sizes)
{
    assert(selected == &stream && stream.MainHeld && projections == 1);
    ++captures;
    sizes->AllocationSize = 8192;
    sizes->FileSize = 4097;
    sizes->ValidDataLength = 4097;
}
static VOID CcInitializeCacheMap(PFILE_OBJECT selected, CC_FILE_SIZES *sizes,
    BOOLEAN pin_access, PVOID callbacks, PVOID context)
{
    assert(selected == &file && stream.MainHeld && file.PrivateCacheMap == NULL);
    assert(sizes->AllocationSize == 8192 && sizes->FileSize == 4097 && sizes->ValidDataLength == 4097);
    assert(!pin_access && callbacks == &callbacks_identity && context == &stream.Header);
    ++entries;
    file.PrivateCacheMap = &cache_identity;
    if (cc_exception != STATUS_SUCCESS) { RaiseException((ULONG)cc_exception, 0, 0, NULL); }
}
static BOOLEAN PsIsDiskCountersEnabled(VOID) { return (BOOLEAN)accounting_enabled; }
static VOID CcSetAdditionalCacheAttributesEx(PFILE_OBJECT selected, ULONG flags)
{
    assert(selected == &file && stream.MainHeld && file.PrivateCacheMap == &cache_identity && flags == 0x10);
    ++accounting;
}
static VOID ext4win_file_set_flags(PFILE_OBJECT selected, ULONG flags)
{
    assert(selected == &file && stream.MainHeld && flags == 0x40);
    ++flag_updates;
    selected->Flags |= flags;
}
#include "cache_initialization.h"

static VOID reset(VOID)
{
    /* The Rust caller retains MainResource exclusively across this native boundary. */
    stream.MainHeld = 1;
    file.FsContext = &stream.Header;
    file.PrivateCacheMap = NULL;
    file.Flags = 0xa000;
    entries = captures = flag_updates = accounting = projections = 0;
    accounting_enabled = 1;
    cc_exception = projection_status = STATUS_SUCCESS;
}
int main(void)
{
    /* A Cc exception after entry is a Cache Manager result with the map it established. */
    reset(); cc_exception = STATUS_VERIFY_REQUIRED;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_VERIFY_REQUIRED);
    assert(entries == 1 && captures == 1 && projections == 1);
    assert(file.PrivateCacheMap == &cache_identity && file.Flags == 0xa000 && flag_updates == 0 && accounting == 0);

    reset(); cc_exception = STATUS_IO_DEVICE_ERROR;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_IO_DEVICE_ERROR);
    assert(entries == 1 && flag_updates == 0);

    reset();
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_SUCCESS);
    assert(entries == 1 && accounting == 1 && flag_updates == 1 && file.Flags == 0xa040);

    reset(); accounting_enabled = 0;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_SUCCESS);
    assert(entries == 1 && accounting == 0 && flag_updates == 1);

    /* An existing map still receives a pending size projection, without a second entry. */
    reset(); file.PrivateCacheMap = &cache_identity;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_SUCCESS);
    assert(entries == 0 && flag_updates == 0 && projections == 1);

    /* An unprojected size refuses this Cc entry. */
    reset(); projection_status = STATUS_IO_DEVICE_ERROR;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_IO_DEVICE_ERROR);
    assert(projections == 1 && entries == 0 && captures == 0);
    assert(file.PrivateCacheMap == NULL && file.Flags == 0xa000);

    reset();
    assert(ext4win_stream_cache_map_initialize(NULL, &file) == STATUS_INVALID_PARAMETER);
    file.FsContext = NULL;
    assert(ext4win_stream_cache_map_initialize(&stream.Header, &file) == STATUS_INVALID_PARAMETER);
    assert(entries == 0 && projections == 0);
    return 0;
}
