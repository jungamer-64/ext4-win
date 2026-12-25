/* Invoke the registered production callbacks with the completion-context storage
 * omitted by FsRtl, or supplied by a caller. Resource ownership remains paired. */
#define assert(condition) do { if (!(condition)) { __builtin_trap(); } } while (0)
#define _In_
#define _Out_opt_
#define _IRQL_requires_(level)
#define NTAPI
#define NULL ((void *)0)
#define TRUE 1
#define FALSE 0
#define STATUS_SUCCESS 0
#define STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY 0x126
#define STATUS_FILE_LOCK_CONFLICT (-1)
#define STATUS_INVALID_PARAMETER (-2)
#define STATUS_CANT_WAIT (-3)
#define EXT4WIN_TRACE_EVENT_MAPPED_WRITE 1
#define SyncTypeOther 0
#define SyncTypeCreateSection 1
#define PAGE_READWRITE 4
#define PAGE_EXECUTE_READWRITE 64
#define PAGE_WRITECOPY 8
#define OPLOCK_FLAG_IGNORE_OPLOCK_KEYS 8
#define NT_SUCCESS(status) ((status) >= 0)
#define EXT4WIN_CATCH_EXPECTED_EXCEPTIONS 1
#define GetExceptionCode() ((NTSTATUS)__exception_code())
#define FSRTL_FSP_TOP_LEVEL_IRP 1

typedef int NTSTATUS;
typedef int BOOLEAN;
typedef void VOID;
typedef void *PVOID;
typedef void *PIRP;
typedef struct { unsigned held; } ERESOURCE, *PERESOURCE;
typedef struct { PVOID FsContext; } FILE_OBJECT, *PFILE_OBJECT;
typedef struct { unsigned unused; } DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef struct {
    PFILE_OBJECT FileObject;
    union {
        struct { unsigned SyncType, PageProtection; } AcquireForSectionSynchronization;
        struct { PERESOURCE *ResourceToRelease; } AcquireForModifiedPageWriter;
        struct { PERESOURCE ResourceToRelease; } ReleaseForModifiedPageWriter;
    } Parameters;
} FS_FILTER_CALLBACK_DATA, *PFS_FILTER_CALLBACK_DATA;
typedef NTSTATUS (*PFS_FILTER_CALLBACK)(PFS_FILTER_CALLBACK_DATA, PVOID *);
typedef void (*PFS_FILTER_COMPLETION_CALLBACK)(PFS_FILTER_CALLBACK_DATA, NTSTATUS, PVOID);
typedef struct {
    unsigned SizeOfFsFilterCallbacks, Reserved;
    PFS_FILTER_CALLBACK PreAcquireForSectionSynchronization;
    PFS_FILTER_COMPLETION_CALLBACK PostAcquireForSectionSynchronization;
    PFS_FILTER_CALLBACK PreReleaseForSectionSynchronization;
    PFS_FILTER_COMPLETION_CALLBACK PostReleaseForSectionSynchronization;
    PFS_FILTER_CALLBACK PreAcquireForCcFlush;
    PFS_FILTER_COMPLETION_CALLBACK PostAcquireForCcFlush;
    PFS_FILTER_CALLBACK PreReleaseForCcFlush;
    PFS_FILTER_COMPLETION_CALLBACK PostReleaseForCcFlush;
    PFS_FILTER_CALLBACK PreAcquireForModifiedPageWriter;
    PFS_FILTER_COMPLETION_CALLBACK PostAcquireForModifiedPageWriter;
    PFS_FILTER_CALLBACK PreReleaseForModifiedPageWriter;
    PFS_FILTER_COMPLETION_CALLBACK PostReleaseForModifiedPageWriter;
    PFS_FILTER_CALLBACK PreQueryOpen;
    PFS_FILTER_COMPLETION_CALLBACK PostQueryOpen;
} FS_FILTER_CALLBACKS;
typedef struct {
    ERESOURCE MainResource, PagingIoResource;
    const VOID *SectionState;
    struct { unsigned Oplock; } Header;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;

static EXT4WIN_STREAM_CONTEXT stream;
static FILE_OBJECT file;
static DRIVER_OBJECT driver;
static FS_FILTER_CALLBACKS registered;
static BOOLEAN ordinary_io_available = TRUE;
static BOOLEAN paging_available = TRUE;
static NTSTATUS registration_status;
static unsigned breaks, projections, projected_releases, page_writers;
static NTSTATUS break_status, projection_status;
static PIRP top_level, expected_top_level;
__declspec(dllimport) void __stdcall RaiseException(unsigned, unsigned, unsigned, const unsigned long long *);

static void RtlZeroMemory(PVOID memory, unsigned long long size)
{
    unsigned char *bytes = memory;
    while (size != 0) { *bytes++ = 0; size--; }
}
static NTSTATUS FsRtlRegisterFileSystemFilterCallbacks(
    PDRIVER_OBJECT object, const FS_FILTER_CALLBACKS *callbacks)
{
    const unsigned char *input = (const unsigned char *)callbacks;
    unsigned char *output = (unsigned char *)&registered;
    unsigned index;
    assert(object == &driver && callbacks->SizeOfFsFilterCallbacks == sizeof(*callbacks));
    for (index = 0; index < sizeof(registered); index++) { output[index] = input[index]; }
    return registration_status;
}
static PEXT4WIN_STREAM_CONTEXT ext4win_stream_from_header(PVOID header)
{
    return header == &stream ? &stream : NULL;
}
static BOOLEAN ext4win_stream_section_callback_stream(
    PFILE_OBJECT object, PEXT4WIN_STREAM_CONTEXT *output)
{
    if (object != &file) { return FALSE; }
    *output = &stream;
    return TRUE;
}
static BOOLEAN ext4win_stream_fast_io_stream(
    PFILE_OBJECT object, PEXT4WIN_STREAM_CONTEXT *output)
{
    return ext4win_stream_section_callback_stream(object, output);
}
static BOOLEAN ExIsResourceAcquiredExclusiveLite(PERESOURCE resource)
{
    assert(resource == &stream.MainResource);
    return resource->held != 0;
}
static BOOLEAN ext4win_section_acquire_sync(const VOID *state, PERESOURCE resource,
    unsigned sync_type, BOOLEAN reentrant)
{
    (void)state;
    assert(resource == &stream.MainResource);
    assert(sync_type == SyncTypeOther || sync_type == SyncTypeCreateSection);
    /* Admission learns whether this thread already owns main, so reentry never waits. */
    assert(reentrant == (resource->held != 0));
    resource->held++;
    return TRUE;
}
static NTSTATUS ext4win_stream_project_released_sizes(PEXT4WIN_STREAM_CONTEXT object)
{
    /* Cc observes requester-held sizes before this owner's exclusion ends. */
    assert(object == &stream && stream.MainResource.held != 0);
    projected_releases++;
    return projection_status;
}
static BOOLEAN ext4win_section_acquire_paging(const VOID *state, PERESOURCE resource,
    BOOLEAN exclusive, BOOLEAN wait)
{
    (void)state;
    assert(!exclusive && resource == &stream.PagingIoResource);
    if (!wait && (!paging_available || resource->held != 0)) {
        return FALSE;
    }
    assert(resource->held == 0);
    resource->held++;
    return TRUE;
}
static BOOLEAN ext4win_stream_section_io_available(PEXT4WIN_STREAM_CONTEXT object, unsigned protection)
{
    (void)protection;
    assert(object == &stream && stream.MainResource.held == 1);
    return ordinary_io_available;
}
static void wdk_sys_release_resource(PERESOURCE resource)
{
    assert((resource == &stream.MainResource || resource == &stream.PagingIoResource)
        && resource->held != 0);
    resource->held--;
}
static void ext4win_trace_selected(PEXT4WIN_STREAM_CONTEXT object, unsigned event)
{
    assert(object == &stream && event == EXT4WIN_TRACE_EVENT_MAPPED_WRITE);
}
static void ext4win_trace_status(PEXT4WIN_STREAM_CONTEXT object, unsigned event, NTSTATUS status)
{
    assert(object == &stream && event == EXT4WIN_TRACE_EVENT_MAPPED_WRITE);
    assert(status == STATUS_SUCCESS || status == STATUS_CANT_WAIT);
}

/* Every writable section is recorded under main before MM can publish it. */
static void ext4win_section_admit_page_writer(const VOID *state)
{
    assert(state == stream.SectionState && stream.MainResource.held == 1);
    assert(page_writers == breaks);
    page_writers++;
}
static PIRP IoGetTopLevelIrp(void) { return top_level; }
static void IoSetTopLevelIrp(PIRP value) { top_level = value; }
static NTSTATUS FsRtlCheckOplockForFsFilterCallback(unsigned *oplock, PVOID input, unsigned flags)
{
    PFS_FILTER_CALLBACK_DATA data = input;
    assert(oplock == &stream.Header.Oplock && stream.MainResource.held == 1);
    assert(flags == OPLOCK_FLAG_IGNORE_OPLOCK_KEYS);
    assert(top_level == (expected_top_level == NULL ? (PIRP)FSRTL_FSP_TOP_LEVEL_IRP : expected_top_level));
    assert(data->Parameters.AcquireForSectionSynchronization.SyncType == SyncTypeCreateSection);
    assert(data->Parameters.AcquireForSectionSynchronization.PageProtection &
        (PAGE_READWRITE | PAGE_EXECUTE_READWRITE));
    breaks++;
    if (break_status < 0) { RaiseException((unsigned)break_status, 0, 0, NULL); }
    return break_status;
}
static void ext4win_stream_refresh_fast_io_projection(PEXT4WIN_STREAM_CONTEXT object)
{
    assert(object == &stream && stream.MainResource.held == 1);
    projections++;
}

#include "fs_filter_callbacks.h"

static void invoke(PFS_FILTER_CALLBACK callback, PFS_FILTER_CALLBACK_DATA data,
    BOOLEAN supply_context, NTSTATUS expected)
{
    PVOID context = data;
    assert(callback != NULL);
    assert(callback(data, supply_context ? &context : NULL) == expected);
    assert(top_level == expected_top_level);
    if (supply_context) { assert(context == NULL); }
}

static void exercise_callbacks(BOOLEAN supply_context)
{
    FS_FILTER_CALLBACK_DATA data;
    PERESOURCE paging_resource = NULL;
    data.FileObject = &file;
    data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeCreateSection;
    data.Parameters.AcquireForSectionSynchronization.PageProtection = 0;
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.MainResource.held == 1);
    {
        unsigned before = projected_releases;
        invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
            STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
        assert(stream.MainResource.held == 0 && projected_releases == before + 1);
    }

    /* Cc/MM may reenter on the owning thread; a failed projection cannot retain the owner. */
    data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeOther;
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.MainResource.held == 2);
    projection_status = STATUS_CANT_WAIT;
    invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    projection_status = STATUS_SUCCESS;
    invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.MainResource.held == 0);
    data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeCreateSection;

    ordinary_io_available = FALSE;
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
        STATUS_FILE_LOCK_CONFLICT);
    assert(stream.MainResource.held == 0);
    data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeOther;
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    ordinary_io_available = TRUE;

    /* Copy-on-write does not modify the backing stream. Each writable mapping
     * breaks cached views even if it uses the oplock owner's own key. */
    {
        unsigned before = breaks;
        unsigned protections[] = {PAGE_READWRITE, PAGE_EXECUTE_READWRITE, PAGE_WRITECOPY};
        unsigned index;
        data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeCreateSection;
        for (index = 0; index < 3; index++) {
            data.Parameters.AcquireForSectionSynchronization.PageProtection = protections[index];
            invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
                STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
            invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
                STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
        }
        assert(breaks == before + 2 && projections == breaks && page_writers == breaks);
        data.Parameters.AcquireForSectionSynchronization.PageProtection = PAGE_READWRITE;
        break_status = STATUS_FILE_LOCK_CONFLICT;
        invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context, break_status);
        assert(stream.MainResource.held == 0 && projections == breaks);
        break_status = STATUS_SUCCESS;
        data.Parameters.AcquireForSectionSynchronization.SyncType = SyncTypeOther;
        before = breaks;
        invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context,
            STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
        invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context,
            STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
        assert(breaks == before);
    }

    data.Parameters.AcquireForModifiedPageWriter.ResourceToRelease = &paging_resource;
    invoke(registered.PreAcquireForModifiedPageWriter, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(paging_resource == &stream.PagingIoResource && paging_resource->held == 1);
    data.Parameters.ReleaseForModifiedPageWriter.ResourceToRelease = paging_resource;
    invoke(registered.PreReleaseForModifiedPageWriter, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.PagingIoResource.held == 0);

    paging_available = FALSE;
    paging_resource = &stream.MainResource;
    data.Parameters.AcquireForModifiedPageWriter.ResourceToRelease = &paging_resource;
    invoke(registered.PreAcquireForModifiedPageWriter, &data, supply_context, STATUS_CANT_WAIT);
    assert(paging_resource == NULL && stream.PagingIoResource.held == 0);
    paging_available = TRUE;

    stream.PagingIoResource.held = 1;
    paging_resource = &stream.MainResource;
    invoke(registered.PreAcquireForModifiedPageWriter, &data, supply_context, STATUS_CANT_WAIT);
    assert(paging_resource == NULL && stream.PagingIoResource.held == 1);
    stream.PagingIoResource.held = 0;

    /* Preparation may retain MainResource while Cc reenters flush. All writeback
     * must participate in the independent paging drain without reacquiring main. */
    stream.MainResource.held = 1;
    invoke(registered.PreAcquireForCcFlush, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.PagingIoResource.held == 1 && stream.MainResource.held == 1);
    invoke(registered.PreReleaseForCcFlush, &data, supply_context,
        STATUS_FSFILTER_OP_COMPLETED_SUCCESSFULLY);
    assert(stream.PagingIoResource.held == 0);
    assert(stream.MainResource.held == 1);
    stream.MainResource.held = 0;

    data.FileObject = NULL;
    invoke(registered.PreAcquireForSectionSynchronization, &data, supply_context, STATUS_SUCCESS);
    invoke(registered.PreReleaseForSectionSynchronization, &data, supply_context, STATUS_SUCCESS);
    invoke(registered.PreAcquireForModifiedPageWriter, &data, supply_context, STATUS_INVALID_PARAMETER);
    invoke(registered.PreReleaseForModifiedPageWriter, &data, supply_context, STATUS_INVALID_PARAMETER);
    invoke(registered.PreAcquireForCcFlush, &data, supply_context, STATUS_INVALID_PARAMETER);
    invoke(registered.PreReleaseForCcFlush, &data, supply_context, STATUS_INVALID_PARAMETER);
    assert(stream.MainResource.held == 0 && stream.PagingIoResource.held == 0);
}

int main(void)
{
    file.FsContext = &stream;
    assert(ext4win_register_section_callbacks(&driver) == STATUS_SUCCESS);
    assert(registered.PostAcquireForSectionSynchronization == NULL);
    assert(registered.PostReleaseForSectionSynchronization == NULL);
    assert(registered.PostAcquireForModifiedPageWriter == NULL);
    assert(registered.PostReleaseForModifiedPageWriter == NULL);
    assert(registered.PostAcquireForCcFlush == NULL && registered.PostReleaseForCcFlush == NULL);
    exercise_callbacks(FALSE);
    top_level = expected_top_level = (PIRP)0x44;
    exercise_callbacks(TRUE);
    registration_status = STATUS_INVALID_PARAMETER;
    assert(ext4win_register_section_callbacks(&driver) == registration_status);
    return 0;
}
