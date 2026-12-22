#ifndef EXT4WIN_PUBLISHED_STREAM_METADATA_H
#define EXT4WIN_PUBLISHED_STREAM_METADATA_H

/* Cc's file object references are released with deferred deletion. Cc lazy close can drop
 * every other reference meanwhile, and deleting the object on this thread would send a
 * synchronous IRP_MJ_CLOSE that the reactor must process, possibly from the reactor itself. */

/* Header sizes that Cc has not observed yet. Lowering its end of file makes Cc purge, and zero
 * the rest of a partial last page through a view that faults the purged page back in, so only a
 * thread that may wait for paging I/O can project a shrink. */
enum {
    EXT4WIN_CACHE_PROJECTION_NONE = 0,
    EXT4WIN_CACHE_PROJECTION_GROWTH = 1,
    EXT4WIN_CACHE_PROJECTION_SHRINK = 2
};

/* Cc must observe the header sizes before any later Cc entry. Only an exclusive owner of
 * MainResource that can wait for the reactor to serve a paging read may call this; a failure
 * leaves the projection pending for the next owner. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
ext4win_stream_project_cache_sizes(_In_ PEXT4WIN_STREAM_CONTEXT stream)
{
    CC_FILE_SIZES sizes;
    PFILE_OBJECT file_object;
    NTSTATUS status;

    if (InterlockedCompareExchange(&stream->CacheProjectionPending,
            EXT4WIN_CACHE_PROJECTION_NONE, EXT4WIN_CACHE_PROJECTION_NONE) ==
        EXT4WIN_CACHE_PROJECTION_NONE) {
        return STATUS_SUCCESS;
    }
    if (stream->SectionObjects.SharedCacheMap == NULL) {
        (VOID)InterlockedExchange(&stream->CacheProjectionPending, EXT4WIN_CACHE_PROJECTION_NONE);
        return STATUS_SUCCESS;
    }
    ExAcquireFastMutex(&stream->HeaderMutex);
    sizes.AllocationSize = stream->Header.AllocationSize;
    sizes.FileSize = stream->Header.FileSize;
    sizes.ValidDataLength = stream->Header.ValidDataLength;
    ExReleaseFastMutex(&stream->HeaderMutex);
    file_object = NULL;
    __try {
        file_object = CcGetFileObjectFromSectionPtrsRef(&stream->SectionObjects);
        status = (file_object == NULL) ? STATUS_INTERNAL_ERROR : CcSetFileSizesEx(file_object, &sizes);
    }
    __except (EXT4WIN_CATCH_EXPECTED_EXCEPTIONS) {
        status = GetExceptionCode();
    }
    if (file_object != NULL) {
        ObDereferenceObjectDeferDelete(file_object);
    }
    if (NT_SUCCESS(status)) {
        (VOID)InterlockedExchange(&stream->CacheProjectionPending, EXT4WIN_CACHE_PROJECTION_NONE);
    }
    return status;
}

/* For an exclusive owner of MainResource that must not wait for paging I/O: the reactor, which
 * alone serves it, and a section release inside MM. A shrink stays pending for the next cache
 * initialization, which precedes every cached transfer; Fast I/O refuses the stream until then. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
ext4win_stream_project_cache_growth(_In_ PEXT4WIN_STREAM_CONTEXT stream)
{
    if (InterlockedCompareExchange(&stream->CacheProjectionPending,
            EXT4WIN_CACHE_PROJECTION_NONE, EXT4WIN_CACHE_PROJECTION_NONE) ==
        EXT4WIN_CACHE_PROJECTION_SHRINK) {
        return STATUS_SUCCESS;
    }
    return ext4win_stream_project_cache_sizes(stream);
}

/* Rust selects every header transition from this observation; the header mutex makes the
 * publication identity and the size tuple one coherent snapshot. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_observe_publication(
    _In_ PVOID stream_header,
    _Out_ PBOOLEAN published_out,
    _Out_ ULONGLONG *epoch_out,
    _Out_ LONGLONG *allocation_size_out,
    _Out_ LONGLONG *file_size_out,
    _Out_ LONGLONG *valid_data_length_out,
    _Out_ LONGLONG *allocation_charge_out)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    ExAcquireFastMutex(&stream->HeaderMutex);
    *published_out = stream->MetadataValid != FALSE;
    *epoch_out = stream->PublishedMetadata.Epoch;
    *allocation_size_out = stream->Header.AllocationSize.QuadPart;
    *file_size_out = stream->Header.FileSize.QuadPart;
    *valid_data_length_out = stream->Header.ValidDataLength.QuadPart;
    *allocation_charge_out = stream->AllocationCharge;
    ExReleaseFastMutex(&stream->HeaderMutex);
    return STATUS_SUCCESS;
}

/* Commits one Rust-selected projection only while the header still carries the observed
 * publication identity; a mismatch means a concurrent publisher and commits nothing. A new
 * size tuple leaves Cc projection pending for an exclusive owner of MainResource: either the
 * caller itself or a requester that retains it, which Rust selected from the size gate. A
 * pending shrink outlasts later growth, because Cc may still hold an end of file above it. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_commit_publication(
    _In_ PVOID stream_header,
    _In_ BOOLEAN observed_published,
    _In_ ULONGLONG observed_epoch,
    _In_ BOOLEAN resize,
    _In_ LONGLONG allocation_size,
    _In_ LONGLONG file_size,
    _In_ LONGLONG valid_data_length,
    _In_ LONGLONG allocation_charge,
    _In_ const EXT4WIN_PUBLISHED_STREAM_METADATA *metadata)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    ExAcquireFastMutex(&stream->HeaderMutex);
    if (((stream->MetadataValid != FALSE) != (observed_published != FALSE)) ||
        ((observed_published != FALSE) && (stream->PublishedMetadata.Epoch != observed_epoch))) {
        ExReleaseFastMutex(&stream->HeaderMutex);
        return STATUS_INVALID_PARAMETER;
    }
    if (resize != FALSE) {
        const BOOLEAN shrink = (file_size < stream->Header.FileSize.QuadPart) ||
            (InterlockedCompareExchange(&stream->CacheProjectionPending,
                EXT4WIN_CACHE_PROJECTION_NONE, EXT4WIN_CACHE_PROJECTION_NONE) ==
             EXT4WIN_CACHE_PROJECTION_SHRINK);
        stream->Header.AllocationSize.QuadPart = allocation_size;
        stream->Header.FileSize.QuadPart = file_size;
        stream->Header.ValidDataLength.QuadPart = valid_data_length;
        if (stream->SectionObjects.SharedCacheMap != NULL) {
            (VOID)InterlockedExchange(&stream->CacheProjectionPending,
                shrink ? EXT4WIN_CACHE_PROJECTION_SHRINK : EXT4WIN_CACHE_PROJECTION_GROWTH);
        }
    }
    stream->AllocationCharge = allocation_charge;
    stream->PublishedMetadata = *metadata;
    stream->MetadataValid = TRUE;
    ExReleaseFastMutex(&stream->HeaderMutex);
    return STATUS_SUCCESS;
}

/* The reactor, owning MainResource exclusively, brings Cc to committed growth. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_cc_project_growth(_In_ PVOID stream_header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    return ext4win_stream_project_cache_growth(stream);
}

#endif
