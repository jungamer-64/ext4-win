#ifndef EXT4WIN_PUBLISHED_STREAM_METADATA_H
#define EXT4WIN_PUBLISHED_STREAM_METADATA_H

/* Cc's file object references are released with deferred deletion. Cc lazy close can drop
 * every other reference meanwhile, and deleting the object on this thread would send a
 * synchronous IRP_MJ_CLOSE that the reactor must process, possibly from the reactor itself. */

/* The only pending value that this boundary interprets: Cc has observed the header sizes.
 * Rust selects every other value and the owners that may project it. */
#define EXT4WIN_CACHE_PROJECTION_NONE 0L

/* Coherent for the caller only while some thread owns MainResource exclusively. */
static LONG
ext4win_stream_pending_projection(_In_ PEXT4WIN_STREAM_CONTEXT stream)
{
    return InterlockedCompareExchange(&stream->CacheProjectionPending,
        EXT4WIN_CACHE_PROJECTION_NONE, EXT4WIN_CACHE_PROJECTION_NONE);
}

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

    if (ext4win_stream_pending_projection(stream) == EXT4WIN_CACHE_PROJECTION_NONE) {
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
        /* Cc tears its map down without MainResource, so the map observed above can be gone.
         * The next map starts from the header sizes, which leaves nothing to project. */
        status = (file_object == NULL) ? STATUS_SUCCESS : CcSetFileSizesEx(file_object, &sizes);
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

/* A section release inside MM owns MainResource exclusively; Rust selects whether that owner
 * projects the pending sizes or leaves them to the next cache initialization. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
ext4win_stream_project_released_sizes(_In_ PEXT4WIN_STREAM_CONTEXT stream)
{
    if (!ext4win_cache_projection_on_release(ext4win_stream_pending_projection(stream))) {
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
    _Out_ LONGLONG *allocation_charge_out,
    _Out_ LONGLONG *committed_file_size_out)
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
    *committed_file_size_out = stream->CommittedFileSize;
    ExReleaseFastMutex(&stream->HeaderMutex);
    return STATUS_SUCCESS;
}

/* Refuses later cached appends, so the header end of file stays put for a mutation that is
 * about to read it. Only the publication of a cached growth opens the window again. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_close_appends(_In_ PVOID stream_header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    ExAcquireFastMutex(&stream->HeaderMutex);
    stream->AppendLimit = 0;
    ExReleaseFastMutex(&stream->HeaderMutex);
    return STATUS_SUCCESS;
}

/* Commits one Rust-selected projection only while the header still carries the observed
 * publication identity; a mismatch means a concurrent publisher and commits nothing. A
 * projection other than NONE also commits the size tuple and the append window and, when Cc
 * maps the stream, leaves that value pending; some thread must then own MainResource
 * exclusively. With NONE, the header can stay ahead of the committed end of file. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_commit_publication(
    _In_ PVOID stream_header,
    _In_ BOOLEAN observed_published,
    _In_ ULONGLONG observed_epoch,
    _In_ LONG projection,
    _In_ LONGLONG allocation_size,
    _In_ LONGLONG file_size,
    _In_ LONGLONG valid_data_length,
    _In_ LONGLONG allocation_charge,
    _In_ LONGLONG append_limit,
    _In_ ULONG append_unit,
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
    if (projection != EXT4WIN_CACHE_PROJECTION_NONE) {
        stream->Header.AllocationSize.QuadPart = allocation_size;
        stream->Header.FileSize.QuadPart = file_size;
        stream->Header.ValidDataLength.QuadPart = valid_data_length;
        stream->AppendLimit = append_limit;
        stream->AppendUnit = append_unit;
        if (stream->SectionObjects.SharedCacheMap != NULL) {
            (VOID)InterlockedExchange(&stream->CacheProjectionPending, projection);
        }
    }
    stream->CommittedFileSize = file_size;
    stream->AllocationCharge = allocation_charge;
    stream->PublishedMetadata = *metadata;
    stream->MetadataValid = TRUE;
    ExReleaseFastMutex(&stream->HeaderMutex);
    return STATUS_SUCCESS;
}

/* Observes the pending value for an owner that selects its successor. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_observe_projection(_In_ PVOID stream_header, _Out_ LONG *pending_out)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    *pending_out = ext4win_stream_pending_projection(stream);
    return STATUS_SUCCESS;
}

/* Rust selected this projection and owns MainResource exclusively. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_cc_project_sizes(_In_ PVOID stream_header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);

    if ((stream == NULL) || (stream->Kind != 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    return ext4win_stream_project_cache_sizes(stream);
}

#endif
