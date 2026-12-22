#pragma once

/* Rust has selected cache admission and retains MainResource exclusively. Every Cc entry from
 * the IRP path follows that owner on a passive worker, which may wait for the paging reads of a
 * pending shrink, and also retries a growth that its publisher could not project. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_stream_cache_map_initialize(
    _In_ PVOID stream_header,
    _Inout_ PFILE_OBJECT file_object)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(stream_header);
    CC_FILE_SIZES sizes;
    NTSTATUS status;

    if (!ext4win_stream_matches_file_object(stream, file_object)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = ext4win_stream_project_cache_sizes(stream);
    if (!NT_SUCCESS(status) || (file_object->PrivateCacheMap != NULL)) {
        return status;
    }
    ext4win_capture_cache_sizes(stream, &sizes);
    __try {
        CcInitializeCacheMap(
            file_object,
            &sizes,
            FALSE,
            &ext4win_cache_callbacks,
            &stream->Header);
        if (PsIsDiskCountersEnabled()) {
            CcSetAdditionalCacheAttributesEx(file_object, CC_ENABLE_DISK_IO_ACCOUNTING);
        }
        ext4win_file_set_flags(file_object, FO_CACHE_SUPPORTED);
    }
    __except (EXT4WIN_CATCH_EXPECTED_EXCEPTIONS) {
        status = GetExceptionCode();
    }
    return status;
}
