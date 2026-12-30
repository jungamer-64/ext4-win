#ifndef EXT4WIN_FAST_IO_APPEND_H
#define EXT4WIN_FAST_IO_APPEND_H

/* Reads one byte of every source page, because an accepted append cannot be withdrawn once its
 * end of file is published. The mapping can still change later; this only keeps an ordinary bad
 * buffer from extending the file. */
_Must_inspect_result_
static BOOLEAN
ext4win_append_source_readable(_In_reads_bytes_(length) const volatile UCHAR *source, _In_ ULONG length)
{
    ULONG_PTR address = (ULONG_PTR)source;
    const ULONG_PTR last = address + length - 1;

    if (last < address) { return FALSE; }
    __try {
        while (address < last) {
            (VOID)*(const volatile UCHAR *)address;
            address = (address | (ULONG_PTR)(PAGE_SIZE - 1)) + 1;
            if (address == 0) { break; }
        }
        (VOID)*(const volatile UCHAR *)last;
    }
    __except (ext4win_requestor_access_filter(GetExceptionCode())) {
        return FALSE;
    }
    return TRUE;
}

/* Growth inside the last page needs no answer from Cc: it dirties only the page that holds the
 * end of file, however often it repeats. `checked` remembers whether Cc has seen this write. */
_Must_inspect_result_
static BOOLEAN
ext4win_append_admitted(
    _In_ PFILE_OBJECT file,
    _In_ ULONG length,
    _In_ const EXT4WIN_APPEND_CLAIM *claim,
    _Inout_ BOOLEAN *checked)
{
    const BOOLEAN retrying = *checked;

    if (claim->AddsPage == 0) { return TRUE; }
    *checked = TRUE;
    return CcCanIWrite(file, length, FALSE, retrying);
}

/* Moves the header to the claimed end of file while the window still covers it. The reactor can
 * close the window without MainResource, so the test and the change share the header mutex.
 * ValidDataLength stays at the old end: Cc then zeroes new pages instead of reading them. */
_Must_inspect_result_
static BOOLEAN
ext4win_stream_claim_append(
    _In_ PEXT4WIN_STREAM_CONTEXT stream,
    _In_ const EXT4WIN_APPEND_CLAIM *claim)
{
    BOOLEAN claimed;

    ExAcquireFastMutex(&stream->HeaderMutex);
    claimed = (claim->End <= stream->AppendLimit) &&
        (stream->Header.FileSize.QuadPart == claim->Eof);
    if (claimed) {
        stream->Header.AllocationSize.QuadPart = claim->AllocationSize;
        stream->Header.FileSize.QuadPart = claim->End;
        (VOID)InterlockedExchange(&stream->CacheProjectionPending, claim->Projection);
    }
    ExReleaseFastMutex(&stream->HeaderMutex);
    return claimed;
}

/* The caller holds MainResource exclusively, so the end of file is still the claimed one. */
static VOID
ext4win_stream_finish_append(_In_ PEXT4WIN_STREAM_CONTEXT stream)
{
    ExAcquireFastMutex(&stream->HeaderMutex);
    stream->Header.ValidDataLength = stream->Header.FileSize;
    ExReleaseFastMutex(&stream->HeaderMutex);
}

/* Extends the file over storage that is already mapped behind its end and copies the bytes into
 * the cache. The inode follows with the next mutation or writeback of this stream. A refusal
 * leaves the stream unchanged for the IRP path. A failure after the claim keeps the new end of
 * file, whose missing bytes read as zeroes, because the reactor can already have observed it. */
_Success_(return != FALSE)
static BOOLEAN
ext4win_fast_io_append(
    _In_ PFILE_OBJECT file,
    _In_ PLARGE_INTEGER offset,
    _In_ ULONG length,
    _In_ ULONG key,
    _In_reads_bytes_(length) PVOID buffer,
    _Out_ PIO_STATUS_BLOCK status)
{
    PEXT4WIN_STREAM_CONTEXT stream;
    EXT4WIN_APPEND_CLAIM claim;
    LARGE_INTEGER start;
    NTSTATUS result;
    BOOLEAN checked = FALSE;

    if (!ext4win_stream_fast_io_stream(file, &stream) ||
        !ext4win_fast_io_select_append(file, offset, length, key, &claim) ||
        !ext4win_append_source_readable((const volatile UCHAR *)buffer, length) ||
        !ext4win_append_admitted(file, length, &claim, &checked)) {
        return FALSE;
    }
    ext4win_trace_selected(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
    wdk_sys_acquire_resource_exclusive(&stream->MainResource, TRUE);
    if (!ext4win_fast_io_select_append(file, offset, length, key, &claim) ||
        !ext4win_append_admitted(file, length, &claim, &checked)) {
        wdk_sys_release_resource(&stream->MainResource);
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
        return FALSE;
    }
    /* A mutation that observes the new end of file must also find the time of this write. */
    ext4win_section_accept_cached_write(stream->SectionState);
    if (!ext4win_stream_claim_append(stream, &claim)) {
        wdk_sys_release_resource(&stream->MainResource);
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
        return FALSE;
    }
    start.QuadPart = claim.Start;
    result = ext4win_stream_project_cache_sizes(stream);
    if (NT_SUCCESS(result)) {
        __try {
            result = CcCopyWrite(file, &start, length, TRUE, buffer)
                ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        }
        __except (ext4win_requestor_access_filter(GetExceptionCode())) {
            result = GetExceptionCode();
        }
    }
    ext4win_stream_finish_append(stream);
    if (NT_SUCCESS(result) && ((ext4win_file_flags(file) & FO_SYNCHRONOUS_IO) != 0)) {
        file->CurrentByteOffset.QuadPart = claim.End;
    }
    wdk_sys_release_resource(&stream->MainResource);
    status->Status = result;
    status->Information = NT_SUCCESS(result) ? length : 0;
    ext4win_trace_status(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE, result);
    return TRUE;
}

#endif
