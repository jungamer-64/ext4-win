#ifndef EXT4WIN_FAST_IO_TRANSFER_H
#define EXT4WIN_FAST_IO_TRANSFER_H

/* Rust's cached-transfer decision is evaluated here only to avoid acquiring MainResource,
 * preparing MDL completion or tracing a request it would refuse; the same decision is
 * repeated under the resource before any Cc call. */
_Success_(return != FALSE)
_Must_inspect_result_
static BOOLEAN
ext4win_stream_fast_io_transfer_candidate(
    _In_ PFILE_OBJECT file,
    _In_ PLARGE_INTEGER offset,
    _In_ ULONG length,
    _In_ ULONG key,
    _In_ BOOLEAN read,
    _Out_ PIO_STATUS_BLOCK status,
    _In_ PDEVICE_OBJECT device,
    _Outptr_ PEXT4WIN_STREAM_CONTEXT *stream_out)
{
    return ext4win_stream_fast_io_stream(file, stream_out) &&
        ext4win_fast_io_check_if_possible(file, offset, length, TRUE, key, read, status, device);
}

/* The transfer decision must observe EOF, byte-range locks and oplocks after
 * MainResource acquisition. Success retains the resource and its APC scope
 * through the Cc call; rejection releases both before returning to IRP fallback. */
_Success_(return != FALSE)
_Must_inspect_result_
static BOOLEAN
ext4win_stream_acquire_fast_io_main(
    _In_ PFILE_OBJECT file,
    _In_ PEXT4WIN_STREAM_CONTEXT stream,
    _In_ PLARGE_INTEGER offset,
    _In_ ULONG length,
    _In_ BOOLEAN wait,
    _In_ ULONG key,
    _In_ BOOLEAN read,
    _Out_ PIO_STATUS_BLOCK status,
    _In_ PDEVICE_OBJECT device)
{
    if (!wait) { return FALSE; }
    /* A throttled write falls back before acquiring MainResource. The queued
     * passive IRP owns deferred admission and its callback lifetime. */
    if (!read && !CcCanIWrite(file, length, FALSE, FALSE)) { return FALSE; }
    wdk_sys_acquire_resource_shared(&stream->MainResource, TRUE);
    if (!ext4win_fast_io_check_if_possible(file, offset, length, wait, key, read, status, device) ||
        (!read && !CcCanIWrite(file, length, FALSE, TRUE))) {
        wdk_sys_release_resource(&stream->MainResource);
        return FALSE;
    }
    return TRUE;
}

/* Successful copies publish a synchronous cursor while MainResource still retains the
 * admitted signed range. Asynchronous handles keep their explicitly selected position. */
_Success_(return != FALSE && NT_SUCCESS(io_status->Status))
static BOOLEAN
NTAPI
ext4win_fast_io_read(
    _In_ PFILE_OBJECT file_object,
    _In_ PLARGE_INTEGER file_offset,
    _In_ ULONG length,
    _In_ BOOLEAN wait,
    _In_ ULONG lock_key,
    _Out_writes_bytes_(length) PVOID buffer,
    _Out_ PIO_STATUS_BLOCK io_status,
    _In_ PDEVICE_OBJECT device_object)
{
    PEXT4WIN_STREAM_CONTEXT stream;
    BOOLEAN handled;

    if ((buffer == NULL) || (io_status == NULL) || (file_offset == NULL) ||
        !wait ||
        !ext4win_stream_fast_io_transfer_candidate(file_object, file_offset, length,
            lock_key, TRUE, io_status, device_object, &stream)) {
        return FALSE;
    }
    ext4win_trace_selected(stream, EXT4WIN_TRACE_EVENT_FAST_IO_READ);
    handled = FALSE;
    if (!ext4win_stream_acquire_fast_io_main(file_object, stream, file_offset, length,
            wait, lock_key, TRUE, io_status, device_object)) {
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_READ);
        return FALSE;
    }
    __try {
        handled = CcCopyRead(file_object, file_offset, length, wait, buffer, io_status);
        if (handled && NT_SUCCESS(io_status->Status) &&
            ((ext4win_file_flags(file_object) & FO_SYNCHRONOUS_IO) != 0)) {
            file_object->CurrentByteOffset.QuadPart = file_offset->QuadPart + io_status->Information;
        }
    }
    __except (EXT4WIN_CATCH_EXPECTED_EXCEPTIONS) {
        io_status->Status = GetExceptionCode();
        io_status->Information = 0;
        handled = TRUE;
    }
    wdk_sys_release_resource(&stream->MainResource);
    if (handled) {
        ext4win_trace_status(stream, EXT4WIN_TRACE_EVENT_FAST_IO_READ, io_status->Status);
    }
    else {
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_READ);
    }
    return handled;
}

_Success_(return != FALSE)
static BOOLEAN
NTAPI
ext4win_fast_io_write(
    _In_ PFILE_OBJECT file_object,
    _In_ PLARGE_INTEGER file_offset,
    _In_ ULONG length,
    _In_ BOOLEAN wait,
    _In_ ULONG lock_key,
    _In_reads_bytes_(length) PVOID buffer,
    _Out_ PIO_STATUS_BLOCK io_status,
    _In_ PDEVICE_OBJECT device_object)
{
    PEXT4WIN_STREAM_CONTEXT stream;
    BOOLEAN handled;

    if ((buffer == NULL) || (io_status == NULL) || (file_offset == NULL) || !wait) {
        return FALSE;
    }
    if (!ext4win_stream_fast_io_transfer_candidate(file_object, file_offset, length,
            lock_key, FALSE, io_status, device_object, &stream)) {
        return ext4win_fast_io_append(file_object, file_offset, length, lock_key, buffer, io_status);
    }
    ext4win_trace_selected(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
    handled = FALSE;
    if (!ext4win_stream_acquire_fast_io_main(file_object, stream, file_offset, length,
            wait, lock_key, FALSE, io_status, device_object)) {
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
        return FALSE;
    }
    ext4win_section_accept_cached_write(stream->SectionState);
    __try {
        handled = CcCopyWrite(file_object, file_offset, length, wait, buffer);
        if (handled) {
            io_status->Status = STATUS_SUCCESS;
            io_status->Information = length;
            if ((ext4win_file_flags(file_object) & FO_SYNCHRONOUS_IO) != 0) {
                file_object->CurrentByteOffset.QuadPart = file_offset->QuadPart + length;
            }
        }
    }
    __except (EXT4WIN_CATCH_EXPECTED_EXCEPTIONS) {
        io_status->Status = GetExceptionCode();
        io_status->Information = 0;
        handled = TRUE;
    }
    wdk_sys_release_resource(&stream->MainResource);
    if (handled) {
        ext4win_trace_status(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE, io_status->Status);
    }
    else {
        ext4win_trace_fallback(stream, EXT4WIN_TRACE_EVENT_FAST_IO_WRITE);
    }
    return handled;
}

#endif
