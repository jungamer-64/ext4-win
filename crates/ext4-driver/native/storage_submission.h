/* The VCB outlives dispatch and the actor. Protect just the interval through
 * IoCallDriver's return, including a synchronous lower completion. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN NTAPI ext4win_stream_begin_submission(_In_ PVOID header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(header);
    if ((stream == NULL) || (stream->Kind != 2)) { return FALSE; }
    KeEnterCriticalRegion();
    if (ExAcquireRundownProtection(&stream->Submissions)) { return TRUE; }
    KeLeaveCriticalRegion();
    return FALSE;
}

_IRQL_requires_max_(APC_LEVEL)
VOID NTAPI ext4win_stream_end_submission(_In_ PVOID header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(header);
    ExReleaseRundownProtection(&stream->Submissions);
    KeLeaveCriticalRegion();
}

/* Removal and verified replacement are competing publishers. Only the owner
 * of MediaPublication can drain or reinitialize the submission interval. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN NTAPI ext4win_stream_begin_media_publication(_In_ PVOID header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(header);
    if ((stream == NULL) || (stream->Kind != 2)) { return FALSE; }
    if (!wdk_sys_acquire_resource_exclusive(&stream->MediaPublication, TRUE)) { return FALSE; }
    ExWaitForRundownProtectionRelease(&stream->Submissions);
    return TRUE;
}

/* A failed verification can leave the original medium present. The next
 * interval admits validation against the published Rust media state, which
 * also preserves the specific failure for an already revoked medium. */
_IRQL_requires_max_(APC_LEVEL)
VOID NTAPI ext4win_stream_end_media_publication(_In_ PVOID header)
{
    PEXT4WIN_STREAM_CONTEXT stream = ext4win_stream_from_header(header);
    ExReInitializeRundownProtection(&stream->Submissions);
    wdk_sys_release_resource(&stream->MediaPublication);
}
