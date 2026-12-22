/* Exercise the native submission boundary around a returning lower call.
 * The stubbed drain interleaves the earlier caller's return. The stubbed shared
 * wait lets the running publisher finish before a new dispatch proceeds. */
#define assert(condition) do { if (!(condition)) { __builtin_trap(); } } while (0)
#define _Must_inspect_result_
#define _IRQL_requires_max_(level)
#define _In_
#define NTAPI
#define NULL ((void *)0)
#define TRUE 1
#define FALSE 0
typedef void VOID, *PVOID;
typedef unsigned char BOOLEAN;
typedef struct { unsigned active, draining; } EX_RUNDOWN_REF;
typedef struct { unsigned owned, shared; } ERESOURCE;
typedef struct {
    unsigned Kind;
    ERESOURCE MediaPublication;
    EX_RUNDOWN_REF Submissions;
} EXT4WIN_STREAM_CONTEXT, *PEXT4WIN_STREAM_CONTEXT;

static EXT4WIN_STREAM_CONTEXT volume = { .Kind = 2 };
static unsigned critical_depth;
static unsigned publisher_denied;
static unsigned publication_waits;

static PEXT4WIN_STREAM_CONTEXT ext4win_stream_from_header(PVOID header) { return header; }
static void KeEnterCriticalRegion(void) { ++critical_depth; }
static void KeLeaveCriticalRegion(void) { assert(critical_depth > 0); --critical_depth; }
static BOOLEAN ExAcquireRundownProtection(EX_RUNDOWN_REF *ref)
{
    assert(critical_depth > 0);
    if (ref->draining) { return FALSE; }
    ++ref->active;
    return TRUE;
}
static void ExReleaseRundownProtection(EX_RUNDOWN_REF *ref)
{
    assert(critical_depth > 0 && ref->active > 0);
    --ref->active;
}
static BOOLEAN wdk_sys_acquire_resource_exclusive(ERESOURCE *owner, BOOLEAN wait)
{
    assert(wait && !owner->owned && !owner->shared);
    if (publisher_denied) { return FALSE; }
    KeEnterCriticalRegion();
    owner->owned = TRUE;
    return TRUE;
}
static void finish_publication(void);
static BOOLEAN wdk_sys_acquire_resource_shared(ERESOURCE *owner, BOOLEAN wait)
{
    assert(wait);
    if (owner->owned) {
        ++publication_waits;
        finish_publication();
    }
    assert(!owner->owned);
    KeEnterCriticalRegion();
    ++owner->shared;
    return TRUE;
}
static void wdk_sys_release_resource(ERESOURCE *owner)
{
    if (owner->shared) {
        /* The next publisher cannot drain before the waiter holds protection. */
        assert(volume.Submissions.active);
        --owner->shared;
        KeLeaveCriticalRegion();
        return;
    }
    assert(owner->owned && !volume.Submissions.draining);
    owner->owned = FALSE;
    KeLeaveCriticalRegion();
}
static void ExReInitializeRundownProtection(EX_RUNDOWN_REF *ref)
{
    assert(volume.MediaPublication.owned && ref->draining && !ref->active);
    ref->draining = FALSE;
}
static void ExWaitForRundownProtectionRelease(EX_RUNDOWN_REF *ref);

#include "storage_submission.h"

static void finish_publication(void) { ext4win_stream_end_media_publication(&volume); }

static void ExWaitForRundownProtectionRelease(EX_RUNDOWN_REF *ref)
{
    assert(volume.MediaPublication.owned && !ref->draining);
    ref->draining = TRUE;
    if (ref->active) {
        /* IoCallDriver returns pending. Completion still belongs to the IRP. */
        ext4win_stream_end_submission(&volume);
    }
    assert(!ref->active);
}

int main(void)
{
    EXT4WIN_STREAM_CONTEXT node = { .Kind = 1 };
    assert(!ext4win_stream_begin_submission(&node));
    assert(!ext4win_stream_begin_media_publication(&node));
    assert(ext4win_stream_begin_submission(&volume));
    assert(ext4win_stream_begin_submission(&volume));
    ext4win_stream_end_submission(&volume);
    assert(critical_depth == 1 && volume.Submissions.active == 1);
    publisher_denied = TRUE;
    assert(!ext4win_stream_begin_media_publication(&volume));
    assert(critical_depth == 1 && !volume.Submissions.draining);
    publisher_denied = FALSE;
    assert(ext4win_stream_begin_media_publication(&volume));
    assert(critical_depth == 1 && !volume.Submissions.active);

    /* A dispatch racing the publication waits for it and is then admitted, leaving
     * the published media state to decide the request. */
    assert(!publication_waits);
    assert(ext4win_stream_begin_submission(&volume));
    assert(publication_waits == 1 && !volume.MediaPublication.shared);
    assert(critical_depth == 1 && volume.Submissions.active == 1);
    ext4win_stream_end_submission(&volume);
    assert(!critical_depth);

    /* A failed media association leaves the owner free to submit again. */
    assert(ext4win_stream_begin_submission(&volume));
    ext4win_stream_end_submission(&volume);
    assert(ext4win_stream_begin_media_publication(&volume));
    ext4win_stream_end_media_publication(&volume);
    assert(!critical_depth && !volume.Submissions.active && publication_waits == 1);
    return 0;
}
