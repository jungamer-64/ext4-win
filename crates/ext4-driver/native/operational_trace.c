#include "operational_trace.h"
#define MCGEN_DISABLE_PROVIDER_CODE_GENERATION
#include "quota.h"

/* Written only by DriverEntry and after all mounted actors have joined. */
static REGHANDLE quota_registration;

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS NTAPI ext4win_quota_register(VOID)
{
    REGHANDLE handle = 0;
    NTSTATUS status = EtwRegister(&Ext4Quota, NULL, NULL, &handle);
    if (NT_SUCCESS(status)) {
        quota_registration = handle;
    }
    return status;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
static VOID write_quota(
    _In_ PCEVENT_DESCRIPTOR descriptor,
    _In_reads_(36) const WCHAR *uuid,
    _In_ ULONG uid)
{
    EVENT_DATA_DESCRIPTOR data[2];
    WCHAR text[37] = {0};
    if (!EtwEventEnabled(quota_registration, descriptor)) {
        return;
    }
    RtlCopyMemory(text, uuid, 36 * sizeof(WCHAR));
    EventDataDescCreate(&data[0], text, sizeof(text));
    EventDataDescCreate(&data[1], &uid, sizeof(uid));
    (VOID)EtwWrite(quota_registration, descriptor, NULL, RTL_NUMBER_OF(data), data);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID NTAPI ext4win_quota_threshold(_In_reads_(36) const WCHAR *uuid, _In_ ULONG uid)
{
    write_quota(&QuotaThreshold, uuid, uid);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID NTAPI ext4win_quota_limit(_In_reads_(36) const WCHAR *uuid, _In_ ULONG uid)
{
    write_quota(&QuotaLimit, uuid, uid);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID NTAPI ext4win_quota_denied(_In_reads_(36) const WCHAR *uuid, _In_ ULONG uid)
{
    write_quota(&QuotaDenied, uuid, uid);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_trace_register(_Out_ PREGHANDLE registration_handle_out)
{
    if (registration_handle_out == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *registration_handle_out = (REGHANDLE)0;
    return EtwRegister(
        &EXT4WIN_OPERATIONAL_TRACE_PROVIDER,
        NULL,
        NULL,
        registration_handle_out);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_trace_unregister(_In_ REGHANDLE registration_handle)
{
    if (registration_handle == (REGHANDLE)0) {
        return STATUS_INVALID_PARAMETER;
    }
    NTSTATUS quota = STATUS_SUCCESS;
    if (quota_registration != 0) {
        quota = EtwUnregister(quota_registration);
        quota_registration = 0;
    }
    NTSTATUS operational = EtwUnregister(registration_handle);
    return NT_SUCCESS(quota) ? operational : quota;
}

_IRQL_requires_max_(HIGH_LEVEL)
static VOID
write_operation(
    _In_ REGHANDLE registration_handle,
    _In_ USHORT event_id,
    _In_ NTSTATUS status,
    _In_ ULONG outcome,
    _In_opt_ LPCGUID activity)
{
    EVENT_DESCRIPTOR descriptor;
    EVENT_DATA_DESCRIPTOR data[2];

    if ((registration_handle == (REGHANDLE)0) || (event_id == 0)) {
        return;
    }

    RtlZeroMemory(&descriptor, sizeof(descriptor));
    descriptor.Id = event_id;
    descriptor.Level = EXT4WIN_OPERATIONAL_TRACE_LEVEL;
    descriptor.Keyword = EXT4WIN_OPERATIONAL_TRACE_KEYWORD;
    if (!EtwEventEnabled(registration_handle, &descriptor)) {
        return;
    }

    EventDataDescCreate(&data[0], &status, sizeof(status));
    EventDataDescCreate(&data[1], &outcome, sizeof(outcome));
    (VOID)EtwWrite(registration_handle, &descriptor, activity, RTL_NUMBER_OF(data), data);
}

_IRQL_requires_max_(HIGH_LEVEL)
VOID
NTAPI
ext4win_trace_write(
    _In_ REGHANDLE registration_handle,
    _In_ USHORT event_id,
    _In_ NTSTATUS status,
    _In_ ULONG outcome)
{
    write_operation(registration_handle, event_id, status, outcome, NULL);
}

_IRQL_requires_max_(HIGH_LEVEL)
_Must_inspect_result_
NTSTATUS
NTAPI
ext4win_trace_mount_activity(_In_ REGHANDLE registration_handle, _Out_ LPGUID activity)
{
    EVENT_DESCRIPTOR descriptor;
    RtlZeroMemory(activity, sizeof(*activity));
    RtlZeroMemory(&descriptor, sizeof(descriptor));
    descriptor.Id = EXT4WIN_TRACE_EVENT_MOUNT_QUEUED;
    descriptor.Level = EXT4WIN_OPERATIONAL_TRACE_LEVEL;
    descriptor.Keyword = EXT4WIN_OPERATIONAL_TRACE_KEYWORD;
    if (!EtwEventEnabled(registration_handle, &descriptor)) {
        return STATUS_NOT_SUPPORTED;
    }
    return EtwActivityIdControl(EVENT_ACTIVITY_CTRL_CREATE_ID, activity);
}

_IRQL_requires_max_(HIGH_LEVEL)
VOID
NTAPI
ext4win_trace_mount_write(
    _In_ REGHANDLE registration_handle,
    _In_ USHORT event_id,
    _In_ NTSTATUS status,
    _In_ ULONG outcome,
    _In_ LPCGUID activity)
{
    write_operation(registration_handle, event_id, status, outcome, activity);
}

_IRQL_requires_max_(HIGH_LEVEL)
VOID
NTAPI
ext4win_trace_vpb_references(
    _In_ REGHANDLE registration_handle,
    _In_ ULONG references)
{
    EVENT_DESCRIPTOR descriptor;
    EVENT_DATA_DESCRIPTOR data;
    if (registration_handle == (REGHANDLE)0) { return; }
    RtlZeroMemory(&descriptor, sizeof(descriptor));
    descriptor.Id = EXT4WIN_TRACE_EVENT_VPB_REFERENCES;
    descriptor.Level = EXT4WIN_OPERATIONAL_TRACE_LEVEL;
    descriptor.Keyword = EXT4WIN_OPERATIONAL_TRACE_KEYWORD;
    if (!EtwEventEnabled(registration_handle, &descriptor)) { return; }
    EventDataDescCreate(&data, &references, sizeof(references));
    (VOID)EtwWrite(registration_handle, &descriptor, NULL, 1, &data);
}
