#pragma once

/* Mount Manager wire exchanges for one volume. Each routine issues one request,
 * validates its framing and reports the reply. Rust decides whether a volume needs
 * a letter, which letter to try, and when to retry or give up. */

/* The mount device's counted name is also the NEXT_DRIVE_LETTER request. The caller
 * retains it opaquely and passes the same allocation back to every request. */
C_ASSERT(FIELD_OFFSET(MOUNTDEV_NAME, Name) ==
    FIELD_OFFSET(MOUNTMGR_DRIVE_LETTER_TARGET, DeviceName));
C_ASSERT(sizeof(MOUNTDEV_NAME) == sizeof(MOUNTMGR_DRIVE_LETTER_TARGET));

#define EXT4WIN_DRIVE_LINK L"\\DosDevices\\?:"
#define EXT4WIN_DRIVE_LINK_LETTER (RTL_NUMBER_OF(EXT4WIN_DRIVE_LINK) - 3)

/* The returned file reference retains the related device and belongs to the caller. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_open_manager(
    _Out_ PFILE_OBJECT *file, _Out_ PDEVICE_OBJECT *manager)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(MOUNTMGR_DEVICE_NAME);
    return IoGetDeviceObjectPointer(&name, FILE_READ_DATA | FILE_WRITE_DATA, file, manager);
}

/* STATUS_BUFFER_OVERFLOW still reports the whole name's required size. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_query_device_name(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT device,
    _Out_ PMOUNTDEV_NAME name, _In_ ULONG size, _Out_ ULONG *required)
{
    ULONG_PTR transferred;
    NTSTATUS status = ext4win_discovery_ioctl(channel, device,
        IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, name, size, &transferred);
    *required = 0;
    if (status != STATUS_BUFFER_OVERFLOW && !NT_SUCCESS(status)) { return status; }
    if (transferred < FIELD_OFFSET(MOUNTDEV_NAME, Name) || name->NameLength == 0 ||
        name->NameLength % sizeof(WCHAR) != 0) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    *required = FIELD_OFFSET(MOUNTDEV_NAME, Name) + name->NameLength;
    if (NT_SUCCESS(status) && size >= *required && transferred != *required) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    return status;
}

/* Even the overflow reply carries the exact-name match count, so one fixed header
 * suffices. Statuses that carry no count are returned unchanged. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_query_points(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT manager,
    _In_ const MOUNTDEV_NAME *name, _Out_ ULONG *count)
{
    ULONG size = sizeof(MOUNTMGR_MOUNT_POINT) + name->NameLength;
    PMOUNTMGR_MOUNT_POINT query = ExAllocatePool2(
        POOL_FLAG_NON_PAGED, size, EXT4WIN_DISCOVERY_POOL_TAG);
    MOUNTMGR_MOUNT_POINTS points = {0};
    ULONG_PTR transferred;
    NTSTATUS status;
    *count = 0;
    if (query == NULL) { return STATUS_INSUFFICIENT_RESOURCES; }
    query->DeviceNameOffset = sizeof(*query);
    query->DeviceNameLength = name->NameLength;
    RtlCopyMemory(query + 1, name->Name, name->NameLength);
    status = ext4win_discovery_ioctl(channel, manager,
        IOCTL_MOUNTMGR_QUERY_POINTS, query, size, &points, sizeof(points), &transferred);
    ExFreePoolWithTag(query, EXT4WIN_DISCOVERY_POOL_TAG);
    if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) { return status; }
    if (transferred < FIELD_OFFSET(MOUNTMGR_MOUNT_POINTS, MountPoints)) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    *count = points.NumberOfMountPoints;
    return STATUS_SUCCESS;
}

/* Rust decodes the raw state; these are the only values the WDK defines. */
C_ASSERT(Disabled == 0 && Enabled == 1);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_query_auto_mount(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT manager,
    _Out_ ULONG *state)
{
    MOUNTMGR_QUERY_AUTO_MOUNT policy = {0};
    ULONG_PTR transferred;
    NTSTATUS status = ext4win_discovery_ioctl(channel, manager,
        IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT, NULL, 0, &policy, sizeof(policy), &transferred);
    *state = (ULONG)policy.CurrentState;
    if (!NT_SUCCESS(status)) { return status; }
    return transferred == sizeof(policy) ? STATUS_SUCCESS : STATUS_INFO_LENGTH_MISMATCH;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_next_drive_letter(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT manager,
    _In_ const MOUNTDEV_NAME *name, _Out_ BOOLEAN *assigned, _Out_ UCHAR *letter)
{
    MOUNTMGR_DRIVE_LETTER_INFORMATION result = {0};
    ULONG_PTR transferred;
    NTSTATUS status = ext4win_discovery_ioctl(channel, manager,
        IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER,
        name, FIELD_OFFSET(MOUNTDEV_NAME, Name) + name->NameLength,
        &result, sizeof(result), &transferred);
    *assigned = result.DriveLetterWasAssigned;
    *letter = result.CurrentDriveLetter;
    if (!NT_SUCCESS(status)) { return status; }
    return transferred == sizeof(result) ? STATUS_SUCCESS : STATUS_INFO_LENGTH_MISMATCH;
}

/* Reports whether the persistent database names an owner for this letter. A missing
 * database is a failure, not evidence that the letter is unrecorded. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_letter_recorded(_In_ UCHAR letter, _Out_ BOOLEAN *recorded)
{
    UNICODE_STRING database = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SYSTEM\\MountedDevices");
    WCHAR path[] = EXT4WIN_DRIVE_LINK;
    UNICODE_STRING link = RTL_CONSTANT_STRING(path);
    OBJECT_ATTRIBUTES attributes;
    KEY_VALUE_BASIC_INFORMATION entry;
    HANDLE key;
    ULONG required;
    NTSTATUS status;
    *recorded = FALSE;
    path[EXT4WIN_DRIVE_LINK_LETTER] = letter;
    InitializeObjectAttributes(&attributes, &database,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);
    if (!NT_SUCCESS(status)) { return status; }
    status = ZwQueryValueKey(key, &link, KeyValueBasicInformation,
        &entry, sizeof(entry), &required);
    ZwClose(key);
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL ||
        status == STATUS_BUFFER_OVERFLOW) {
        *recorded = TRUE;
        return STATUS_SUCCESS;
    }
    return status == STATUS_OBJECT_NAME_NOT_FOUND ? STATUS_SUCCESS : status;
}

/* Mount Manager alone mutates the namespace and database. A failed or unacknowledged
 * request is never compensated here by deleting a link. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_mount_create_drive_link(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT manager,
    _In_ const MOUNTDEV_NAME *name, _In_ UCHAR letter)
{
    WCHAR path[] = EXT4WIN_DRIVE_LINK;
    USHORT length = sizeof(path) - sizeof(WCHAR);
    ULONG size = sizeof(MOUNTMGR_CREATE_POINT_INPUT) + length + name->NameLength;
    PMOUNTMGR_CREATE_POINT_INPUT point = ExAllocatePool2(
        POOL_FLAG_NON_PAGED, size, EXT4WIN_DISCOVERY_POOL_TAG);
    ULONG_PTR transferred;
    NTSTATUS status;
    if (point == NULL) { return STATUS_INSUFFICIENT_RESOURCES; }
    path[EXT4WIN_DRIVE_LINK_LETTER] = letter;
    point->SymbolicLinkNameOffset = sizeof(*point);
    point->SymbolicLinkNameLength = length;
    point->DeviceNameOffset = (USHORT)(sizeof(*point) + length);
    point->DeviceNameLength = name->NameLength;
    RtlCopyMemory(point + 1, path, length);
    RtlCopyMemory((PUCHAR)point + point->DeviceNameOffset, name->Name, name->NameLength);
    status = ext4win_discovery_ioctl(channel, manager, IOCTL_MOUNTMGR_CREATE_POINT,
        point, size, NULL, 0, &transferred);
    ExFreePoolWithTag(point, EXT4WIN_DISCOVERY_POOL_TAG);
    return status;
}
