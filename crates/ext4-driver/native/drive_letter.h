#pragma once

/* A volume interface can be enabled before Mount Manager has processed the
 * arrival. Only absence on a well-formed exact-name query is retryable. The
 * discovery stop event interrupts the wait without an extra worker or timer. */
static NTSTATUS ext4win_wait_for_registration(
    EXT4WIN_DISCOVERY_CHANNEL *channel, PDEVICE_OBJECT manager,
    const MOUNTDEV_NAME *name)
{
    ULONG size = sizeof(MOUNTMGR_MOUNT_POINT) + name->NameLength;
    PMOUNTMGR_MOUNT_POINT query = ExAllocatePool2(
        POOL_FLAG_NON_PAGED, size, EXT4WIN_DISCOVERY_POOL_TAG);
    MOUNTMGR_MOUNT_POINTS points = {0};
    LARGE_INTEGER interval;
    ULONG_PTR transferred;
    NTSTATUS status;
    ULONG waits = 0;
    if (query == NULL) { return STATUS_INSUFFICIENT_RESOURCES; }
    query->DeviceNameOffset = sizeof(*query);
    query->DeviceNameLength = name->NameLength;
    RtlCopyMemory(query + 1, name->Name, name->NameLength);
    interval.QuadPart = -50LL * 10000;
    for (;;) {
        status = ext4win_discovery_ioctl(channel, manager,
            IOCTL_MOUNTMGR_QUERY_POINTS, query, size, &points, sizeof(points), &transferred);
        /* Even the overflow reply carries the exact-name match count. */
        if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
            if (transferred < FIELD_OFFSET(MOUNTMGR_MOUNT_POINTS, MountPoints)) {
                status = STATUS_INFO_LENGTH_MISMATCH;
                break;
            }
            if (points.NumberOfMountPoints != 0) {
                status = STATUS_SUCCESS;
                break;
            }
        } else if (status != STATUS_INVALID_PARAMETER && status != STATUS_OBJECT_NAME_NOT_FOUND) {
            break;
        }
        if (waits == 40) {
            status = STATUS_DEVICE_NOT_READY;
            break;
        }
        ++waits;
        status = KeWaitForSingleObject(&channel->Stopping, Executive, KernelMode, FALSE, &interval);
        if (status != STATUS_TIMEOUT) {
            if (NT_SUCCESS(status)) { status = STATUS_CANCELLED; }
            break;
        }
    }
    ExFreePoolWithTag(query, EXT4WIN_DISCOVERY_POOL_TAG);
    return status;
}

/* NEXT_DRIVE_LETTER can succeed with no letter for a volume previously
 * classified as hidden. Explicit assignment is scoped to this registered
 * Linux data volume. CREATE_POINT can take over an offline volume's name,
 * so skip persistent reservations as well as collisions on active links.
 * Mount Manager alone mutates the namespace and database. Never delete a
 * link to compensate for a failed or unacknowledged request. */
static NTSTATUS ext4win_create_drive_point(
    EXT4WIN_DISCOVERY_CHANNEL *channel, PDEVICE_OBJECT manager,
    const MOUNTDEV_NAME *name)
{
    UNICODE_STRING database = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SYSTEM\\MountedDevices");
    WCHAR path[] = L"\\DosDevices\\C:";
    UNICODE_STRING letter = RTL_CONSTANT_STRING(path);
    OBJECT_ATTRIBUTES attributes;
    HANDLE key;
    ULONG size = sizeof(MOUNTMGR_CREATE_POINT_INPUT) + letter.Length + name->NameLength;
    PMOUNTMGR_CREATE_POINT_INPUT point;
    KEY_VALUE_BASIC_INFORMATION entry;
    ULONG required;
    ULONG_PTR transferred;
    NTSTATUS status;
    WCHAR candidate;
    InitializeObjectAttributes(&attributes, &database,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);
    if (!NT_SUCCESS(status)) { return status; }
    point = ExAllocatePool2(POOL_FLAG_NON_PAGED, size, EXT4WIN_DISCOVERY_POOL_TAG);
    if (point == NULL) {
        ZwClose(key);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    point->SymbolicLinkNameOffset = sizeof(*point);
    point->SymbolicLinkNameLength = letter.Length;
    point->DeviceNameOffset = (USHORT)(sizeof(*point) + letter.Length);
    point->DeviceNameLength = name->NameLength;
    RtlCopyMemory((PUCHAR)point + point->DeviceNameOffset, name->Name, name->NameLength);
    for (candidate = L'C'; candidate <= L'Z'; ++candidate) {
        path[RTL_NUMBER_OF(path) - 3] = candidate;
        status = ZwQueryValueKey(key, &letter, KeyValueBasicInformation,
            &entry, sizeof(entry), &required);
        if (NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL ||
            status == STATUS_BUFFER_OVERFLOW) {
            continue;
        }
        if (status != STATUS_OBJECT_NAME_NOT_FOUND) { break; }
        RtlCopyMemory(point + 1, path, letter.Length);
        status = ext4win_discovery_ioctl(channel, manager, IOCTL_MOUNTMGR_CREATE_POINT,
            point, size, NULL, 0, &transferred);
        if (status != STATUS_OBJECT_NAME_COLLISION) { break; }
    }
    ExFreePoolWithTag(point, EXT4WIN_DISCOVERY_POOL_TAG);
    ZwClose(key);
    return candidate > L'Z' ? STATUS_TOO_MANY_NAMES : status;
}

/* The mount device's counted name is also the NEXT_DRIVE_LETTER request.
 * Preserve its nonpersistent identity under the worker's lower file lease. */
C_ASSERT(FIELD_OFFSET(MOUNTDEV_NAME, Name) ==
    FIELD_OFFSET(MOUNTMGR_DRIVE_LETTER_TARGET, DeviceName));
C_ASSERT(sizeof(MOUNTDEV_NAME) == sizeof(MOUNTMGR_DRIVE_LETTER_TARGET));

static NTSTATUS ext4win_request_drive_letter(
    EXT4WIN_DISCOVERY_CHANNEL *channel, PDEVICE_OBJECT manager,
    const MOUNTDEV_NAME *name)
{
    MOUNTMGR_QUERY_AUTO_MOUNT policy = {0};
    MOUNTMGR_DRIVE_LETTER_INFORMATION result = {0};
    ULONG_PTR transferred;
    NTSTATUS status = ext4win_wait_for_registration(channel, manager, name);
    if (!NT_SUCCESS(status)) { return status; }
    status = ext4win_discovery_ioctl(channel, manager, IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT,
        NULL, 0, &policy, sizeof(policy), &transferred);
    if (!NT_SUCCESS(status)) { return status; }
    if (transferred != sizeof(policy)) { return STATUS_INFO_LENGTH_MISMATCH; }
    if (policy.CurrentState == Disabled) { return STATUS_SUCCESS; }
    if (policy.CurrentState != Enabled) { return STATUS_DEVICE_DATA_ERROR; }
    status = ext4win_discovery_ioctl(channel, manager, IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER,
        name, FIELD_OFFSET(MOUNTDEV_NAME, Name) + name->NameLength,
        &result, sizeof(result), &transferred);
    if (!NT_SUCCESS(status)) { return status; }
    if (transferred != sizeof(result)) { return STATUS_INFO_LENGTH_MISMATCH; }
    if (result.CurrentDriveLetter >= 'A' && result.CurrentDriveLetter <= 'Z') {
        return STATUS_SUCCESS;
    }
    if (result.CurrentDriveLetter != 0 || result.DriveLetterWasAssigned) {
        return STATUS_DEVICE_DATA_ERROR;
    }
    return ext4win_create_drive_point(channel, manager, name);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NTAPI ext4win_assign_drive_letter(
    _In_ EXT4WIN_DISCOVERY_CHANNEL *channel, _In_ PDEVICE_OBJECT device)
{
    UNICODE_STRING manager_name = RTL_CONSTANT_STRING(MOUNTMGR_DEVICE_NAME);
    PFILE_OBJECT file;
    PDEVICE_OBJECT manager;
    MOUNTDEV_NAME prefix = {0};
    PMOUNTDEV_NAME name;
    ULONG_PTR transferred;
    ULONG size;
    NTSTATUS status = ext4win_discovery_ioctl(channel, device,
        IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, &prefix, sizeof(prefix), &transferred);
    if (status != STATUS_BUFFER_OVERFLOW && !NT_SUCCESS(status)) { return status; }
    if (transferred < FIELD_OFFSET(MOUNTDEV_NAME, Name) || prefix.NameLength == 0 ||
        prefix.NameLength % sizeof(WCHAR) != 0) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    size = FIELD_OFFSET(MOUNTDEV_NAME, Name) + prefix.NameLength;
    name = ExAllocatePool2(POOL_FLAG_NON_PAGED, size, EXT4WIN_DISCOVERY_POOL_TAG);
    if (name == NULL) { return STATUS_INSUFFICIENT_RESOURCES; }
    status = ext4win_discovery_ioctl(channel, device, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME,
        NULL, 0, name, size, &transferred);
    if (NT_SUCCESS(status)) {
        if (transferred != size || name->NameLength != prefix.NameLength) {
            status = STATUS_INFO_LENGTH_MISMATCH;
        } else {
            status = IoGetDeviceObjectPointer(&manager_name, FILE_READ_DATA | FILE_WRITE_DATA,
                &file, &manager);
            if (NT_SUCCESS(status)) {
                status = ext4win_request_drive_letter(channel, manager, name);
                ObDereferenceObject(file);
            }
        }
    }
    ExFreePoolWithTag(name, EXT4WIN_DISCOVERY_POOL_TAG);
    return status;
}
