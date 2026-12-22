/* Execute the WDK boundary with independent wire replies. No real volume,
 * Mount Manager database, or system drive letter is touched. */
#include <stddef.h>
#define assert(x) do { if (!(x)) { __builtin_trap(); } } while (0)
#define _IRQL_requires_(irql)
#define _In_
#define _Out_
#define NTAPI
#define NT_SUCCESS(s) ((s) >= 0)
#define STATUS_SUCCESS 0
#define STATUS_BUFFER_OVERFLOW (-1)
#define STATUS_INVALID_PARAMETER (-2)
#define STATUS_OBJECT_NAME_NOT_FOUND (-3)
#define STATUS_INFO_LENGTH_MISMATCH (-4)
#define STATUS_INSUFFICIENT_RESOURCES (-5)
#define STATUS_OBJECT_NAME_COLLISION (-8)
#define STATUS_BUFFER_TOO_SMALL (-9)
#define STATUS_IO_TIMEOUT (-12)
#define STATUS_ACCESS_DENIED (-13)
#define FILE_READ_DATA 1
#define FILE_WRITE_DATA 2
#define KEY_QUERY_VALUE 1
#define KeyValueBasicInformation 0
#define OBJ_CASE_INSENSITIVE 64
#define OBJ_KERNEL_HANDLE 512
#define POOL_FLAG_NON_PAGED 1
#define EXT4WIN_DISCOVERY_POOL_TAG 2
#define TRUE 1
#define FALSE 0
#define FIELD_OFFSET(type,member) ((long)offsetof(type,member))
#define C_ASSERT(test) _Static_assert(test, #test)
#define RTL_NUMBER_OF(a) (sizeof(a)/sizeof((a)[0]))
#define RTL_CONSTANT_STRING(s) {sizeof(s)-2, sizeof(s), (WCHAR *)(s)}
#define MOUNTMGR_DEVICE_NAME L"\\Device\\MountPointManager"
#define IOCTL_MOUNTDEV_QUERY_DEVICE_NAME 0x4d0008
#define IOCTL_MOUNTMGR_QUERY_POINTS 0x6d0008
#define IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT 0x6d003c
#define IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER 0x6dc010
#define IOCTL_MOUNTMGR_CREATE_POINT 0x6dc000

typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned short WCHAR, USHORT;
typedef unsigned char BOOLEAN, UCHAR, *PUCHAR;
typedef int *PDEVICE_OBJECT, *PFILE_OBJECT, *HANDLE;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING;
typedef struct { int unused; } EXT4WIN_DISCOVERY_CHANNEL;
typedef struct { USHORT NameLength; WCHAR Name[1]; } MOUNTDEV_NAME, *PMOUNTDEV_NAME;
typedef struct { USHORT DeviceNameLength; WCHAR DeviceName[1]; } MOUNTMGR_DRIVE_LETTER_TARGET;
typedef struct { BOOLEAN DriveLetterWasAssigned; UCHAR CurrentDriveLetter; } MOUNTMGR_DRIVE_LETTER_INFORMATION;
typedef struct { ULONG links[4], DeviceNameOffset; USHORT DeviceNameLength, reserved; } MOUNTMGR_MOUNT_POINT, *PMOUNTMGR_MOUNT_POINT;
typedef struct { ULONG Size, NumberOfMountPoints; MOUNTMGR_MOUNT_POINT MountPoints[1]; } MOUNTMGR_MOUNT_POINTS;
typedef struct { USHORT SymbolicLinkNameOffset, SymbolicLinkNameLength, DeviceNameOffset, DeviceNameLength; } MOUNTMGR_CREATE_POINT_INPUT, *PMOUNTMGR_CREATE_POINT_INPUT;
typedef enum { Disabled, Enabled } MOUNTMGR_AUTO_MOUNT_STATE;
typedef struct { MOUNTMGR_AUTO_MOUNT_STATE CurrentState; } MOUNTMGR_QUERY_AUTO_MOUNT;
typedef int KEY_VALUE_BASIC_INFORMATION;
typedef UNICODE_STRING *OBJECT_ATTRIBUTES;
#define InitializeObjectAttributes(out,name,flags,parent,security) (*(out)=(name))

static EXT4WIN_DISCOVERY_CHANNEL owner;
static int disk, manager, key, file;
static unsigned keys, allocations;
static BOOLEAN fail_allocation;
static ULONG_PTR pool[128];
static const WCHAR device[] = L"\\Device\\HarddiskVolume2";
static const ULONG device_bytes = sizeof(device) - 2;
static union { MOUNTDEV_NAME wire; UCHAR bytes[128]; } name;

/* One independent lower reply; every operation issues exactly one request. */
static struct { NTSTATUS status; ULONG_PTR transferred; UCHAR bytes[128]; } reply;
static ULONG requests;
static NTSTATUS open_status, lookup_status;
static WCHAR expected_letter;

static void RtlCopyMemory(void *to, const void *from, size_t length)
{
    for (size_t i = 0; i < length; ++i) { ((PUCHAR)to)[i] = ((const unsigned char *)from)[i]; }
}
static void equal(const void *a, const void *b, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        assert(((const unsigned char *)a)[i] == ((const unsigned char *)b)[i]);
    }
}
static void *ExAllocatePool2(int kind, ULONG size, ULONG tag)
{
    assert(kind == POOL_FLAG_NON_PAGED && tag == EXT4WIN_DISCOVERY_POOL_TAG);
    assert(!allocations && size <= sizeof(pool));
    if (fail_allocation) { return NULL; }
    ++allocations;
    for (ULONG i = 0; i < size; ++i) { ((PUCHAR)pool)[i] = 0; }
    return pool;
}
static void ExFreePoolWithTag(void *ptr, ULONG tag)
{
    assert(tag == EXT4WIN_DISCOVERY_POOL_TAG && allocations == 1 && ptr == pool);
    --allocations;
}
static NTSTATUS IoGetDeviceObjectPointer(UNICODE_STRING *path, ULONG access, PFILE_OBJECT *f, PDEVICE_OBJECT *m)
{
    assert(path->Length == sizeof(MOUNTMGR_DEVICE_NAME) - 2 && access == 3);
    equal(path->Buffer, MOUNTMGR_DEVICE_NAME, path->Length);
    *f = &file;
    *m = &manager;
    return STATUS_SUCCESS;
}
static NTSTATUS ZwOpenKey(HANDLE *h, ULONG rights, OBJECT_ATTRIBUTES *attributes)
{
    assert(rights == KEY_QUERY_VALUE && !keys);
    equal((*attributes)->Buffer, L"\\Registry\\Machine\\SYSTEM\\MountedDevices", (*attributes)->Length);
    if (!NT_SUCCESS(open_status)) { return open_status; }
    ++keys;
    *h = &key;
    return STATUS_SUCCESS;
}
static void ZwClose(HANDLE h) { assert(h == &key && keys == 1); --keys; }
static NTSTATUS ZwQueryValueKey(HANDLE h, UNICODE_STRING *path, int kind,
    void *buffer, ULONG length, ULONG *required)
{
    assert(h == &key && kind == KeyValueBasicInformation && buffer && length && required);
    assert(path->Length == 28 && path->Buffer[12] == expected_letter && path->Buffer[13] == L':');
    equal(path->Buffer, L"\\DosDevices\\", 24);
    return lookup_status;
}

static NTSTATUS ext4win_discovery_ioctl(EXT4WIN_DISCOVERY_CHANNEL *channel,
    PDEVICE_OBJECT target, ULONG code, const void *input, ULONG in_size,
    void *output, ULONG out_size, ULONG_PTR *transferred)
{
    const unsigned char *bytes = input;
    assert(channel == &owner && ++requests == 1);
    assert(target == (code == IOCTL_MOUNTDEV_QUERY_DEVICE_NAME ? &disk : &manager));
    if (code == IOCTL_MOUNTDEV_QUERY_DEVICE_NAME || code == IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT) {
        assert(!input && !in_size && out_size >= 4);
    } else if (code == IOCTL_MOUNTMGR_QUERY_POINTS) {
        assert(in_size == 24 + device_bytes && out_size >= 8);
        for (ULONG i = 0; i < 16; ++i) { assert(!bytes[i]); }
        assert(bytes[16] == 24 && bytes[20] == device_bytes);
        equal(bytes + 24, device, device_bytes);
    } else if (code == IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER) {
        assert(in_size == device_bytes + 2 && out_size == 2);
        assert(bytes[0] == device_bytes && !bytes[1]);
        equal(bytes + 2, device, device_bytes);
    } else {
        assert(code == IOCTL_MOUNTMGR_CREATE_POINT && !output && !out_size);
        assert(in_size == 36 + device_bytes && bytes[0] == 8 && bytes[2] == 28);
        assert(bytes[4] == 36 && bytes[6] == device_bytes);
        equal(bytes + 8, L"\\DosDevices\\E:", 28);
        equal(bytes + 36, device, device_bytes);
    }
    *transferred = reply.transferred;
    RtlCopyMemory(output, reply.bytes, reply.transferred < out_size ? reply.transferred : out_size);
    return reply.status;
}

#include "mount_manager.h"

static void answer(NTSTATUS status, ULONG_PTR transferred)
{
    assert(!allocations && !keys);
    requests = 0;
    reply.status = status;
    reply.transferred = transferred;
}

static void manager_is_opened_for_namespace_mutation(void)
{
    PFILE_OBJECT opened_file;
    PDEVICE_OBJECT opened_device;
    assert(ext4win_mount_open_manager(&opened_file, &opened_device) == STATUS_SUCCESS);
    assert(opened_file == &file && opened_device == &manager);
}

static void device_name_reports_its_whole_size(void)
{
    ULONG required;
    reply.bytes[0] = (UCHAR)device_bytes;
    reply.bytes[1] = 0;
    RtlCopyMemory(reply.bytes + 2, device, device_bytes);
    answer(STATUS_BUFFER_OVERFLOW, 2);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, 4, &required) == STATUS_BUFFER_OVERFLOW);
    assert(required == device_bytes + 2);
    answer(STATUS_SUCCESS, device_bytes + 2);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, required, &required) == STATUS_SUCCESS);
    assert(required == device_bytes + 2);
    equal(name.wire.Name, device, device_bytes);

    answer(STATUS_SUCCESS, device_bytes);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, required, &required) == STATUS_INFO_LENGTH_MISMATCH);
    answer(STATUS_BUFFER_OVERFLOW, 1);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, 4, &required) == STATUS_INFO_LENGTH_MISMATCH);
    answer(STATUS_IO_TIMEOUT, 0);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, 4, &required) == STATUS_IO_TIMEOUT);
    assert(!required);
    reply.bytes[0] = (UCHAR)(device_bytes + 1);
    answer(STATUS_BUFFER_OVERFLOW, 2);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, 4, &required) == STATUS_INFO_LENGTH_MISMATCH);
    reply.bytes[0] = 0;
    answer(STATUS_SUCCESS, 2);
    assert(ext4win_mount_query_device_name(&owner, &disk, &name.wire, 4, &required) == STATUS_INFO_LENGTH_MISMATCH);
    name.wire.NameLength = (USHORT)device_bytes;
}

static void point_count_survives_overflow_but_not_a_short_header(void)
{
    const ULONG header[2] = {198, 3};
    ULONG count;
    RtlCopyMemory(reply.bytes, header, sizeof(header));
    answer(STATUS_BUFFER_OVERFLOW, 8);
    assert(ext4win_mount_query_points(&owner, &manager, &name.wire, &count) == STATUS_SUCCESS && count == 3);
    answer(STATUS_SUCCESS, 4);
    assert(ext4win_mount_query_points(&owner, &manager, &name.wire, &count) == STATUS_INFO_LENGTH_MISMATCH);
    answer(STATUS_INVALID_PARAMETER, 0);
    assert(ext4win_mount_query_points(&owner, &manager, &name.wire, &count) == STATUS_INVALID_PARAMETER && !count);
    fail_allocation = TRUE;
    answer(STATUS_SUCCESS, 8);
    assert(ext4win_mount_query_points(&owner, &manager, &name.wire, &count) == STATUS_INSUFFICIENT_RESOURCES);
    assert(!requests);
    fail_allocation = FALSE;
}

/* Values outside the WDK enumeration and letter range prove that C does not interpret them. */
static void replies_are_reported_without_interpretation(void)
{
    const ULONG state = 7;
    ULONG observed;
    BOOLEAN assigned;
    UCHAR letter;
    RtlCopyMemory(reply.bytes, &state, sizeof(state));
    answer(STATUS_SUCCESS, 4);
    assert(ext4win_mount_query_auto_mount(&owner, &manager, &observed) == STATUS_SUCCESS && observed == 7);
    answer(STATUS_SUCCESS, 2);
    assert(ext4win_mount_query_auto_mount(&owner, &manager, &observed) == STATUS_INFO_LENGTH_MISMATCH);
    answer(STATUS_IO_TIMEOUT, 0);
    assert(ext4win_mount_query_auto_mount(&owner, &manager, &observed) == STATUS_IO_TIMEOUT);

    reply.bytes[0] = 1;
    reply.bytes[1] = '!';
    answer(STATUS_SUCCESS, 2);
    assert(ext4win_mount_next_drive_letter(&owner, &manager, &name.wire, &assigned, &letter) == STATUS_SUCCESS);
    assert(assigned == 1 && letter == '!');
    answer(STATUS_SUCCESS, 1);
    assert(ext4win_mount_next_drive_letter(&owner, &manager, &name.wire, &assigned, &letter) == STATUS_INFO_LENGTH_MISMATCH);
    answer(STATUS_IO_TIMEOUT, 0);
    assert(ext4win_mount_next_drive_letter(&owner, &manager, &name.wire, &assigned, &letter) == STATUS_IO_TIMEOUT);
}

static void recorded(NTSTATUS open, NTSTATUS lookup, NTSTATUS expected, BOOLEAN present)
{
    BOOLEAN observed = !present;
    expected_letter = L'Q';
    open_status = open;
    lookup_status = lookup;
    assert(ext4win_mount_letter_recorded('Q', &observed) == expected && observed == present && !keys);
}

static void created(NTSTATUS status)
{
    answer(status, 0);
    assert(ext4win_mount_create_drive_link(&owner, &manager, &name.wire, 'E') == status && requests == 1);
}

int main(void)
{
    manager_is_opened_for_namespace_mutation();
    device_name_reports_its_whole_size();
    point_count_survives_overflow_but_not_a_short_header();
    replies_are_reported_without_interpretation();
    recorded(STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS, TRUE);
    recorded(STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW, STATUS_SUCCESS, TRUE);
    recorded(STATUS_SUCCESS, STATUS_BUFFER_TOO_SMALL, STATUS_SUCCESS, TRUE);
    recorded(STATUS_SUCCESS, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, FALSE);
    recorded(STATUS_SUCCESS, STATUS_ACCESS_DENIED, STATUS_ACCESS_DENIED, FALSE);
    recorded(STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, STATUS_OBJECT_NAME_NOT_FOUND, FALSE);
    created(STATUS_SUCCESS);
    created(STATUS_OBJECT_NAME_COLLISION);
    created(STATUS_IO_TIMEOUT);
    assert(!allocations && !keys);
    return 0;
}
