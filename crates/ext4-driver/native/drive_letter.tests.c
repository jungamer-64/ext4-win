/* Execute the WDK boundary with independent wire replies. No real volume,
 * Mount Manager database, or system drive letter is touched. */
#include <stddef.h>
#define assert(x) do { if (!(x)) { __builtin_trap(); } } while (0)
#define _IRQL_requires_(irql)
#define _In_
#define NTAPI
#define NT_SUCCESS(s) ((s) >= 0)
#define STATUS_SUCCESS 0
#define STATUS_TIMEOUT 0x102
#define STATUS_BUFFER_OVERFLOW (-1)
#define STATUS_INVALID_PARAMETER (-2)
#define STATUS_OBJECT_NAME_NOT_FOUND (-3)
#define STATUS_INFO_LENGTH_MISMATCH (-4)
#define STATUS_INSUFFICIENT_RESOURCES (-5)
#define STATUS_DEVICE_NOT_READY (-6)
#define STATUS_CANCELLED (-7)
#define STATUS_OBJECT_NAME_COLLISION (-8)
#define STATUS_BUFFER_TOO_SMALL (-9)
#define STATUS_TOO_MANY_NAMES (-10)
#define STATUS_DEVICE_DATA_ERROR (-11)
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
#define Executive 0
#define KernelMode 0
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
typedef unsigned char *PUCHAR;
typedef int *PDEVICE_OBJECT, *PFILE_OBJECT, *HANDLE;
typedef struct { long long QuadPart; } LARGE_INTEGER;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING;
typedef struct { int Stopping; } EXT4WIN_DISCOVERY_CHANNEL;
typedef struct { USHORT NameLength; WCHAR Name[1]; } MOUNTDEV_NAME, *PMOUNTDEV_NAME;
typedef struct { USHORT DeviceNameLength; WCHAR DeviceName[1]; } MOUNTMGR_DRIVE_LETTER_TARGET;
typedef struct { unsigned char DriveLetterWasAssigned, CurrentDriveLetter; } MOUNTMGR_DRIVE_LETTER_INFORMATION;
typedef struct { ULONG links[4], DeviceNameOffset; USHORT DeviceNameLength, reserved; } MOUNTMGR_MOUNT_POINT, *PMOUNTMGR_MOUNT_POINT;
typedef struct { ULONG Size, NumberOfMountPoints; MOUNTMGR_MOUNT_POINT MountPoints[1]; } MOUNTMGR_MOUNT_POINTS;
typedef struct { USHORT SymbolicLinkNameOffset, SymbolicLinkNameLength, DeviceNameOffset, DeviceNameLength; } MOUNTMGR_CREATE_POINT_INPUT, *PMOUNTMGR_CREATE_POINT_INPUT;
typedef struct { enum { Disabled, Enabled } CurrentState; } MOUNTMGR_QUERY_AUTO_MOUNT;
typedef int KEY_VALUE_BASIC_INFORMATION;
typedef UNICODE_STRING *OBJECT_ATTRIBUTES;
#define InitializeObjectAttributes(out,name,flags,parent,security) (*(out)=(name))

static EXT4WIN_DISCOVERY_CHANNEL owner;
static int disk, manager, key, file;
static unsigned handles, allocations, waits, next_calls, creates;
static ULONG_PTR pool[2][128];
static const WCHAR device[] = L"\\Device\\HarddiskVolume2";
static const ULONG device_bytes = sizeof(device) - 2;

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
    assert(allocations < 2 && size <= sizeof(pool[0]));
    void *ptr = pool[allocations++];
    for (ULONG i = 0; i < size; ++i) { ((PUCHAR)ptr)[i] = 0; }
    return ptr;
}
static void ExFreePoolWithTag(void *ptr, ULONG tag)
{
    assert(tag == EXT4WIN_DISCOVERY_POOL_TAG && allocations && ptr == pool[--allocations]);
}
static NTSTATUS IoGetDeviceObjectPointer(UNICODE_STRING *name, ULONG access, PFILE_OBJECT *f, PDEVICE_OBJECT *m)
{
    assert(name->Length == sizeof(MOUNTMGR_DEVICE_NAME) - 2 && access == 3);
    equal(name->Buffer, MOUNTMGR_DEVICE_NAME, name->Length);
    *f = &file;
    *m = &manager;
    ++handles;
    return STATUS_SUCCESS;
}
static void ObDereferenceObject(PFILE_OBJECT f) { assert(f == &file && handles == 1); --handles; }
static NTSTATUS ZwOpenKey(HANDLE *h, ULONG rights, OBJECT_ATTRIBUTES *attributes)
{
    assert(rights == KEY_QUERY_VALUE && handles == 1);
    equal((*attributes)->Buffer, L"\\Registry\\Machine\\SYSTEM\\MountedDevices", (*attributes)->Length);
    ++handles;
    *h = &key;
    return STATUS_SUCCESS;
}
static void ZwClose(HANDLE h) { assert(h == &key && handles == 2); --handles; }

enum scenario {
    EXISTING, ASSIGNED, NO_LETTER, ALL_RESERVED, AUTO_DISABLED, STOPPING,
    NOT_REGISTERED, BAD_NAME, SHORT_REGISTRATION, SHORT_LETTER, INVALID_LETTER,
    NEXT_TIMEOUT, CREATE_TIMEOUT, LOOKUP_FAILURE
};
static enum scenario scenario;

static NTSTATUS ZwQueryValueKey(HANDLE h, UNICODE_STRING *path, int kind,
    void *buffer, ULONG length, ULONG *required)
{
    assert(h == &key && kind == KeyValueBasicInformation && buffer && length && required);
    assert(path->Length == 28 && path->Buffer[13] == L':');
    equal(path->Buffer, L"\\DosDevices\\", 24);
    if (scenario == LOOKUP_FAILURE) { return STATUS_ACCESS_DENIED; }
    /* C is active and D belongs to a disconnected volume. */
    if (scenario == ALL_RESERVED || path->Buffer[12] <= L'D') { return STATUS_BUFFER_OVERFLOW; }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS KeWaitForSingleObject(int *event, int reason, int mode, int alertable, LARGE_INTEGER *limit)
{
    assert(event == &owner.Stopping && !reason && !mode && !alertable && limit->QuadPart < 0);
    assert(++waits < 100);
    return scenario == STOPPING ? STATUS_SUCCESS : STATUS_TIMEOUT;
}

static NTSTATUS ext4win_discovery_ioctl(EXT4WIN_DISCOVERY_CHANNEL *channel,
    PDEVICE_OBJECT target, ULONG code, const void *input, ULONG in_size,
    void *output, ULONG out_size, ULONG_PTR *transferred)
{
    const unsigned char *bytes = input;
    *transferred = 0;
    assert(channel == &owner);
    if (code == IOCTL_MOUNTDEV_QUERY_DEVICE_NAME) {
        assert(target == &disk && !input && !in_size && out_size >= 2);
        *(USHORT *)output = (USHORT)(device_bytes + (scenario == BAD_NAME));
        *transferred = 2;
        if (out_size < device_bytes + 2) { return STATUS_BUFFER_OVERFLOW; }
        RtlCopyMemory((PUCHAR)output + 2, device, device_bytes);
        *transferred += device_bytes;
        return STATUS_SUCCESS;
    }
    assert(target == &manager && handles);
    if (code == IOCTL_MOUNTMGR_QUERY_POINTS) {
        assert(in_size == 24 + device_bytes && out_size >= 8);
        for (ULONG i = 0; i < 16; ++i) { assert(!bytes[i]); }
        assert(bytes[16] == 24 && bytes[20] == device_bytes);
        equal(bytes + 24, device, device_bytes);
        if (scenario == NOT_REGISTERED) { return STATUS_INVALID_PARAMETER; }
        if (!waits) { return STATUS_OBJECT_NAME_NOT_FOUND; }
        ((ULONG *)output)[0] = 198;
        ((ULONG *)output)[1] = 1;
        *transferred = scenario == SHORT_REGISTRATION ? 4 : 8;
        return STATUS_BUFFER_OVERFLOW;
    }
    if (code == IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT) {
        assert(!in_size && out_size == 4);
        *(ULONG *)output = scenario == AUTO_DISABLED ? 0 : 1;
        *transferred = 4;
        return STATUS_SUCCESS;
    }
    if (code == IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER) {
        assert(++next_calls == 1 && in_size == device_bytes + 2 && out_size == 2);
        assert(bytes[0] == device_bytes && !bytes[1]);
        equal(bytes + 2, device, device_bytes);
        if (scenario == NEXT_TIMEOUT) { return STATUS_IO_TIMEOUT; }
        ((PUCHAR)output)[0] = scenario == ASSIGNED || scenario == INVALID_LETTER;
        ((PUCHAR)output)[1] = scenario == EXISTING ? 'X' : scenario == ASSIGNED ? 'H' : 0;
        *transferred = scenario == SHORT_LETTER ? 1 : 2;
        return STATUS_SUCCESS;
    }
    assert(code == IOCTL_MOUNTMGR_CREATE_POINT && handles == 2 && !output && !out_size);
    assert(in_size == 36 + device_bytes && bytes[0] == 8 && bytes[2] == 28);
    assert(bytes[4] == 36 && bytes[6] == device_bytes);
    equal(bytes + 36, device, device_bytes);
    ++creates;
    if (creates == 1) {
        equal(bytes + 8, L"\\DosDevices\\E:", 28);
        if (scenario == CREATE_TIMEOUT) { return STATUS_IO_TIMEOUT; }
        return STATUS_OBJECT_NAME_COLLISION;
    }
    equal(bytes + 8, L"\\DosDevices\\F:", 28);
    return STATUS_SUCCESS;
}

#include "drive_letter.h"

static void check(enum scenario which, NTSTATUS expected, unsigned requests, unsigned explicit_creates)
{
    scenario = which;
    waits = next_calls = creates = 0;
    assert(ext4win_assign_drive_letter(&owner, &disk) == expected);
    assert(next_calls == requests && creates == explicit_creates);
    assert(!handles && !allocations);
}

int main(void)
{
    check(EXISTING, STATUS_SUCCESS, 1, 0);
    check(ASSIGNED, STATUS_SUCCESS, 1, 0);
    check(NO_LETTER, STATUS_SUCCESS, 1, 2);
    check(ALL_RESERVED, STATUS_TOO_MANY_NAMES, 1, 0);
    check(AUTO_DISABLED, STATUS_SUCCESS, 0, 0);
    check(STOPPING, STATUS_CANCELLED, 0, 0);
    check(NOT_REGISTERED, STATUS_DEVICE_NOT_READY, 0, 0);
    check(BAD_NAME, STATUS_INFO_LENGTH_MISMATCH, 0, 0);
    check(SHORT_REGISTRATION, STATUS_INFO_LENGTH_MISMATCH, 0, 0);
    check(SHORT_LETTER, STATUS_INFO_LENGTH_MISMATCH, 1, 0);
    check(INVALID_LETTER, STATUS_DEVICE_DATA_ERROR, 1, 0);
    check(NEXT_TIMEOUT, STATUS_IO_TIMEOUT, 1, 0);
    check(CREATE_TIMEOUT, STATUS_IO_TIMEOUT, 1, 1);
    check(LOOKUP_FAILURE, STATUS_ACCESS_DENIED, 1, 0);
    return 0;
}
