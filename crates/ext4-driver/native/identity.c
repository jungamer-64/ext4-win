#include <ntifs.h>

#include "requestor_subject.h"

/* Copies the complete effective user SID of the thread that issued this IRP. Success always
 * writes a SID; Rust decides which requestors are confined to one. */
NTSTATUS NTAPI
ext4win_requestor_user_sid(PIRP irp, PUCHAR sid, PULONG length)
{
    SECURITY_SUBJECT_CONTEXT subject;
    PTOKEN_USER user = NULL;
    NTSTATUS status;
    *length = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    status = ext4win_capture_irp_subject(irp, &subject);
    if (!NT_SUCCESS(status)) { return status; }
    SeLockSubjectContext(&subject);
    status = SeQueryInformationToken(SeQuerySubjectContextToken(&subject),
        TokenUser, (PVOID *)&user);
    if (NT_SUCCESS(status)) {
        if (!RtlValidSid(user->User.Sid) || RtlLengthSid(user->User.Sid) > 68) {
            status = STATUS_INVALID_SID;
        } else {
            *length = RtlLengthSid(user->User.Sid);
            RtlCopyMemory(sid, user->User.Sid, *length);
        }
        ExFreePool(user);
    }
    SeUnlockSubjectContext(&subject);
    SeReleaseSubjectContext(&subject);
    return status;
}

/* TOKEN_GROUPS attribute values, which only the user-mode winnt.h declares. */
#define EXT4WIN_GROUP_ENABLED 0x00000004UL
#define EXT4WIN_GROUP_DENY_ONLY 0x00000010UL

/* Reports membership only. A group that can solely deny access grants no quota visibility. */
NTSTATUS NTAPI
ext4win_requestor_holds_group(PIRP irp, const UCHAR *sid, PBOOLEAN held)
{
    SECURITY_SUBJECT_CONTEXT subject;
    PTOKEN_GROUPS groups = NULL;
    NTSTATUS status;
    ULONG index;
    *held = FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { return STATUS_INVALID_DEVICE_STATE; }
    status = ext4win_capture_irp_subject(irp, &subject);
    if (!NT_SUCCESS(status)) { return status; }
    SeLockSubjectContext(&subject);
    status = SeQueryInformationToken(SeQuerySubjectContextToken(&subject),
        TokenGroups, (PVOID *)&groups);
    if (NT_SUCCESS(status)) {
        for (index = 0; index < groups->GroupCount; index++) {
            if ((groups->Groups[index].Attributes & EXT4WIN_GROUP_ENABLED) != 0 &&
                (groups->Groups[index].Attributes & EXT4WIN_GROUP_DENY_ONLY) == 0 &&
                RtlEqualSid(groups->Groups[index].Sid, (PSID)sid)) {
                *held = TRUE;
                break;
            }
        }
        ExFreePool(groups);
    }
    SeUnlockSubjectContext(&subject);
    SeReleaseSubjectContext(&subject);
    return status;
}

/* Token information is owned here; only complete copied SIDs cross into Rust. */
NTSTATUS
ext4win_creator_sids(
    _Inout_ PSECURITY_SUBJECT_CONTEXT subject,
    _Out_writes_bytes_(68) PUCHAR user_sid,
    _Out_ PULONG user_length,
    _Out_writes_bytes_(68) PUCHAR group_sid,
    _Out_ PULONG group_length)
{
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    PTOKEN_PRIMARY_GROUP group = NULL;
    NTSTATUS status;
    ULONG user_size;
    ULONG group_size;

    PAGED_CODE();
    *user_length = 0;
    *group_length = 0;
    SeLockSubjectContext(subject);
    token = SeQuerySubjectContextToken(subject);
    status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
    if (NT_SUCCESS(status)) {
        status = SeQueryInformationToken(token, TokenPrimaryGroup, (PVOID *)&group);
    }
    if (NT_SUCCESS(status)) {
        if (!RtlValidSid(user->User.Sid) || !RtlValidSid(group->PrimaryGroup)) {
            status = STATUS_INVALID_SID;
        } else {
            user_size = RtlLengthSid(user->User.Sid);
            group_size = RtlLengthSid(group->PrimaryGroup);
            if ((user_size > 68) || (group_size > 68)) {
                status = STATUS_INVALID_SID;
            } else {
                RtlCopyMemory(user_sid, user->User.Sid, user_size);
                RtlCopyMemory(group_sid, group->PrimaryGroup, group_size);
                *user_length = user_size;
                *group_length = group_size;
            }
        }
    }
    if (group != NULL) { ExFreePool(group); }
    if (user != NULL) { ExFreePool(user); }
    SeUnlockSubjectContext(subject);
    return status;
}
