//! Metadata observations and prepared FsRtl events for one restart-local mutation.

use super::*;
use crate::{
    irp::SetFileOperation, memory::DriverVec, metadata::WindowsNodeMetadata, state::DirectoryChange,
};
use ext4_core::{CommittedReadPass, NodeId};

/// Prepares names and filters before acceptance; no observer sees a rejected or suspended attempt.
/// # Errors
/// Returns metadata, ancestry, storage or allocation failures while the mutation is reversible.
pub(super) fn prepare(
    request: &PreparedMutationRequest,
    existing: Option<&crate::request::create::PendingExistingCreateOpen>,
    owned: &mut OwnedIrp,
    mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
    operations: &crate::state::MountedVolumeAccess<'_>,
) -> DriverResult<DriverVec<DirectoryChange>> {
    let mut compare_xattrs = false;
    let node = match request {
        PreparedMutationRequest::Create { .. } => {
            existing.and_then(|open| open.reset_target().map(|(node, _)| node))
        }
        PreparedMutationRequest::DataWrite {
            authority: crate::request::file_info::RegularFileDataAuthority::Paging(lease),
            ..
        } => Some(owned.request().with_active(|active| {
            Ok::<_, DriverError>(NodeId::File(
                lease.file(active.current_stack()?.file_object()?)?,
            ))
        })?),
        PreparedMutationRequest::DataWrite { .. }
        | PreparedMutationRequest::SetInformation(_)
        | PreparedMutationRequest::SetEa
        | PreparedMutationRequest::SetUserXattr
        | PreparedMutationRequest::SetProject
        | PreparedMutationRequest::Security { .. }
        | PreparedMutationRequest::Frozen { .. }
        | PreparedMutationRequest::SetReparsePoint
        | PreparedMutationRequest::DeleteReparsePoint => {
            Some(owned.request().with_active(|active| {
                let stack = active.current_stack()?;
                let node = crate::state::OpenedObject::decode(stack.file_object()?)?.node();
                compare_xattrs = compares_xattrs(request, || Ok(stack.set_file()?.operation()));
                Ok::<_, DriverError>(node)
            })?)
        }
        PreparedMutationRequest::DirectoryCasefold { directory, .. } => {
            Some(NodeId::Directory(*directory))
        }
        _ => None,
    };
    let mut changes = DriverVec::new();
    let Some(node) = node else {
        return Ok(changes);
    };
    let before_inode = mutation.load_node_metadata(node)?;
    let (mut filter, xattrs_changed) = {
        let before_xattrs = mutation.read_xattrs(node)?;
        let before = WindowsNodeMetadata::from_ext4(
            before_inode,
            &before_xattrs,
            operations.attribute_source(),
        )?;
        // The projection owns no xattrs. Release them before reading the staged set unless
        // this request uses the full comparison to select an additional notification.
        let before_xattrs = compare_xattrs.then_some(before_xattrs);
        let after_inode = mutation.staged_node_metadata(node)?;
        let after_xattrs = mutation.staged_xattrs(node)?;
        let after = WindowsNodeMetadata::from_ext4(
            after_inode,
            &after_xattrs,
            operations.attribute_source(),
        )?;
        (
            metadata_filter(before, after),
            before_xattrs
                .as_ref()
                .is_some_and(|before| before != &after_xattrs),
        )
    };
    if xattrs_changed {
        if let PreparedMutationRequest::SetInformation(access) = request {
            let selected = owned.request().with_active(|active| {
                let stack = active.current_stack()?;
                match stack.set_file()?.operation() {
                    SetFileOperation::ShortName => {
                        let opened = crate::state::OpenedObject::decode(stack.file_object()?)?;
                        opened.location().try_to_owned_location().map(Some)
                    }
                    SetFileOperation::KnownFolder => {
                        filter |= wdk_sys::FILE_NOTIFY_CHANGE_ATTRIBUTES;
                        Ok(None)
                    }
                    _ => Ok(None),
                }
            })?;
            if let Some(crate::state::OpenedLocation::DirectoryEntry { parent, name }) = selected {
                changes
                    .try_push_owned(DirectoryChange::modified(
                        mutation,
                        access.authority(),
                        parent,
                        &name,
                        wdk_sys::FILE_NOTIFY_CHANGE_ATTRIBUTES,
                    )?)
                    .map_err(|error| error.into_parts().0)?;
                return Ok(changes);
            }
        }
        if matches!(
            request,
            PreparedMutationRequest::SetEa | PreparedMutationRequest::SetUserXattr
        ) {
            filter |= wdk_sys::FILE_NOTIFY_CHANGE_EA;
        }
        if matches!(request, PreparedMutationRequest::Security { .. }) {
            filter |= wdk_sys::FILE_NOTIFY_CHANGE_SECURITY;
        }
    }
    if filter == 0 {
        return Ok(changes);
    }
    let captured;
    let authority = match request {
        PreparedMutationRequest::Create { access, .. }
        | PreparedMutationRequest::Security { access, .. }
        | PreparedMutationRequest::SetInformation(access) => access.authority(),
        _ => {
            captured = operations.access_snapshot()?;
            captured.authority()
        }
    };
    match node {
        NodeId::Directory(directory) if directory != ext4_core::DirectoryNodeId::ROOT => {
            changes
                .try_push_owned(DirectoryChange::modified_directory(
                    mutation, authority, directory, filter,
                )?)
                .map_err(|error| error.into_parts().0)?;
        }
        NodeId::Directory(_) => {}
        NodeId::File(_) | NodeId::Symlink(_) => {
            if before_inode.links_count().on_disk_count() == 0 {
                return Ok(changes);
            }
            // A namespace-wide link search would stall every edit of a multiply linked file.
            // Only names retained by unclosed handles are reported.
            let snapshot;
            let selected = if matches!(request, PreparedMutationRequest::Create { .. }) {
                // A reset already owns its validated location. Only a CCB view needs an
                // owned snapshot before leaving the active IRP borrow.
                existing
                    .and_then(|open| open.reset_target())
                    .map(|(_, location)| location)
            } else {
                snapshot = owned.request().with_active(|active| {
                    let file = active.current_stack()?.file_object()?;
                    if file.handle_context().is_null() {
                        return Ok::<_, DriverError>(None);
                    }
                    let opened = crate::state::OpenedObject::decode(file)?;
                    opened.location().try_to_owned_location().map(Some)
                })?;
                snapshot.as_ref()
            };
            let retained = operations.retained_link_names(node)?;
            let others = retained.iter().filter(|name| Some(*name) != selected);
            for location in selected.into_iter().chain(others) {
                let crate::state::OpenedLocation::DirectoryEntry { parent, name } = location else {
                    continue;
                };
                if !matches!(mutation.lookup_child(*parent, name)?, ext4_core::ChildLookup::Found(child) if *child.node() == node)
                {
                    continue;
                }
                changes
                    .try_push_owned(DirectoryChange::modified(
                        mutation, authority, *parent, name, filter,
                    )?)
                    .map_err(|error| error.into_parts().0)?;
            }
        }
    }
    Ok(changes)
}

/// Selects requests whose extra notification filter depends on exact xattr equality.
fn compares_xattrs<'owner>(
    request: &PreparedMutationRequest,
    operation: impl FnOnce() -> DriverResult<SetFileOperation<'owner>>,
) -> bool {
    match request {
        PreparedMutationRequest::SetEa
        | PreparedMutationRequest::SetUserXattr
        | PreparedMutationRequest::Security { .. } => true,
        // A failed early decode must not surface an error before the metadata reads
        // or when the xattrs are equal. Keep the original deferred check in that case.
        PreparedMutationRequest::SetInformation(_) => matches!(
            operation(),
            Ok(SetFileOperation::ShortName | SetFileOperation::KnownFolder) | Err(_)
        ),
        _ => false,
    }
}

/// Selects independent Windows notification kinds from two complete metadata observations.
fn metadata_filter(before: WindowsNodeMetadata, after: WindowsNodeMetadata) -> u32 {
    let mut filter = 0;
    if before.size() != after.size() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_SIZE;
    }
    if before.times().modified() != after.times().modified() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_LAST_WRITE;
    }
    if before.times().accessed() != after.times().accessed() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_LAST_ACCESS;
    }
    if before.times().created() != after.times().created() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_CREATION;
    }
    if before.security() != after.security() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_SECURITY;
    }
    if before.windows_file_attributes() != after.windows_file_attributes() {
        filter |= wdk_sys::FILE_NOTIFY_CHANGE_ATTRIBUTES;
    }
    filter
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "only the test mapping and its shared reference need fallible setup"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "the test asserts the xattr comparison policy and that unrelated requests skip decoding"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "a comparison-policy mismatch must fail the test independently of mapping setup errors"
)]
mod tests {
    use super::*;

    #[test]
    fn full_xattr_comparison_is_reserved_for_metadata_notifications() -> DriverResult<()> {
        use crate::irp::NamespaceParent;

        let snapshot = || -> DriverResult<_> {
            Ok(crate::access_authority::AccessSnapshot::new(
                ext4_shared::Shared::try_new(ext4_security::MappingSnapshot {
                    uuid: ext4_core::FilesystemUuid::from_bytes([7; 16]),
                    generation: 0,
                    map: ext4_security::IdentityMap::empty(),
                })?,
                ext4_shared::Shared::try_new(crate::access_authority::VolumeSecurity::new(
                    ext4_control::SecurityModel::Posix,
                ))?,
            ))
        };
        let set = PreparedMutationRequest::SetInformation(snapshot()?);
        for op in [SetFileOperation::ShortName, SetFileOperation::KnownFolder] {
            assert!(compares_xattrs(&set, || Ok(op)));
        }
        assert!(compares_xattrs(&set, || Err(DriverError::InvalidInfoClass)));
        let parent = NamespaceParent::SourceDirectory;
        for op in [
            SetFileOperation::Basic,
            SetFileOperation::Position,
            SetFileOperation::Resize,
            SetFileOperation::AdvanceValidDataLength,
            SetFileOperation::ValidDataLength,
            SetFileOperation::Allocation,
            SetFileOperation::Disposition,
            SetFileOperation::DispositionEx,
            SetFileOperation::Link(parent),
            SetFileOperation::LinkEx(parent),
            SetFileOperation::Rename(parent),
            SetFileOperation::RenameEx(parent),
            SetFileOperation::CaseSensitive,
        ] {
            assert!(!compares_xattrs(&set, || Ok(op)));
        }
        let mut decoded = false;
        let mut decode = || {
            decoded = true;
            Ok(SetFileOperation::Basic)
        };
        for request in [
            PreparedMutationRequest::SetEa,
            PreparedMutationRequest::Security {
                access: snapshot()?,
                source: crate::request::security::SecuritySource::Descriptor,
            },
        ] {
            assert!(compares_xattrs(&request, &mut decode));
        }
        for request in [
            PreparedMutationRequest::DataWrite {
                route: crate::request::file_info::WriteRoute::Staged,
                admission: crate::irp::NativeAdmissionBudget::new(),
                authority: crate::request::file_info::RegularFileDataAuthority::Handle,
                snapshot: crate::request::file_info::WriteSnapshot::new(),
            },
            PreparedMutationRequest::SetReparsePoint,
            PreparedMutationRequest::DeleteReparsePoint,
            PreparedMutationRequest::DirectoryCasefold {
                directory: ext4_core::DirectoryNodeId::ROOT,
                state: ext4_core::DirectoryCasefold::Enabled,
            },
        ] {
            assert!(!compares_xattrs(&request, &mut decode));
        }
        assert!(!decoded);
        Ok(())
    }
}
