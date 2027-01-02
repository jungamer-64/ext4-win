//! Attribute queries that resolve and authorize a create name without opening a handle.

use ext4_core::EpochReadPass;

use super::{
    CreateAccess,
    existing::{ExistingLeafKind, validate_existing_leaf_options},
    resolve_target,
    target::{CreateTarget, CreateTargetLookup},
};
use crate::{
    irp::{IrpCompletion, PendingIrpLease},
    kernel::status::{DriverError, DriverResult},
    state::{MountedVolumeAccess, NodeStreamMetadata, UninitializedFileObject},
};

/// Answers with the attributes and sizes that an open of the same create stack would report.
///
/// No FILE_OBJECT context, share claim, or oplock state changes. The issuer keeps the original
/// create, so any failure other than a missing name can be repeated there as an ordinary open.
/// # Errors
///
/// Rejects a create that asks for more than attributes, a direct volume open, and a name that
/// ends at a reparse redirection or special file. Propagates lookup, access and read failures.
pub(crate) fn query_open(
    mut request: PendingIrpLease<'_>,
    operations: &MountedVolumeAccess<'_>,
    read: &mut EpochReadPass<'_, '_, '_>,
    authority: crate::access_authority::AccessAuthority<'_>,
) -> DriverResult<IrpCompletion> {
    let (parameters, target) = request.with_active(|active| {
        let current = active.current_stack()?;
        let parameters = current.create()?.parameters();
        parameters.validate_supported_flags()?;
        parameters.require_attribute_query()?;
        let target = CreateTarget::decode(
            &UninitializedFileObject::decode(current.file_object()?)?,
            operations.file_object_owner(),
            parameters.name_interpretation(),
            parameters.disposition(),
            parameters.target_selection(),
        )?;
        Ok::<_, DriverError>((parameters, target))
    })?;
    let CreateTarget::Namespace(target) = target else {
        return Err(DriverError::NotSupported);
    };
    operations.authorize_create()?;
    let mut access = CreateAccess {
        authority,
        request,
        parameters,
    };
    let CreateTargetLookup::Existing(target, _) =
        resolve_target(target, &mut access, operations, read)?
    else {
        return Err(DriverError::NotSupported);
    };
    let (_granted, metadata) = access.authorize_existing(
        target.node,
        &target.location,
        operations.open_descriptors(),
        read,
    )?;
    validate_existing_leaf_options(
        ExistingLeafKind::of(target.node),
        parameters.target_requirement(),
        parameters.disposition(),
    )?;
    let sizes = match operations.resident_stream_sizes(target.node)? {
        Some(sizes) => sizes,
        None => NodeStreamMetadata::try_from_snapshot(
            metadata,
            operations.volume_geometry().cluster_size(),
        )?
        .sizes(),
    };
    access
        .request
        .open_query_output()?
        .publish(|output| crate::request::file_info::pack_open_query(output, metadata, sizes))
}
