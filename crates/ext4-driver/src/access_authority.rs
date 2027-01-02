//! The access authority selected at mount, and the Windows descriptors it resolves.
//!
//! A volume consults exactly one authority. Under the Linux model an inode's owner, mode and
//! POSIX ACL are projected through the identity mapping. Under the Windows model the stored
//! descriptor decides, and an inode without one inherits from its containing directory.

use core::sync::atomic::{AtomicU8, Ordering};

use ext4_control::SecurityModel;
use ext4_core::{
    ChildLookup, CommittedReadPass, DirectoryNodeId, Ext4Name, NodeId, NodeObservation, XattrName,
    XattrNamespace, XattrSet, XattrValue,
};
use ext4_security::{IdentityMap, NtDescriptor, VolumeTemplate};
use ext4_shared::Shared;

use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::{DriverVec, ShortLock};
use crate::metadata::AttributeSource;

/// Local name below `security.`. Linux reserves changes in that namespace to administrators.
const DESCRIPTOR_LOCAL_NAME: &[u8] = b"ext4win.descriptor";
/// Rights of every other user that let an ordinary Windows user read a file or enter a directory.
const OTHERS_READ: u16 = 0o4;
/// A directory must be both listed and searched.
const OTHERS_READ_SEARCH: u16 = 0o5;

/// Mount-wide access authority and the facts it derives from the volume.
#[derive(Debug)]
pub(crate) struct VolumeSecurity {
    /// Authority copied from the mount policy.
    model: SecurityModel,
    /// Classification of the volume root, fixed by its first observation.
    template: AtomicU8,
    /// Inodes that recently stored a policy, offered to others that store the same one.
    donors: ShortLock<[Option<PolicyDonor>; DONOR_SLOTS]>,
}

/// Distinct policies remembered per volume. Ordinary trees use a few dozen at most.
const DONOR_SLOTS: usize = 32;

/// Advisory relation between a policy value and an inode that held it.
#[derive(Clone, Copy, Debug)]
struct PolicyDonor {
    /// Hash of the complete persistent value. The core compares the bytes themselves.
    hash: u64,
    /// Inode that stored the value.
    node: NodeId,
}

/// The root has not been classified yet.
const TEMPLATE_UNKNOWN: u8 = 0;
/// `VolumeTemplate::Data`.
const TEMPLATE_DATA: u8 = 1;
/// `VolumeTemplate::LinuxSystem`.
const TEMPLATE_LINUX: u8 = 2;

impl VolumeSecurity {
    /// Binds the authority selected for one mounted session.
    pub(crate) const fn new(model: SecurityModel) -> Self {
        Self {
            model,
            template: AtomicU8::new(TEMPLATE_UNKNOWN),
            donors: ShortLock::new([None; DONOR_SLOTS]),
        }
    }

    /// Stores the complete policy of one inode, sharing storage with an inode that recently
    /// stored the same policy.
    /// # Errors
    /// Returns value, allocation or ext4 attribute staging failure.
    pub(crate) fn store(
        &self,
        descriptor: &NtDescriptor,
        mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
        node: NodeId,
    ) -> DriverResult<()> {
        let value = descriptor.to_value()?;
        // FNV-1a: collisions only cost a failed comparison.
        let hash = value.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
        let slot = usize::try_from(hash % 32).unwrap_or(0);
        let donor = self.donors.with(|donors| {
            donors
                .get(slot)
                .copied()
                .flatten()
                .filter(|donor| donor.hash == hash)
        });
        let target = mutation.node(node)?;
        mutation.set_repeated_xattr(
            target,
            XattrName::new(XattrNamespace::Security, DESCRIPTOR_LOCAL_NAME)?,
            XattrValue::new(&value)?,
            donor.map(|donor| donor.node),
        )?;
        // An abandoned mutation leaves a donor that the core later rejects.
        self.donors.with(|donors| {
            if let Some(entry) = donors.get_mut(slot) {
                *entry = Some(PolicyDonor { hash, node });
            }
        });
        Ok(())
    }

    /// Mode bits describe Windows attributes only while they also decide access.
    pub(crate) const fn attribute_source(&self) -> AttributeSource {
        match self.model {
            SecurityModel::Nt => AttributeSource::Overlay,
            SecurityModel::Posix => AttributeSource::Mode,
        }
    }

    /// Classifies the volume once per session, so later namespace changes cannot move files
    /// between default policies while handles are open.
    /// # Errors
    /// Propagates directory read failure without recording a classification.
    fn template(&self, read: &mut impl CommittedReadPass) -> DriverResult<VolumeTemplate> {
        match self.template.load(Ordering::Relaxed) {
            TEMPLATE_DATA => return Ok(VolumeTemplate::Data),
            TEMPLATE_LINUX => return Ok(VolumeTemplate::LinuxSystem),
            _ => {}
        }
        let (template, recorded) = if holds_linux_accounts(read)? {
            (VolumeTemplate::LinuxSystem, TEMPLATE_LINUX)
        } else {
            (VolumeTemplate::Data, TEMPLATE_DATA)
        };
        self.template.store(recorded, Ordering::Relaxed);
        Ok(template)
    }

    /// Resolves the complete descriptor of an observed node. `parent` is the directory through which a
    /// file was reached; a directory's own parent entry takes precedence.
    /// # Errors
    /// Propagates metadata, inheritance and allocation failures. A malformed stored value
    /// restricts the node to administrators instead of failing.
    pub(crate) fn resolve(
        &self,
        read: &mut impl CommittedReadPass,
        observed: &NodeObservation,
        parent: Option<DirectoryNodeId>,
    ) -> DriverResult<NtDescriptor> {
        let mut target = Some(observed);
        let mut current = observed.parts().0.node();
        let mut containing = parent;
        let mut pending = DriverVec::new();
        let (mut descriptor, mut below_root) = loop {
            let ancestor;
            let observed = match target.take() {
                Some(observed) => observed,
                None => {
                    ancestor = read.observe_node(current)?;
                    &ancestor
                }
            };
            let (inode, xattrs) = observed.parts();
            let is_root = current == NodeId::Directory(DirectoryNodeId::ROOT);
            if let Some(stored) = stored(xattrs)? {
                break (stored, is_root);
            }
            if is_root {
                break (NtDescriptor::volume_root(self.template(read)?)?, true);
            }
            let directory = match current {
                NodeId::Directory(directory) => Some(directory),
                NodeId::File(_) | NodeId::Symlink(_) => None,
            };
            let required = if directory.is_some() {
                OTHERS_READ_SEARCH
            } else {
                OTHERS_READ
            };
            let next = match directory {
                Some(directory) => Some(crate::namespace::directory_parent_id(read, directory)?),
                None => containing.take(),
            };
            let Some(next) = next else {
                return Ok(NtDescriptor::administrators_only()?);
            };
            let next = NodeId::Directory(next);
            if pending
                .iter()
                .any(|entry: &DefaultedNode| entry.node == next)
            {
                return Err(ext4_core::Error::InvalidDirectoryEntry.into());
            }
            pending.try_push(DefaultedNode {
                node: current,
                directory: directory.is_some(),
                open_to_others: inode.security().permissions().as_u16() & required == required,
            })?;
            current = next;
        };
        if pending.is_empty() {
            return Ok(descriptor);
        }
        let template = self.template(read)?;
        for entry in pending.iter().rev() {
            descriptor = match template {
                VolumeTemplate::LinuxSystem if below_root => NtDescriptor::system_entry()?,
                VolumeTemplate::LinuxSystem | VolumeTemplate::Data => {
                    crate::kernel::security_object::inherit(&descriptor, entry.directory)?
                }
            };
            below_root = false;
            if template == VolumeTemplate::LinuxSystem && !entry.open_to_others {
                descriptor = descriptor.withhold_general_access()?;
            }
        }
        Ok(descriptor)
    }
}

/// One inode without a stored descriptor between the target and its nearest policy.
#[derive(Clone, Copy, Debug)]
struct DefaultedNode {
    /// Inode identity, which also detects a cyclic directory tree.
    node: NodeId,
    /// Directories receive container inheritance.
    directory: bool,
    /// Linux grants every user read access, or listing and search of a directory.
    open_to_others: bool,
}

/// A Linux installation keeps its account table at this fixed path.
/// # Errors
/// Propagates directory read failure.
fn holds_linux_accounts(read: &mut impl CommittedReadPass) -> DriverResult<bool> {
    let ChildLookup::Found(etc) =
        read.lookup_child(DirectoryNodeId::ROOT, &Ext4Name::new(b"etc")?)?
    else {
        return Ok(false);
    };
    let NodeId::Directory(etc) = *etc.node() else {
        return Ok(false);
    };
    Ok(!matches!(
        read.lookup_child(etc, &Ext4Name::new(b"passwd")?)?,
        ChildLookup::NotFound
    ))
}

/// Decodes the stored descriptor of one inode.
/// # Errors
/// Reports allocation failure. Every other rejected value becomes an administrators-only policy.
fn stored(xattrs: &XattrSet) -> DriverResult<Option<NtDescriptor>> {
    let Some(value) = xattrs.get_by_components(XattrNamespace::Security, DESCRIPTOR_LOCAL_NAME)
    else {
        return Ok(None);
    };
    match NtDescriptor::from_value(value.bytes()) {
        Ok(descriptor) => Ok(Some(descriptor)),
        Err(ext4_security::Error::AllocationFailed) => Err(DriverError::InsufficientResources),
        Err(_) => Ok(Some(NtDescriptor::administrators_only()?)),
    }
}

/// Whether the inode owns a policy instead of following its directory.
pub(crate) fn is_stored(observed: &NodeObservation) -> bool {
    observed
        .parts()
        .1
        .get_by_components(XattrNamespace::Security, DESCRIPTOR_LOCAL_NAME)
        .is_some()
}

/// Identity table and mount authority retained by one admitted operation.
#[derive(Debug)]
pub(crate) struct AccessSnapshot {
    /// Immutable identity table.
    identity: crate::identity::IdentitySnapshot,
    /// Mount-wide authority.
    volume: Shared<VolumeSecurity>,
}

impl AccessSnapshot {
    /// Pairs one identity capture with the mount's authority.
    pub(crate) const fn new(
        identity: crate::identity::IdentitySnapshot,
        volume: Shared<VolumeSecurity>,
    ) -> Self {
        Self { identity, volume }
    }

    /// Identity table for ownership conversion independent of access decisions.
    pub(crate) fn map(&self) -> &IdentityMap {
        &self.identity.get().map
    }

    /// Selects the sole authority for access decisions.
    pub(crate) fn authority(&self) -> AccessAuthority<'_> {
        let volume = self.volume.get();
        match volume.model {
            SecurityModel::Nt => AccessAuthority::Nt(volume),
            SecurityModel::Posix => AccessAuthority::Posix(self.map()),
        }
    }
}

/// Policy that an inode must own before its name can lead to a different directory.
///
/// An inode without a stored descriptor follows the directory through which it is reached, so a
/// move or a link elsewhere would otherwise change its access. An inode reached without a
/// directory has no policy to preserve.
/// # Errors
/// Propagates metadata, resolution and allocation failures.
pub(crate) fn detached_policy(
    read: &mut impl CommittedReadPass,
    node: NodeId,
    source: Option<DirectoryNodeId>,
    target: DirectoryNodeId,
    authority: AccessAuthority<'_>,
) -> DriverResult<Option<NtDescriptor>> {
    let (AccessAuthority::Nt(volume), Some(source)) = (authority, source) else {
        return Ok(None);
    };
    if source == target {
        return Ok(None);
    }
    let observed = read.observe_node(node)?;
    if is_stored(&observed) {
        return Ok(None);
    }
    volume.resolve(read, &observed, Some(source)).map(Some)
}

/// Operation-pinned access authority.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AccessAuthority<'a> {
    /// Project inode ownership, mode and POSIX ACL through this identity table.
    Posix(&'a IdentityMap),
    /// Resolve stored or inherited Windows descriptors.
    Nt(&'a VolumeSecurity),
}

impl AccessAuthority<'_> {
    /// Authority of the Windows read-only attribute under this access model.
    pub(crate) const fn attribute_source(self) -> AttributeSource {
        match self {
            Self::Posix(_) => AttributeSource::Mode,
            Self::Nt(volume) => volume.attribute_source(),
        }
    }
}
