//! The access authority selected at mount, and the Windows descriptors it resolves.
//!
//! A volume consults exactly one authority. Under the Linux model an inode's owner, mode and
//! POSIX ACL are projected through the identity mapping. Under the Windows model the stored
//! descriptor decides, and an inode without one inherits from its containing directory.

use core::sync::atomic::{AtomicU8, Ordering};

use ext4_control::SecurityModel;
use ext4_core::{
    AttributeSpace, ChildLookup, CommittedReadPass, DirectoryNodeId, Ext4Name, NodeId,
    NodeObservation, XattrName, XattrNamespace, XattrSet, XattrValue,
};
use ext4_security::{IdentityMap, NtDescriptor, VolumeTemplate};
use ext4_shared::Shared;

use crate::irp::VolumeManagement;
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory::{DriverVec, ShortLock};
use crate::metadata::AttributeSource;
use crate::request::security::SetSecurityOutcome;
use crate::security_descriptor::SetSecurityInput;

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
    donors: ShortLock<PolicyDonors>,
}

/// Distinct policies remembered per volume. Ordinary trees use a few dozen at most.
const DONOR_SLOTS: usize = 32;
/// Offers without a completed use before a donor is dropped. Reading an uncached donor takes a
/// few attempts, and a donor whose storage cannot be read must not keep failing other inodes.
const DONOR_OFFERS: u8 = 4;

/// Advisory relation between a policy value and an inode that held it.
#[derive(Clone, Copy, Debug)]
struct PolicyDonor {
    /// Hash of the complete persistent value. The core compares the bytes themselves.
    hash: u64,
    /// Inode that stored the value.
    node: NodeId,
    /// Offers since the last completed use.
    offers: u8,
}

/// Recent policies, the latest one first.
#[derive(Debug)]
struct PolicyDonors([Option<PolicyDonor>; DONOR_SLOTS]);

impl PolicyDonors {
    /// Offers the inode that last stored this policy.
    fn offer(&mut self, hash: u64) -> Option<NodeId> {
        let slot = self
            .0
            .iter_mut()
            .find(|slot| slot.is_some_and(|donor| donor.hash == hash))?;
        let donor = slot.as_mut()?;
        if donor.offers >= DONOR_OFFERS {
            *slot = None;
            return None;
        }
        donor.offers = donor.offers.saturating_add(1);
        Some(donor.node)
    }

    /// Remembers the latest inode with this policy and forgets the least recent other policy
    /// when the table is full.
    fn record(&mut self, hash: u64, node: NodeId) {
        let mut moved = Some(PolicyDonor {
            hash,
            node,
            offers: 0,
        });
        for slot in &mut self.0 {
            core::mem::swap(slot, &mut moved);
            if moved.is_none_or(|donor| donor.hash == hash) {
                break;
            }
        }
    }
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
            donors: ShortLock::new(PolicyDonors([None; DONOR_SLOTS])),
        }
    }

    /// Stores the complete policy of one inode, sharing storage with an inode that recently
    /// stored the same policy. `space` bounds the clusters that a policy of its own may take.
    /// # Errors
    /// Returns value, allocation or ext4 attribute staging failure.
    pub(crate) fn store(
        &self,
        descriptor: &NtDescriptor,
        mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
        node: NodeId,
        space: AttributeSpace,
    ) -> DriverResult<()> {
        let value = descriptor.to_value()?;
        // FNV-1a: collisions only cost a failed comparison.
        let hash = value.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
        let donor = self.donors.with(|donors| donors.offer(hash));
        let target = mutation.node(node)?;
        mutation.set_repeated_xattr(
            target,
            XattrName::new(XattrNamespace::Security, DESCRIPTOR_LOCAL_NAME)?,
            XattrValue::new(&value)?,
            donor,
            space,
        )?;
        // An abandoned mutation leaves a donor that the core later rejects.
        self.donors.with(|donors| donors.record(hash, node));
        Ok(())
    }

    /// Composes a captured modification with the effective policy and stores the result. The
    /// inode's own ownership and mode belong to Linux and keep their values. `parent` is the
    /// directory through which the handle reached the inode.
    /// # Errors
    /// Returns the issuing token's refusal. Rejects a partial change that would make the
    /// provisional policy of an inode without a known directory permanent. Propagates
    /// resolution, composition and attribute staging failures.
    pub(crate) fn modify(
        &self,
        mutation: &mut crate::request::DriverMutationPass<'_, '_, '_>,
        node: NodeId,
        parent: Option<DirectoryNodeId>,
        input: SetSecurityInput<'_>,
    ) -> DriverResult<SetSecurityOutcome> {
        if input.requestor < 0 {
            return Err(DriverError::SecurityCheckFailed(input.requestor));
        }
        let observed = mutation.observe_node(node)?;
        let stored = is_stored(&observed);
        // A directory knows its parent. A file opened by reference inherits from none.
        let detached = parent.is_none() && !matches!(node, NodeId::Directory(_));
        if detached && !stored && !input.selection.replaces_access_list() {
            return Err(DriverError::NotSupported);
        }
        let current = self.resolve(mutation, &observed, parent)?;
        let modified = crate::kernel::security_object::modify(
            &current,
            input.selection.information(),
            input.descriptor,
        )?;
        // An inherited policy that the request confirms must still become this inode's own.
        if stored && modified.bytes() == current.bytes() {
            return Ok(SetSecurityOutcome::Unchanged);
        }
        self.store(&modified, mutation, node, AttributeSpace::Available)?;
        Ok(SetSecurityOutcome::Staged)
    }

    /// Authority selected for this session.
    pub(crate) const fn model(&self) -> SecurityModel {
        self.model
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
            let (_, xattrs) = observed.parts();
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
            pending.try_push(DefaultedNode::new(observed))?;
            current = next;
        };
        if pending.is_empty() {
            return Ok(descriptor);
        }
        let template = self.template(read)?;
        for entry in pending.iter().rev() {
            descriptor = entry.default_policy(template, &descriptor, below_root)?;
            below_root = false;
        }
        Ok(descriptor)
    }

    /// Resolves the policies of a directory and its ancestors. `chain` starts at the deepest
    /// directory and ends below the root; the result has the opposite order. Each default derives
    /// from the policy above it, so the cost grows with the depth and not with its square.
    /// # Errors
    /// Propagates metadata, inheritance and allocation failures.
    pub(crate) fn resolve_ancestors(
        &self,
        read: &mut impl CommittedReadPass,
        chain: &[DirectoryNodeId],
    ) -> DriverResult<DriverVec<NtDescriptor>> {
        let mut resolved: DriverVec<NtDescriptor> = DriverVec::try_with_capacity(chain.len())?;
        for directory in chain.iter().rev() {
            let observed = read.observe_node(NodeId::Directory(*directory))?;
            let policy = match stored(observed.parts().1)? {
                Some(policy) => policy,
                None => {
                    let template = self.template(read)?;
                    let root;
                    let (containing, below_root) = match resolved.as_slice().last() {
                        Some(policy) => (policy, false),
                        None => {
                            let observed =
                                read.observe_node(NodeId::Directory(DirectoryNodeId::ROOT))?;
                            root = match stored(observed.parts().1)? {
                                Some(policy) => policy,
                                None => NtDescriptor::volume_root(template)?,
                            };
                            (&root, true)
                        }
                    };
                    DefaultedNode::new(&observed)
                        .default_policy(template, containing, below_root)?
                }
            };
            resolved
                .push_reserved_owned(policy)
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(resolved)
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

impl DefaultedNode {
    /// Keeps the facts that the default policy of an observed inode depends on.
    fn new(observed: &NodeObservation) -> Self {
        let (inode, _) = observed.parts();
        let directory = matches!(inode.node(), NodeId::Directory(_));
        let required = if directory {
            OTHERS_READ_SEARCH
        } else {
            OTHERS_READ
        };
        Self {
            node: inode.node(),
            directory,
            open_to_others: inode.security().permissions().as_u16() & required == required,
        }
    }

    /// Derives the policy from the containing directory's. `below_root` marks an entry of the
    /// volume root.
    /// # Errors
    /// Propagates inheritance and allocation failures.
    fn default_policy(
        self,
        template: VolumeTemplate,
        containing: &NtDescriptor,
        below_root: bool,
    ) -> DriverResult<NtDescriptor> {
        let policy = if template == VolumeTemplate::LinuxSystem && below_root {
            NtDescriptor::system_entry()?
        } else {
            crate::kernel::security_object::inherit(containing, self.directory)?
        };
        if template == VolumeTemplate::LinuxSystem && !self.open_to_others {
            return Ok(policy.withhold_general_access()?);
        }
        Ok(policy)
    }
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

    /// Admits a change of numeric ownership whose handle already holds `WRITE_OWNER`.
    ///
    /// Windows descriptors give every creator that right on its own file. Numeric ownership
    /// decides Linux access and quota charges, which the right cannot cover.
    /// # Errors
    /// Denies a requestor without the volume-management privilege under the Windows model.
    pub(crate) fn require_numeric_ownership(
        self,
        management: VolumeManagement,
    ) -> DriverResult<()> {
        match (self, management) {
            (Self::Posix(_), _) | (Self::Nt(_), VolumeManagement::Held) => Ok(()),
            (Self::Nt(_), VolumeManagement::Absent) => Err(DriverError::AccessDenied),
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use super::*;

    #[test]
    fn numeric_ownership_needs_management_only_where_windows_grants_write_owner() {
        let map = IdentityMap::empty();
        let volume = VolumeSecurity::new(SecurityModel::Nt);
        for (authority, management, expected) in [
            (
                AccessAuthority::Posix(&map),
                VolumeManagement::Absent,
                Ok(()),
            ),
            (AccessAuthority::Nt(&volume), VolumeManagement::Held, Ok(())),
            (
                AccessAuthority::Nt(&volume),
                VolumeManagement::Absent,
                Err(DriverError::AccessDenied),
            ),
        ] {
            assert_eq!(authority.require_numeric_ownership(management), expected);
        }
    }

    #[test]
    fn donors_survive_equal_remainders_and_leave_after_unanswered_offers() {
        let node = NodeId::Directory(DirectoryNodeId::ROOT);
        let mut donors = PolicyDonors([None; DONOR_SLOTS]);
        assert_eq!(donors.offer(1), None);
        // Hashes that differ only above the table size keep separate entries.
        let hashes = || (0..32_u64).map(|index| index << 32);
        for hash in hashes() {
            donors.record(hash, node);
        }
        assert!(hashes().all(|hash| donors.offer(hash) == Some(node)));
        // A completed use refreshes the entry, so the next new policy replaces the oldest other.
        donors.record(0, node);
        donors.record(7, node);
        assert_eq!(donors.offer(0), Some(node));
        assert_eq!(donors.offer(1 << 32), None);
        assert_eq!(donors.offer(2 << 32), Some(node));

        donors.record(7, node);
        for _ in 0..DONOR_OFFERS {
            assert_eq!(donors.offer(7), Some(node));
        }
        assert_eq!(donors.offer(7), None);
        donors.record(7, node);
        assert_eq!(donors.offer(7), Some(node));
    }
}
