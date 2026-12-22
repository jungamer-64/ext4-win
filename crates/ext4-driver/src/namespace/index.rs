//! Mount-local name projections for sibling comparison and directory ancestry.
use super::{Addition, DirectoryParent, NameKey, WindowsName};
use crate::{kernel::name_expression::upcase, memory::DriverVec, short_name::ShortName};
use core::cell::{RefCell, RefMut};
use ext4_core::{CommittedReadPass, DirectoryNodeId, EpochReadPass, Ext4Name, NodeId};

/// Independent buckets avoid evicting every hot parent on a single directory miss.
const BUCKETS: usize = 8;
/// Includes the owner and the transient replacement table during synchronous growth.
const BUDGET: usize = 4 * 1024 * 1024;

/// A stored alias alone cannot shadow itself during enumeration.
#[derive(Debug, Clone, Copy)]
struct Member {
    /// Exact DOS component or conservative filter key.
    key: NameKey,
    /// At least one visible long spelling maps to this key.
    literal: bool,
}

/// One complete parent, or an unpublished walk owned by a single reactor pass.
#[derive(Debug)]
struct Table {
    /// Never reused across mounts or an unclassified namespace change.
    parent: DirectoryNodeId,
    /// Power-of-two linear probing table, with no tombstones.
    slots: DriverVec<Option<Member>>,
    /// Counts distinct keys rather than links.
    used: usize,
    /// Only additions preserve this directory's known occupied prefix.
    suffixes: crate::short_name::SuffixSearch,
}

/// Only an absent destination can use a complete table without excluding an existing link.
pub(crate) struct Siblings<'a> {
    /// The table cannot be invalidated or extended during selection.
    table: RefMut<'a, Table>,
    /// Spelling checked for absence in this table.
    name: &'a Ext4Name,
}

impl Siblings<'_> {
    /// Tests an optional tunneled alias and generated alternatives against the same projection.
    /// # Errors
    /// Returns candidate encoding failures before any namespace publication.
    pub(crate) fn select(
        mut self,
        preferred: Option<ShortName>,
    ) -> crate::kernel::status::DriverResult<Option<ShortName>> {
        let mut search = self.table.suffixes;
        let selected = search.choose(self.name, preferred, |alias| {
            self.table.contains(NameKey::Dos(alias), false)
        })?;
        self.table.suffixes = search;
        Ok(selected)
    }
}

impl NameKey {
    /// Hashes the same folded UTF-16 sequence on the query and directory sides.
    /// Only DOS-shaped components participate in positive collision decisions.
    pub(super) fn fold(units: impl Iterator<Item = u16>) -> Self {
        let mut short = [0_u16; 12];
        let mut count = 0_usize;
        let mut hash = 0xcbf29ce484222325_u64;
        for unit in units.map(upcase) {
            if let Some(slot) = short.get_mut(count) {
                *slot = unit;
            }
            count = count.saturating_add(1);
            hash = (hash ^ u64::from(unit)).wrapping_mul(0x100000001b3);
        }
        if let Some(text) = short.get(..count)
            && let Ok(alias) = ShortName::from_utf16(text)
        {
            return Self::Dos(alias);
        }
        Self::Other(hash)
    }

    /// Unprojectable names cannot be treated as a proof of absence.
    fn from_link(name: &Ext4Name) -> Option<Self> {
        let (text, _) = WindowsName::ext4_text(name).ok()?;
        Some(Self::fold(text.encode_utf16()))
    }

    /// Probes are capped even for an adversarial collision cluster.
    fn probe(self, capacity: usize) -> impl Iterator<Item = usize> {
        let hash = match self {
            Self::Other(hash) => hash,
            Self::Dos(alias) => alias.bytes().iter().fold(0xcbf29ce484222325_u64, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
            }),
        };
        let start =
            usize::try_from((hash ^ (hash >> 32)) & u64::from(u32::MAX)).unwrap_or_default();
        (0..capacity.min(128)).map(move |i| start.wrapping_add(i) & capacity.wrapping_sub(1))
    }
}

impl Table {
    /// No deletion occurs inside a table. An empty slot or exhaustion of the
    /// insertion probe sequence therefore proves absence in a complete table.
    fn contains(&self, key: NameKey, literal_only: bool) -> bool {
        for pos in key.probe(self.slots.len()) {
            let Some(Some(entry)) = self.slots.as_slice().get(pos) else {
                return false;
            };
            if entry.key == key {
                return !literal_only || entry.literal;
            }
        }
        false
    }

    /// May fail even with spare capacity. Callers discard the entire projection.
    fn insert(&mut self, item: Member) -> Option<()> {
        for pos in item.key.probe(self.slots.len()) {
            let slot = self.slots.as_mut_slice().get_mut(pos)?;
            match slot {
                Some(entry) if entry.key == item.key => {
                    entry.literal |= item.literal;
                    return Some(());
                }
                Some(_) => continue,
                None => {
                    *slot = Some(item);
                    self.used = self.used.checked_add(1)?;
                    return Some(());
                }
            }
        }
        None
    }

    /// Reserve for a long name and its optional alias before the commit boundary.
    /// Growth keeps the original intact on any allocation or rehash failure.
    fn reserve_link(&mut self, budget: usize) -> Option<()> {
        let old = self.slots.len();
        if self.used.checked_add(2)? <= old.saturating_sub(old / 4) {
            return Some(());
        }
        let next = old.checked_mul(2)?.max(32);
        let bytes = next
            .checked_add(old)?
            .checked_mul(size_of::<Option<Member>>())?;
        if bytes > budget {
            return None;
        }
        let mut table = Self {
            parent: self.parent,
            slots: DriverVec::try_repeated_copy(None, next).ok()?,
            used: 0,
            suffixes: self.suffixes,
        };
        for member in self.slots.iter().flatten() {
            table.insert(*member)?;
        }
        *self = table;
        Some(())
    }

    /// Allocation-free insert; failure consumes the completeness of this table.
    fn append(&mut self, link: Addition) -> Option<()> {
        self.insert(Member {
            key: link.name,
            literal: true,
        })?;
        if let Some(alias) = link.alias {
            self.insert(Member {
                key: NameKey::Dos(alias),
                literal: false,
            })?;
        }
        Some(())
    }
}

impl Addition {
    /// Captures a staged outcome, without granting permission to publish it.
    pub(crate) fn staged(
        parent: DirectoryNodeId,
        name: &Ext4Name,
        alias: Option<ShortName>,
    ) -> Option<Self> {
        Some(Self {
            parent,
            name: NameKey::from_link(name)?,
            alias,
        })
    }
}

/// The cache can survive a commit only with explicit knowledge of its effects.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NameChange {
    /// Neither directory entries nor link aliases can change.
    Unchanged,
    /// A single new link, including its actually stored alias.
    Insert(Addition),
    /// A removal, replacement, policy change or unclassified effect.
    Invalidate,
}

/// Limit retained UTF-16 storage per entry independently of the caller's path length.
const LINK_UNITS: usize = 256;

/// A completed observation applies to one child in this mounted namespace.
/// Files do not qualify because multiple parent links may be visible.
#[derive(Debug)]
struct ParentLink {
    /// Full identity checked even when directory numbers collide in the index.
    child: DirectoryNodeId,
    /// Result of a successful dot-dot lookup and complete parent scan.
    parent: DirectoryParent,
}

impl DirectoryParent {
    /// Detach the component so no bucket borrow spans another ancestor lookup.
    /// # Errors
    /// Propagates failure to allocate the owned UTF-16 component.
    fn try_copy(&self) -> super::DriverResult<Self> {
        Ok(Self {
            directory: self.directory,
            name: WindowsName {
                utf16: DriverVec::try_copied_from_slice(self.name.utf16())?,
            },
        })
    }
}

/// The volume actor alone builds and consumes this projection. No borrow survives a lower read.
/// Only successful complete walks install a table, and publication has exclusive access.
#[derive(Debug, Default)]
pub(crate) struct NameIndex {
    /// Interior mutation is restricted to advisory reads in one synchronous actor turn.
    buckets: RefCell<[Option<Table>; BUCKETS]>,
    /// The child and its containing directory use independent buckets.
    parents: RefCell<[Option<ParentLink>; BUCKETS]>,
}

/// Dropping a partial or suspended walk releases its scratch table without publishing.
pub(crate) struct Walk<'a> {
    /// Sole owner of one bucket until the full alias pass succeeds.
    slot: RefMut<'a, Option<Table>>,
    /// Not visible to concurrent searches.
    pending: Option<Table>,
}

impl Walk<'_> {
    /// An unrepresentable name or exhausted capacity disables publication for this walk.
    pub(crate) fn record(&mut self, name: &Ext4Name, alias: Option<ShortName>) {
        if let Some(table) = self.pending.as_mut() {
            let inserted = Addition::staged(table.parent, name, alias).and_then(|link| {
                table.reserve_link(NameIndex::bucket_budget(BUDGET))?;
                table.append(link)
            });
            if inserted.is_none() {
                self.pending = None;
            }
        }
    }

    /// Only the caller observing the directory end may install the collected set.
    pub(crate) fn finish(mut self) {
        if let Some(table) = self.pending {
            *self.slot = Some(table);
        }
    }
}

impl NameIndex {
    /// No passive or suspended operation can own a second scratch reservation.
    const fn bucket_budget(total: usize) -> usize {
        // Include one replacement while its predecessor is still reachable.
        const OVERHEAD: usize =
            size_of::<NameIndex>() + (BUCKETS + 1) * LINK_UNITS * size_of::<u16>();
        total.saturating_sub(OVERHEAD) / BUCKETS
    }

    /// Distinct parent identities sharing a bucket can only evict each other.
    fn position(parent: DirectoryNodeId) -> usize {
        usize::try_from(NodeId::Directory(parent).inode().as_u32()).unwrap_or_default() % BUCKETS
    }

    /// Resolves one ancestor for a committed file-information query. Each
    /// resumed pass starts its path from the leaf against the current index.
    /// No cached link is used to authorize a namespace mutation or traversal.
    /// # Errors
    /// Propagates failed reads, ambiguous links and component projection errors.
    pub(crate) fn query_parent(
        &self,
        read: &mut EpochReadPass<'_, '_, '_>,
        child: DirectoryNodeId,
    ) -> super::DriverResult<DirectoryParent> {
        let position = Self::position(child);
        if let Ok(parents) = self.parents.try_borrow()
            && let Some(Some(link)) = parents.get(position)
            && link.child == child
        {
            return link.parent.try_copy();
        }

        let parent = super::directory_parent(read, child)?;
        // The containing directory determines whether this name is encrypted.
        // Optional cache allocation must not reject the completed observation.
        if parent.name.utf16().len() <= LINK_UNITS
            && !read
                .load_node_metadata(NodeId::Directory(parent.directory))?
                .is_encrypted()
            && let Ok(mut parents) = self.parents.try_borrow_mut()
            && let Some(slot) = parents.get_mut(position)
            && let Ok(copy) = parent.try_copy()
        {
            *slot = Some(ParentLink {
                child,
                parent: copy,
            });
        }
        Ok(parent)
    }

    /// Reentrant or unavailable storage always selects ordinary traversal.
    fn table(&self, parent: DirectoryNodeId) -> Option<RefMut<'_, Table>> {
        RefMut::filter_map(self.buckets.try_borrow_mut().ok()?, |buckets| {
            buckets
                .get_mut(Self::position(parent))?
                .as_mut()
                .filter(|table| table.parent == parent)
        })
        .ok()
    }

    /// Starts only for a plaintext parent whose comparison policy was already observed.
    pub(crate) fn begin(&self, parent: DirectoryNodeId) -> Option<Walk<'_>> {
        let mut slot = RefMut::filter_map(self.buckets.try_borrow_mut().ok()?, |b| {
            b.get_mut(Self::position(parent))
        })
        .ok()?;
        if slot.as_ref().is_some_and(|table| table.parent == parent) {
            return None;
        }
        *slot = None;
        Some(Walk {
            slot,
            pending: Some(Table {
                parent,
                slots: DriverVec::new(),
                used: 0,
                suffixes: crate::short_name::SuffixSearch::default(),
            }),
        })
    }

    /// Called after the native ext4 lookup and directory policy check.
    pub(super) fn excludes(&self, parent: DirectoryNodeId, name: &WindowsName) -> bool {
        self.table(parent).is_some_and(|table| {
            !table.contains(NameKey::fold(name.utf16().iter().copied()), false)
        })
    }

    /// An alias not shadowed by any literal needs no sibling walk.
    pub(crate) fn unshadowed(&self, parent: DirectoryNodeId, alias: ShortName) -> bool {
        self.table(parent)
            .is_some_and(|table| !table.contains(NameKey::Dos(alias), true))
    }

    /// A possibly existing destination must be excluded by exact spelling in the normal walk.
    /// Spare slots are opportunistic; publication invalidates on any insertion failure.
    pub(crate) fn occupancy<'a>(
        &'a self,
        parent: DirectoryNodeId,
        name: &'a Ext4Name,
    ) -> Option<Siblings<'a>> {
        let mut table = self.table(parent)?;
        if table.contains(NameKey::from_link(name)?, false) {
            return None;
        }
        let _reserved = table.reserve_link(Self::bucket_budget(BUDGET));
        Some(Siblings { table, name })
    }

    /// Runs in the durable epoch swap before any other actor request can observe the result.
    pub(crate) fn publish(&mut self, change: NameChange) {
        let buckets = self.buckets.get_mut();
        match change {
            NameChange::Unchanged => {}
            NameChange::Invalidate => {
                buckets.fill_with(|| None);
                self.parents.get_mut().fill_with(|| None);
            }
            NameChange::Insert(link) => {
                if let Some(slot) = buckets.get_mut(Self::position(link.parent))
                    && let Some(table) = slot.as_mut()
                    && table.parent == link.parent
                    && table.append(link).is_none()
                {
                    *slot = None;
                }
            }
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "assertions compare the mount's absence proofs with the names actually published by the test"
)]
mod tests {
    use super::*;
    use crate::kernel::status::{DriverError, DriverResult};

    #[test]
    fn only_complete_walks_and_published_links_can_prove_absence() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            let mut index = NameIndex::default();
            let library = Ext4Name::new(b"libfoo-9ee88.rmeta")?;
            let upper = WindowsName::from_ext4(&Ext4Name::new(b"LIBFOO-9EE88.RMETA")?)?;
            let literal = Ext4Name::new(b"libfoo~1.rme")?;
            let alias = crate::namespace::literal_dos(&literal).ok_or(DriverError::InvalidName)?;
            let next = Ext4Name::new(b"libfoo-2.rmeta")?;
            let missing = WindowsName::from_ext4(&next)?;
            let mut interrupted = index
                .begin(parent)
                .ok_or(DriverError::InternalInvariantViolation)?;
            interrupted.record(&library, Some(alias));
            drop(interrupted);
            assert!(!index.excludes(parent, &missing));
            index
                .begin(parent)
                .ok_or(DriverError::InternalInvariantViolation)?
                .finish();
            assert!(index.excludes(parent, &upper));
            assert_eq!(
                index
                    .occupancy(parent, &library)
                    .ok_or(DriverError::InternalInvariantViolation)?
                    .select(None)?,
                Some(alias)
            );
            let inserted =
                Addition::staged(parent, &library, Some(alias)).ok_or(DriverError::InvalidName)?;
            index.publish(NameChange::Insert(inserted));
            index.publish(NameChange::Unchanged);
            assert!(!index.excludes(parent, &upper));
            assert!(!index.excludes(parent, &WindowsName::from_ext4(&literal)?));
            assert!(index.excludes(parent, &missing));
            assert!(index.unshadowed(parent, alias));
            let selected = index
                .occupancy(parent, &next)
                .ok_or(DriverError::InternalInvariantViolation)?
                .select(Some(alias))?
                .ok_or(DriverError::InvalidName)?;
            assert_eq!(selected.bytes(), b"LIBFOO~2.RME");
            assert!(index.occupancy(parent, &library).is_none());
            index.publish(NameChange::Insert(
                Addition::staged(parent, &literal, None).ok_or(DriverError::InvalidName)?,
            ));
            assert!(!index.unshadowed(parent, alias));
            index.publish(NameChange::Invalidate);
            assert!(!index.excludes(parent, &missing));
            assert!(index.occupancy(parent, &next).is_none());
            let mut incomplete = index
                .begin(parent)
                .ok_or(DriverError::InternalInvariantViolation)?;
            incomplete.record(&Ext4Name::new(b"bad:name")?, None);
            incomplete.finish();
            assert!(!index.excludes(parent, &missing));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn directory_growth_respects_peak_storage_and_preserves_collision_answers() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            for mib in [1_usize, 4, 8] {
                let budget = NameIndex::bucket_budget(mib.saturating_mul(1024 * 1024));
                let mut table = Table {
                    parent,
                    slots: DriverVec::new(),
                    used: 0,
                    suffixes: crate::short_name::SuffixSearch::default(),
                };
                let mut links = alloc::vec::Vec::new();
                let mut peak = 0;
                for id in 0..16_384 {
                    let name = Ext4Name::new(alloc::format!("libcargo-{id:08x}.rmeta").as_bytes())?;
                    let dos = Ext4Name::new(alloc::format!("l{id:07}.rme").as_bytes())?;
                    let alias =
                        crate::namespace::literal_dos(&dos).ok_or(DriverError::InvalidName)?;
                    let link = Addition::staged(parent, &name, Some(alias))
                        .ok_or(DriverError::InvalidName)?;
                    let old = table.slots.len();
                    if table.reserve_link(budget).is_none() {
                        break;
                    }
                    if old != table.slots.len() {
                        peak = peak.max(
                            old.saturating_add(table.slots.len())
                                .saturating_mul(size_of::<Option<Member>>()),
                        );
                    }
                    table
                        .append(link)
                        .ok_or(DriverError::InternalInvariantViolation)?;
                    links.push((link.name, alias));
                }
                assert!(links.len() >= 256);
                assert!(peak <= budget);
                assert!(table.reserve_link(budget).is_none());
                for &(name, alias) in &links {
                    assert!(table.contains(name, true));
                    assert!(table.contains(NameKey::Dos(alias), false));
                    assert!(!table.contains(NameKey::Dos(alias), true));
                }
                std::println!(
                    "{mib} MiB: {} links per bucket, {peak} bytes peak per growing bucket",
                    links.len()
                );
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }
}
