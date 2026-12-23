//! Mount-local name projections for sibling comparison and directory ancestry.
use super::{DirectoryParent, Link, LinkChange, LinkEdge, NameKey, WindowsName};
use crate::{
    kernel::{
        name_expression::upcase,
        status::{DriverError, DriverResult},
    },
    memory::DriverVec,
    short_name::{ShortName, SuffixSearch},
};
use core::cell::{RefCell, RefMut};
use ext4_core::{
    CommittedReadPass, DirectoryNodeId, DirectoryReader, DirectoryScanCursor, EpochReadPass, Error,
    Ext4Name, InodeId, NodeId,
};

/// Independent buckets avoid evicting every hot parent on a single directory miss.
const BUCKETS: usize = 8;
/// Includes the owner and the transient replacement table during synchronous growth. A parent
/// that outgrows its share needs a sibling walk for every creation, so one bucket holds more
/// than ten thousand generated names.
const BUDGET: usize = 16 * 1024 * 1024;

/// Links sharing one key. Removing one spelling must not hide another that still maps here.
#[derive(Debug, Clone, Copy)]
struct Member {
    /// Exact DOS component or conservative filter key.
    key: NameKey,
    /// Visible long spellings. A stored alias alone cannot shadow itself during enumeration.
    literals: u32,
    /// Stored aliases.
    aliases: u32,
}

impl Member {
    /// One visible spelling.
    const fn literal(key: NameKey) -> Self {
        Self {
            key,
            literals: 1,
            aliases: 0,
        }
    }

    /// One stored alias.
    const fn alias(alias: ShortName) -> Self {
        Self {
            key: NameKey::Dos(alias),
            literals: 0,
            aliases: 1,
        }
    }
}

/// Name membership of one parent, with a link count for every key.
#[derive(Debug, Default)]
struct Table {
    /// Power-of-two linear probing table, with no tombstones.
    slots: DriverVec<Option<Member>>,
    /// Counts distinct keys rather than links.
    used: usize,
    /// Known occupied prefix of this directory's generated aliases.
    suffixes: SuffixSearch,
}

/// What the committed entries of one parent have established so far.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a suspended walk saves its cursor without an allocation whose failure would discard the counted links; only the fixed buckets hold this value"
)]
enum Membership {
    /// Every link is counted, so a missing key proves absence.
    Complete(Table),
    /// A walk stopped for lower I/O. Any change to the parent discards it.
    Walking {
        /// Links up to the cursor, never consulted for an answer.
        table: Table,
        /// Position after the last counted link.
        cursor: DirectoryScanCursor,
    },
    /// The links exceed the budget or include a name Windows cannot represent.
    Unindexed {
        /// Removals left before another walk is worth its cost.
        removals: usize,
    },
}

/// One parent's projection within its bucket.
#[derive(Debug)]
struct Directory {
    /// Never reused across mounts. Removing the directory retires its projection.
    parent: DirectoryNodeId,
    /// Progress of the sibling walk.
    membership: Membership,
}

/// Alias selection against one complete parent.
pub(crate) struct Siblings<'a> {
    /// The table cannot be invalidated or extended during selection.
    table: RefMut<'a, Table>,
}

impl Siblings<'_> {
    /// Whether some link may already use this spelling.
    pub(crate) fn may_contain(&self, name: &Ext4Name) -> bool {
        NameKey::from_link(name).is_none_or(|key| self.table.contains(key, false))
    }

    /// Tests an optional tunneled alias and generated alternatives against the same projection.
    /// The link replaced by this name does not occupy its own spelling or alias.
    /// # Errors
    /// Returns candidate encoding failures before any namespace publication.
    pub(crate) fn select(
        mut self,
        name: &Ext4Name,
        preferred: Option<ShortName>,
        replaced: Option<Link>,
    ) -> DriverResult<Option<ShortName>> {
        let Some(replaced) = replaced else {
            let mut search = self.table.suffixes;
            let selected = search.choose(name, preferred, |alias| {
                self.table.contains(NameKey::Dos(alias), false)
            })?;
            self.table.suffixes = search;
            return Ok(selected);
        };
        // Its alias is free for this destination only, so the shared prefix can neither
        // start nor record this search.
        SuffixSearch::default().choose(name, preferred, |alias| {
            let own = u64::from(replaced.name == NameKey::Dos(alias))
                .saturating_add(u64::from(replaced.alias == Some(alias)));
            self.table
                .find(NameKey::Dos(alias))
                .is_some_and(|(_, member)| {
                    u64::from(member.literals).saturating_add(u64::from(member.aliases)) > own
                })
        })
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
    pub(super) fn from_link(name: &Ext4Name) -> Option<Self> {
        let (text, _) = WindowsName::ext4_text(name).ok()?;
        Some(Self::fold(text.encode_utf16()))
    }

    /// Hash position before reduction to a table's capacity.
    fn home(self) -> usize {
        let hash = match self {
            Self::Other(hash) => hash,
            Self::Dos(alias) => alias.bytes().iter().fold(0xcbf29ce484222325_u64, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
            }),
        };
        usize::try_from((hash ^ (hash >> 32)) & u64::from(u32::MAX)).unwrap_or_default()
    }

    /// Probes are capped even for an adversarial collision cluster.
    fn probe(self, capacity: usize) -> impl Iterator<Item = usize> {
        let start = self.home();
        (0..capacity.min(128)).map(move |i| start.wrapping_add(i) & capacity.wrapping_sub(1))
    }
}

impl Table {
    /// Removal closes the gaps it opens, so an empty slot or exhaustion of the insertion
    /// probe sequence proves absence in a complete table.
    fn find(&self, key: NameKey) -> Option<(usize, Member)> {
        for pos in key.probe(self.slots.len()) {
            let member = (*self.slots.as_slice().get(pos)?)?;
            if member.key == key {
                return Some((pos, member));
            }
        }
        None
    }

    /// Whether any link, or any visible spelling, maps to this key.
    fn contains(&self, key: NameKey, literal_only: bool) -> bool {
        self.find(key)
            .is_some_and(|(_, member)| !literal_only || member.literals > 0)
    }

    /// May fail even with spare capacity. Callers discard the entire projection.
    fn insert(&mut self, item: Member) -> Option<()> {
        for pos in item.key.probe(self.slots.len()) {
            let slot = self.slots.as_mut_slice().get_mut(pos)?;
            match slot {
                Some(entry) if entry.key == item.key => {
                    entry.literals = entry.literals.checked_add(item.literals)?;
                    entry.aliases = entry.aliases.checked_add(item.aliases)?;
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

    /// Fails for a link that was never counted. Callers discard the entire projection.
    fn remove(&mut self, item: Member) -> Option<()> {
        let (pos, mut member) = self.find(item.key)?;
        member.literals = member.literals.checked_sub(item.literals)?;
        member.aliases = member.aliases.checked_sub(item.aliases)?;
        if member.literals > 0 || member.aliases > 0 {
            *self.slots.as_mut_slice().get_mut(pos)? = Some(member);
            return Some(());
        }
        self.vacate(pos)?;
        if let NameKey::Dos(alias) = item.key {
            self.suffixes.release(alias);
        }
        Some(())
    }

    /// Moves later members of the cluster back so every probe still reaches its key.
    fn vacate(&mut self, pos: usize) -> Option<()> {
        let mask = self.slots.len().checked_sub(1)?;
        let slots = self.slots.as_mut_slice();
        let mut hole = pos;
        let mut next = pos;
        for _ in 0..mask {
            next = next.wrapping_add(1) & mask;
            let Some(member) = *slots.get(next)? else {
                break;
            };
            let from_home = next.wrapping_sub(member.key.home()) & mask;
            let from_hole = next.wrapping_sub(hole) & mask;
            if from_home >= from_hole {
                *slots.get_mut(hole)? = Some(member);
                hole = next;
            }
        }
        *slots.get_mut(hole)? = None;
        self.used = self.used.checked_sub(1)?;
        Some(())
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
    fn append(&mut self, link: Link) -> Option<()> {
        self.insert(Member::literal(link.name))?;
        if let Some(alias) = link.alias {
            self.insert(Member::alias(alias))?;
        }
        Some(())
    }

    /// Allocation-free removal; failure consumes the completeness of this table.
    fn detach(&mut self, link: Link) -> Option<()> {
        self.remove(Member::literal(link.name))?;
        if let Some(alias) = link.alias {
            self.remove(Member::alias(alias))?;
        }
        Some(())
    }

    /// Counts the entries after the cursor and reports whether the parent can be indexed.
    /// # Errors
    /// Propagates directory and alias reads, leaving the cursor after the last counted link.
    fn walk(
        &mut self,
        read: &mut impl CommittedReadPass,
        parent: DirectoryNodeId,
        generation: u32,
        cursor: &mut DirectoryScanCursor,
    ) -> DriverResult<bool> {
        let mut key = None;
        let mut reader = DirectoryReader::new(parent, *cursor);
        while let Some(scanned) = read.next_directory_entry(&mut reader)? {
            let entry = scanned.entry();
            let alias = crate::short_name::entry_alias(read, &mut key, parent, generation, entry)?;
            let counted = Link::project(entry.name(), alias).and_then(|link| {
                self.reserve_link(NameIndex::bucket_budget(BUDGET))?;
                self.append(link)
            });
            if counted.is_none() {
                return Ok(false);
            }
            *cursor = *scanned.next_cursor();
        }
        Ok(true)
    }
}

/// The cache can survive a commit only with explicit knowledge of its effects.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NameChange<'a> {
    /// Exactly these links and aliases changed. An empty set leaves every name in place.
    Links(&'a [LinkChange]),
    /// A key, comparison or node-kind change can alter how existing names are interpreted.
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
    fn try_copy(&self) -> DriverResult<Self> {
        Ok(Self {
            directory: self.directory,
            name: WindowsName {
                utf16: DriverVec::try_copied_from_slice(self.name.utf16())?,
            },
        })
    }
}

/// The volume actor alone builds and consumes this projection. No borrow survives a lower read.
/// Only complete walks answer queries, and publication has exclusive access.
#[derive(Debug, Default)]
pub(crate) struct NameIndex {
    /// Interior mutation is restricted to advisory reads in one synchronous actor turn.
    buckets: RefCell<[Option<Directory>; BUCKETS]>,
    /// The child and its containing directory use independent buckets.
    parents: RefCell<[Option<ParentLink>; BUCKETS]>,
}

impl NameIndex {
    /// A suspended walk stays in its own bucket, so no second scratch reservation exists.
    const fn bucket_budget(total: usize) -> usize {
        // Include one replacement while its predecessor is still reachable.
        const OVERHEAD: usize =
            size_of::<NameIndex>() + (BUCKETS + 1) * LINK_UNITS * size_of::<u16>();
        total.saturating_sub(OVERHEAD) / BUCKETS
    }

    /// Distinct directories sharing a bucket can only evict each other.
    fn position(inode: InodeId) -> usize {
        usize::try_from(inode.as_u32()).unwrap_or_default() % BUCKETS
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
    ) -> DriverResult<DirectoryParent> {
        let position = Self::position(NodeId::Directory(child).inode());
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
            let position = Self::position(NodeId::Directory(parent).inode());
            match buckets.get_mut(position)?.as_mut()? {
                Directory {
                    parent: known,
                    membership: Membership::Complete(table),
                } if *known == parent => Some(table),
                _ => None,
            }
        })
        .ok()
    }

    /// Whether an earlier pass left an unfinished walk of this parent.
    pub(super) fn walking(&self, parent: DirectoryNodeId) -> bool {
        let position = Self::position(NodeId::Directory(parent).inode());
        self.buckets.try_borrow().is_ok_and(|buckets| {
            buckets
                .get(position)
                .and_then(Option::as_ref)
                .is_some_and(|known| {
                    known.parent == parent && matches!(known.membership, Membership::Walking { .. })
                })
        })
    }

    /// Completes a plaintext parent's membership, resuming an interrupted walk. Its entries
    /// have not changed since then, because publication discards unfinished walks.
    /// # Errors
    /// Propagates directory and alias reads. A suspension keeps the counted prefix, so a cold
    /// directory is not walked again from its start for each lower read.
    pub(crate) fn complete(
        &self,
        read: &mut impl CommittedReadPass,
        parent: DirectoryNodeId,
        generation: u32,
    ) -> DriverResult<()> {
        let Ok(mut buckets) = self.buckets.try_borrow_mut() else {
            return Ok(());
        };
        let position = Self::position(NodeId::Directory(parent).inode());
        let Some(slot) = buckets.get_mut(position) else {
            return Ok(());
        };
        let (mut table, mut cursor) = match slot.take().filter(|known| known.parent == parent) {
            Some(Directory {
                membership: Membership::Walking { table, cursor },
                ..
            }) => (table, cursor),
            None => (Table::default(), DirectoryScanCursor::start()),
            finished => {
                *slot = finished;
                return Ok(());
            }
        };
        let (membership, result) = match table.walk(read, parent, generation, &mut cursor) {
            Ok(true) => (Membership::Complete(table), Ok(())),
            Ok(false) => (
                Membership::Unindexed {
                    removals: table.used,
                },
                Ok(()),
            ),
            Err(error @ DriverError::Core(Error::OperationSuspended)) => {
                (Membership::Walking { table, cursor }, Err(error))
            }
            Err(error) => return Err(error),
        };
        *slot = Some(Directory { parent, membership });
        result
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

    /// Borrows a complete parent for alias selection. Spare slots are opportunistic;
    /// publication discards the table on any insertion failure.
    pub(crate) fn siblings(&self, parent: DirectoryNodeId) -> Option<Siblings<'_>> {
        let mut table = self.table(parent)?;
        let _reserved = table.reserve_link(Self::bucket_budget(BUDGET));
        Some(Siblings { table })
    }

    /// Runs in the durable epoch swap before any other actor request can observe the result.
    pub(crate) fn publish(&mut self, change: NameChange<'_>) {
        match change {
            NameChange::Links(changes) => {
                for change in changes {
                    self.apply(*change);
                }
            }
            NameChange::Invalidate => {
                self.buckets.get_mut().fill_with(|| None);
                self.parents.get_mut().fill_with(|| None);
            }
        }
    }

    /// Counts one committed link change, or discards a parent whose counts would be wrong.
    fn apply(&mut self, change: LinkChange) {
        if let LinkEdge::Removed(node) = change.edge {
            self.retire(node.inode());
        }
        let position = Self::position(NodeId::Directory(change.parent).inode());
        let Some(slot) = self.buckets.get_mut().get_mut(position) else {
            return;
        };
        let Some(directory) = slot.as_mut().filter(|known| known.parent == change.parent) else {
            return;
        };
        let kept = match (&mut directory.membership, change.link) {
            (Membership::Complete(table), Some(link)) => match change.edge {
                LinkEdge::Added => table.append(link).is_some(),
                LinkEdge::Removed(_) => table.detach(link).is_some(),
            },
            (Membership::Unindexed { removals }, Some(_)) => match change.edge {
                LinkEdge::Added => true,
                LinkEdge::Removed(_) => {
                    *removals = removals.saturating_sub(1);
                    *removals > 0
                }
            },
            (Membership::Walking { .. }, _) | (_, None) => false,
        };
        if !kept {
            *slot = None;
        }
    }

    /// A moved directory has another parent, and a freed inode number can name a new one.
    fn retire(&mut self, inode: InodeId) {
        let position = Self::position(inode);
        if let Some(slot) = self.buckets.get_mut().get_mut(position)
            && slot
                .as_ref()
                .is_some_and(|known| NodeId::Directory(known.parent).inode() == inode)
        {
            *slot = None;
        }
        if let Some(slot) = self.parents.get_mut().get_mut(position)
            && slot
                .as_ref()
                .is_some_and(|known| NodeId::Directory(known.child).inode() == inode)
        {
            *slot = None;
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

    /// Installs a parent whose walk has already reached the directory end.
    fn completed(parent: DirectoryNodeId) -> NameIndex {
        let mut index = NameIndex::default();
        let position = NameIndex::position(NodeId::Directory(parent).inode());
        if let Some(slot) = index.buckets.get_mut().get_mut(position) {
            *slot = Some(Directory {
                parent,
                membership: Membership::Complete(Table::default()),
            });
        }
        index
    }

    /// Publishes one commit after the reservation that alias selection makes.
    fn publish(index: &mut NameIndex, parent: DirectoryNodeId, changes: &[LinkChange]) {
        drop(index.siblings(parent));
        index.publish(NameChange::Links(changes));
    }

    /// # Errors
    /// Rejects a component outside the DOS alphabet.
    fn dos(name: &[u8]) -> DriverResult<ShortName> {
        crate::namespace::literal_dos(&Ext4Name::new(name)?).ok_or(DriverError::InvalidName)
    }

    #[test]
    fn published_links_keep_absence_proofs_exact() {
        let result = (|| -> DriverResult<()> {
            let parent = DirectoryNodeId::ROOT;
            let library = Ext4Name::new(b"libfoo-9ee88.rmeta")?;
            let shouted = Ext4Name::new(b"LIBFOO-9EE88.RMETA")?;
            let upper = WindowsName::from_ext4(&shouted)?;
            let literal = Ext4Name::new(b"libfoo~1.rme")?;
            let alias = dos(b"libfoo~1.rme")?;
            let second = dos(b"libfoo~2.rme")?;
            let next = Ext4Name::new(b"libfoo-2.rmeta")?;
            let missing = WindowsName::from_ext4(&next)?;
            let detach = |index: &NameIndex, name, alias| {
                let link = Link::project(name, alias).ok_or(DriverError::InvalidName)?;
                index
                    .table(parent)
                    .and_then(|mut table| table.detach(link))
                    .ok_or(DriverError::InternalInvariantViolation)
            };
            let choose = |index: &NameIndex, name, preferred, replaced| {
                index
                    .siblings(parent)
                    .ok_or(DriverError::InternalInvariantViolation)?
                    .select(name, preferred, replaced)
            };

            // An addition cannot stand in for the walk that proves absence.
            let mut index = NameIndex::default();
            let inserted = LinkChange::added(parent, &library, Some(alias));
            publish(&mut index, parent, &[inserted]);
            assert!(!index.excludes(parent, &missing));

            let mut index = completed(parent);
            assert!(index.excludes(parent, &upper));
            publish(&mut index, parent, &[inserted]);
            publish(&mut index, parent, &[]);
            assert!(!index.excludes(parent, &upper));
            assert!(!index.excludes(parent, &WindowsName::from_ext4(&literal)?));
            assert!(index.excludes(parent, &missing));
            assert!(index.unshadowed(parent, alias));
            assert_eq!(choose(&index, &next, Some(alias), None)?, Some(second));
            let own = Link::project(&library, Some(alias));
            assert_eq!(choose(&index, &library, None, own)?, Some(alias));

            // Links that share a key are counted, so removing one keeps the others visible.
            publish(
                &mut index,
                parent,
                &[LinkChange::added(parent, &shouted, None)],
            );
            publish(
                &mut index,
                parent,
                &[LinkChange::added(parent, &literal, None)],
            );
            assert!(!index.unshadowed(parent, alias));
            assert_eq!(choose(&index, &library, None, own)?, Some(second));
            detach(&index, &literal, None)?;
            assert!(index.unshadowed(parent, alias));
            detach(&index, &library, Some(alias))?;
            assert!(!index.excludes(parent, &upper));
            assert_eq!(choose(&index, &next, None, None)?, Some(alias));
            detach(&index, &shouted, None)?;
            assert!(index.excludes(parent, &upper));
            assert!(detach(&index, &shouted, None).is_err());

            // Uncountable links, the end of the parent itself and a changed interpretation
            // all end the proof.
            let unprojectable = Ext4Name::new(b"bad:name")?;
            for change in [
                NameChange::Links(&[LinkChange::added(parent, &unprojectable, None)]),
                NameChange::Links(&[LinkChange::removed(
                    parent,
                    Link::project(&library, None),
                    NodeId::Directory(parent),
                )]),
                NameChange::Invalidate,
            ] {
                let mut index = completed(parent);
                index.publish(change);
                assert!(!index.excludes(parent, &missing));
                assert!(index.siblings(parent).is_none());
            }
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn removals_close_probe_gaps_without_losing_colliding_keys() {
        let result = (|| -> DriverResult<()> {
            let mut table = Table::default();
            let mut live = alloc::vec::Vec::<Link>::new();
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            for step in 0..20_000_u64 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let pick = usize::try_from(state >> 33).unwrap_or_default();
                if live.len() < 40 || (live.len() < 90 && pick % 2 == 0) {
                    // Few distinct homes force long clusters that wrap around the table.
                    let link = Link {
                        name: NameKey::Other(state % 13 + (state % 7) * 256),
                        alias: Some(dos(alloc::format!("a~{}", state % 50).as_bytes())?),
                    };
                    table
                        .reserve_link(usize::MAX)
                        .and_then(|()| table.append(link))
                        .ok_or(DriverError::InternalInvariantViolation)?;
                    live.push(link);
                } else {
                    let position = pick % live.len();
                    let last = live.pop().ok_or(DriverError::InternalInvariantViolation)?;
                    let link = live
                        .get_mut(position)
                        .map_or(last, |slot| core::mem::replace(slot, last));
                    table
                        .detach(link)
                        .ok_or(DriverError::InternalInvariantViolation)?;
                }
                if step % 64 != 0 {
                    continue;
                }
                for low in 0..13 {
                    for high in 0..7 {
                        let key = NameKey::Other(low + high * 256);
                        let expected = live.iter().any(|link| link.name == key);
                        assert_eq!(table.contains(key, false), expected);
                    }
                }
                for id in 0..50 {
                    let alias = dos(alloc::format!("a~{id}").as_bytes())?;
                    let expected = live.iter().any(|link| link.alias == Some(alias));
                    assert_eq!(table.contains(NameKey::Dos(alias), false), expected);
                }
            }
            for link in live {
                table
                    .detach(link)
                    .ok_or(DriverError::InternalInvariantViolation)?;
            }
            assert_eq!(table.used, 0);
            assert!(table.slots.iter().all(Option::is_none));
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn directory_growth_respects_peak_storage_and_preserves_collision_answers() {
        let result = (|| -> DriverResult<()> {
            for mib in [1_usize, 4, 16] {
                let budget = NameIndex::bucket_budget(mib.saturating_mul(1024 * 1024));
                let mut table = Table::default();
                let mut links = alloc::vec::Vec::new();
                let mut peak = 0;
                for id in 0..16_384 {
                    let name = Ext4Name::new(alloc::format!("libcargo-{id:08x}.rmeta").as_bytes())?;
                    let dos = Ext4Name::new(alloc::format!("l{id:07}.rme").as_bytes())?;
                    let alias =
                        crate::namespace::literal_dos(&dos).ok_or(DriverError::InvalidName)?;
                    let link = Link::project(&name, Some(alias)).ok_or(DriverError::InvalidName)?;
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
