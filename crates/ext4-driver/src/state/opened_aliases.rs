//! 8.3 spellings through which one handle reached its file.

use ext4_core::{CommittedReadPass, DirectoryNodeId, Ext4Name, NodeId};

use crate::{
    kernel::status::DriverResult,
    memory::DriverVec,
    namespace::{NameIndex, WindowsName},
    short_name::ShortName,
};

/// Components of an opened path that the caller spelled by their short names.
///
/// `FileNameInformation` reports such a component as it was opened, while the normalized name
/// always uses the long spelling. Each record names one directory entry, so a renamed component
/// falls back to its current long name, and a lost or reassigned alias is never reported. NTFS
/// agrees for a rename through the handle; after one through another open it can report the new
/// alias, which is an equally valid path.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct OpenedAliases {
    /// One record for each aliased component, in no required order.
    links: DriverVec<OpenedAlias>,
}

/// One directory entry that was opened by its short name.
#[derive(Debug, Eq, PartialEq)]
struct OpenedAlias {
    /// Directory holding the entry.
    parent: DirectoryNodeId,
    /// Long spelling stored in that directory.
    name: Ext4Name,
    /// Spelling used by the create.
    alias: ShortName,
}

impl OpenedAliases {
    /// Describes a path without short names. This allocates nothing.
    pub(crate) const fn new() -> Self {
        Self {
            links: DriverVec::new(),
        }
    }

    /// Copies the records that an open relative to this handle inherits.
    /// # Errors
    /// Returns allocation failure.
    pub(crate) fn try_copy(&self) -> DriverResult<Self> {
        let mut links = DriverVec::new();
        for link in self.links.as_slice() {
            links
                .try_push_owned(OpenedAlias {
                    parent: link.parent,
                    name: link.name.try_to_owned_name()?,
                    alias: link.alias,
                })
                .map_err(|error| error.into_parts().0)?;
        }
        Ok(Self { links })
    }

    /// Records that `requested` selected the entry stored as `stored`, unless the request can
    /// only be another spelling of the long name.
    /// # Errors
    /// Returns allocation failure.
    pub(crate) fn record(
        &mut self,
        parent: DirectoryNodeId,
        requested: &WindowsName,
        stored: &Ext4Name,
    ) -> DriverResult<()> {
        let Some(alias) = ShortName::from_any_case(requested.utf16()) else {
            return Ok(());
        };
        if crate::namespace::literal_dos(stored) == Some(alias) {
            return Ok(());
        }
        self.links
            .try_push_owned(OpenedAlias {
                parent,
                name: stored.try_to_owned_name()?,
                alias,
            })
            .map_err(|error| error.into_parts().0)
    }

    /// Returns the record of one current directory entry, whether or not its alias survives.
    fn find(&self, parent: DirectoryNodeId, component: &WindowsName) -> Option<&OpenedAlias> {
        self.links.as_slice().iter().find(|link| {
            link.parent == parent
                && WindowsName::ext4_text(&link.name).is_ok_and(|(text, _)| {
                    text.encode_utf16().eq(component.utf16().iter().copied())
                })
        })
    }

    /// Spells the current entry `component` of `parent`, which names `node`, as it was opened.
    /// # Errors
    /// Returns alias metadata, directory traversal or allocation failures.
    pub(crate) fn spell(
        &self,
        read: &mut impl CommittedReadPass,
        names: &NameIndex,
        parent: DirectoryNodeId,
        node: NodeId,
        component: WindowsName,
    ) -> DriverResult<WindowsName> {
        let Some(link) = self.find(parent, &component) else {
            return Ok(component);
        };
        if crate::short_name::visible_alias(read, parent, &link.name, node, names)?
            == Some(link.alias)
        {
            link.alias.windows_name()
        } else {
            Ok(component)
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "the test returns fixture name failures to the harness, which only reports them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a wrong record panics into the test harness, the only caller of this scenario"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check the recorded spelling while name construction propagates through `?`"
)]
mod tests {
    use super::*;

    #[test]
    fn only_a_short_spelling_of_the_same_entry_is_recorded() -> DriverResult<()> {
        let root = DirectoryNodeId::ROOT;
        let windows = |name: &str| {
            WindowsName::from_utf16(&name.encode_utf16().collect::<alloc::vec::Vec<_>>())
        };
        let stored = Ext4Name::new(b"leaf document.text")?;
        let mut opened = OpenedAliases::new();
        // Another case of a long or an 8.3-shaped name is not an alias.
        opened.record(root, &windows("LEAF Document.text")?, &stored)?;
        opened.record(
            root,
            &windows("README.TXT")?,
            &Ext4Name::new(b"Readme.txt")?,
        )?;
        assert_eq!(opened, OpenedAliases::new());

        opened.record(root, &windows("leafdo~1.tex")?, &stored)?;
        let copy = opened.try_copy()?;
        assert_eq!(copy, opened);
        let found = copy.find(root, &windows("leaf document.text")?);
        assert_eq!(
            found.map(|link| link.alias.bytes()),
            Some(b"LEAFDO~1.TEX".as_slice())
        );
        // A rename changes the entry, including one that only changes case.
        for renamed in ["LEAF Document.text", "renamed.text"] {
            assert_eq!(copy.find(root, &windows(renamed)?), None);
        }
        Ok(())
    }
}
