//! Decode and resolve create names against a committed namespace view.

use core::ptr::NonNull;

use ext4_core::{ChildLookup, CommittedReadPass, DirectoryNodeId, Ext4Name, NodeId};

use crate::{
    irp::{
        CreateDisposition, CreateNameInterpretation, CreateReparsePointMode,
        CreateTargetRequirement, CreateTargetSelection,
    },
    kernel::{
        name_expression::NameCase,
        status::{DriverError, DriverResult},
    },
    memory::DriverVec,
    metadata::WindowsFileId,
    namespace::WindowsName,
    request::reparse::{NodeSymlinkReparsePoint, UnparsedPathLength},
    state::{
        OpenedAliases, OpenedLocation, OpenedNodeMode, OpenedObject, UninitializedFileObject,
        VolumeControlBlock,
    },
};

use super::existing::ExistingLeafKind;

/// UTF-16 backslash separator.
const UTF16_BACKSLASH: u16 = 0x005C;

/// An owned name decoded from the uninitialized FILE_OBJECT.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum CreateTarget {
    /// A direct volume handle with no related FILE_OBJECT.
    Volume,
    /// A name requiring resolution within the mounted volume.
    Namespace(NamespaceTarget),
}

/// Scope retained across retries when the durable user quota policy is uncertain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateQuotaAdmission {
    /// Normal quota snapshot or a volume without a user ledger.
    Normal,
    /// Only the noncharging volume handle path can recover the policy.
    DirectVolumeOnly,
}

impl CreateQuotaAdmission {
    /// A resumed existing open has no fresh target and is always a namespace operation.
    /// # Errors
    /// During direct-volume-only admission, returns `DeviceBusy` for a missing target or
    /// any non-volume target. Normal admission accepts both fresh and resumed requests.
    pub(super) fn check(self, target: Option<&CreateTarget>) -> DriverResult<()> {
        match (self, target) {
            (Self::Normal, _) | (Self::DirectVolumeOnly, Some(CreateTarget::Volume)) => Ok(()),
            (Self::DirectVolumeOnly, _) => Err(DriverError::DeviceBusy),
        }
    }
}

/// Namespace request with its name and anchor decoded from FILE_OBJECT.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct NamespaceTarget(NamespaceName);

/// The two distinct lookup domains within the namespace.
#[derive(Debug, Eq, PartialEq)]
enum NamespaceName {
    /// Resolves path components from the mounted root or a related directory.
    Path {
        /// Owned components and their unparsed suffix lengths.
        name: CreatePathName,
        /// Directory identity validated against the mounted volume.
        anchor: CreatePathAnchor,
    },
    /// Selects the related object itself, as an empty relative name requests.
    Reopened {
        /// Inode of the related handle.
        node: NodeId,
        /// Link or file reference through which that handle was opened.
        location: OpenedLocation,
        /// Short spellings through which that handle was opened.
        aliases: OpenedAliases,
    },
    /// Resolves an inode allocation without looking up a link.
    FileReference(CreateFileReference),
}

impl NamespaceName {
    /// Roots a path at the volume or at the related object, or selects that object itself.
    /// # Errors
    /// Rejects an absolute name with a related object, a related object on another volume or
    /// without a link, and a relative name below anything but a directory.
    fn decode_path(
        file_object: &UninitializedFileObject<'_>,
        vcb: NonNull<VolumeControlBlock>,
        name: CreatePathName,
        selection: CreateTargetSelection,
    ) -> DriverResult<Self> {
        let Some(related_file) = file_object.related_file_object() else {
            return Ok(Self::Path {
                name,
                anchor: CreatePathAnchor::VolumeRoot,
            });
        };
        if name.rooting() == CreateNameRooting::Absolute {
            return Err(DriverError::InvalidParameter);
        }
        let opened = OpenedObject::decode(related_file)?;
        opened.require_linked()?;
        if opened.volume() != vcb {
            return Err(DriverError::InvalidDeviceRequest);
        }
        Self::relative_to(
            opened.node(),
            opened.node_mode(),
            (&opened.location(), opened.opened_aliases()),
            name,
            selection,
        )
    }

    /// # Errors
    /// Rejects a parent request without a leaf, traversal through a reparse-point handle or a
    /// file, and location allocation failure.
    fn relative_to(
        node: NodeId,
        node_mode: OpenedNodeMode,
        (location, aliases): (&OpenedLocation, &OpenedAliases),
        name: CreatePathName,
        selection: CreateTargetSelection,
    ) -> DriverResult<Self> {
        if name.components().is_empty() {
            return match selection {
                CreateTargetSelection::NamedObject => Ok(Self::Reopened {
                    node,
                    location: location.try_to_owned_location()?,
                    aliases: aliases.try_copy()?,
                }),
                CreateTargetSelection::ParentDirectory => Err(DriverError::InvalidParameter),
            };
        }
        if node_mode == OpenedNodeMode::ReparsePoint {
            return Err(DriverError::NotSupported);
        }
        let NodeId::Directory(id) = node else {
            return Err(DriverError::ObjectPathNotFound);
        };
        let location = name.capture_related_location(selection, location)?;
        Ok(Self::Path {
            name,
            anchor: CreatePathAnchor::OpenedDirectory {
                id,
                location,
                aliases: aliases.try_copy()?,
            },
        })
    }
}

/// Windows lookup rules needed to interpret a decoded namespace name.
#[derive(Clone, Copy)]
pub(super) struct LookupOptions<'a> {
    /// Only the current mounted actor can lend a complete sibling projection.
    pub(super) names: &'a crate::namespace::NameIndex,
    /// Determines whether a missing named leaf can enter child authorization.
    pub(super) disposition: CreateDisposition,
    /// Kind that the create options demand, which a trailing separator can only narrow.
    pub(super) requirement: CreateTargetRequirement,
    /// Caller-requested name comparison, subject to the directory's policy.
    pub(super) name_case: NameCase,
    /// Selects whether a final reparse point may be opened directly.
    pub(super) reparse_point_mode: CreateReparsePointMode,
    /// Selects the named object or the directory containing its leaf.
    pub(super) target_selection: CreateTargetSelection,
}

impl CreateTarget {
    /// Captures the name and anchor while the uninitialized FILE_OBJECT is borrowed.
    /// # Errors
    ///
    /// Returns an error when the path, related object, or file reference is malformed, or when the
    /// requested disposition is not valid for a file-reference open.
    pub(super) fn decode(
        file_object: &UninitializedFileObject<'_>,
        mounted_volume: NonNull<VolumeControlBlock>,
        interpretation: CreateNameInterpretation,
        disposition: CreateDisposition,
        target_selection: CreateTargetSelection,
    ) -> DriverResult<Self> {
        match interpretation {
            CreateNameInterpretation::Path => {
                let name = CreatePathName::decode(file_object.name_utf16()?)?;
                if name.is_direct_volume_open() && file_object.related_file_object().is_none() {
                    validate_volume_open_create(disposition)?;
                    return Ok(Self::Volume);
                }
                NamespaceName::decode_path(file_object, mounted_volume, name, target_selection)
                    .map(|name| Self::Namespace(NamespaceTarget(name)))
            }
            CreateNameInterpretation::FileReference => {
                validate_file_reference_create(disposition)?;
                Ok(Self::Namespace(NamespaceTarget(
                    NamespaceName::FileReference(CreateFileReference::decode(
                        file_object.name_bytes()?,
                    )?),
                )))
            }
        }
    }
}

/// Resolution results consumed by the open/create dispatcher.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum CreateTargetLookup {
    /// Existing node selected for an open or reset, and the short spellings that reached it.
    Existing(ResolvedNode, OpenedAliases),
    /// Missing named leaf for which the disposition permits creation.
    Missing {
        /// Directory traversed before the missing-leaf result.
        parent: DirectoryNodeId,
        /// Requested spelling projected to the ext4 namespace.
        name: Ext4Name,
        /// Short spellings of the directories above the leaf.
        aliases: OpenedAliases,
    },
    /// Existing FIFO, socket or device leaf. It occupies its name but has no Windows file
    /// representation that a handle could open.
    SpecialFile,
    /// The containing directory selected by `SL_OPEN_TARGET_DIRECTORY`.
    ParentDirectory(ResolvedParentDirectory),
    /// Lookup stopped at a symlink that Windows must process.
    ReparseSymlink {
        /// Captured reparse metadata for the encountered node.
        point: NodeSymlinkReparsePoint,
        /// UTF-16 byte length of the suffix Windows must still resolve.
        unparsed_path: UnparsedPathLength,
    },
}

/// Selected node and namespace identity retained for suspended-open revalidation.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ResolvedNode {
    /// Exact inode selected by lookup.
    pub(super) node: NodeId,
    /// Interpretation fixed by the reparse policy on this open.
    pub(super) node_mode: OpenedNodeMode,
    /// Link or file reference to revalidate against the inode on resume.
    pub(super) location: OpenedLocation,
}

/// The parent to open and the leaf observation to report in the completion.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ResolvedParentDirectory {
    /// Directory inode receiving the handle.
    pub(super) directory: DirectoryNodeId,
    /// Selected namespace identity of the directory itself.
    pub(super) location: OpenedLocation,
    /// Existence of the requested leaf at lookup time.
    pub(super) leaf: TargetDirectoryLeaf,
}

/// Final-component existence reported by `SL_OPEN_TARGET_DIRECTORY`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TargetDirectoryLeaf {
    /// The named final component does not exist.
    Missing,
    /// The named final component exists.
    Existing,
}

impl NamespaceTarget {
    /// Resolves a path or file ID using only committed reads and caller-supplied admission checks.
    /// # Errors
    /// Returns the first selection, traversal, namespace, or reparse failure.
    pub(super) fn resolve<R: CommittedReadPass>(
        self,
        options: LookupOptions<'_>,
        read: &mut R,
        ensure_directory_openable: impl Fn(DirectoryNodeId) -> DriverResult<()>,
        ensure_location_openable: impl Fn(NodeId, &OpenedLocation) -> DriverResult<()>,
        authorize_traverse: impl FnMut(DirectoryNodeId, &mut R) -> DriverResult<()>,
    ) -> DriverResult<CreateTargetLookup> {
        match self.0 {
            NamespaceName::Path { name, anchor } => resolve_path(
                name,
                anchor,
                options,
                read,
                ensure_directory_openable,
                ensure_location_openable,
                authorize_traverse,
            ),
            NamespaceName::Reopened {
                node,
                location,
                aliases,
            } => {
                if let NodeId::Directory(directory) = node {
                    ensure_directory_openable(directory)?;
                }
                ensure_location_openable(node, &location)?;
                resolve_final_node(
                    read,
                    node,
                    (location, aliases),
                    options.reparse_point_mode,
                    UnparsedPathLength::ZERO,
                )
            }
            NamespaceName::FileReference(reference) => {
                let target = resolve_file_reference(
                    reference,
                    read,
                    options.reparse_point_mode,
                    options.target_selection,
                )?;
                if let CreateTargetLookup::Existing(
                    ResolvedNode {
                        node: NodeId::Directory(directory),
                        ..
                    },
                    _,
                ) = &target
                {
                    ensure_directory_openable(*directory)?;
                }
                Ok(target)
            }
        }
    }
}

/// Validates create semantics that are meaningful for a direct volume open.
/// # Errors
///
/// Returns an error when the caller requests creation or replacement of the volume object.
fn validate_volume_open_create(disposition: CreateDisposition) -> DriverResult<()> {
    match disposition {
        CreateDisposition::Open => Ok(()),
        CreateDisposition::Create
        | CreateDisposition::OpenIf
        | CreateDisposition::Overwrite
        | CreateDisposition::OverwriteIf
        | CreateDisposition::Supersede => Err(DriverError::InvalidParameter),
    }
}

/// File reference decoded from FILE_OPEN_BY_FILE_ID input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CreateFileReference(WindowsFileId);

impl CreateFileReference {
    /// Decodes an 8-byte file reference or a 16-byte `FILE_ID_128` captured from the create name.
    /// ext4 has no object identifiers, so a 16-byte name is always a `FILE_ID_128`.
    /// # Errors
    ///
    /// Returns invalid parameter for an empty name or a zero inode field, object-name-not-found
    /// for a `FILE_ID_128` outside the published 64-bit domain, and not-supported for other
    /// lengths.
    fn decode(bytes: &[u8]) -> DriverResult<Self> {
        let low = match bytes.len() {
            0 => return Err(DriverError::InvalidParameter),
            8 => bytes,
            16 => {
                let (low, high) = bytes
                    .split_at_checked(8)
                    .ok_or(DriverError::InternalInvariantViolation)?;
                if high.iter().any(|byte| *byte != 0) {
                    return Err(DriverError::ObjectNameNotFound);
                }
                low
            }
            _ => return Err(DriverError::NotSupported),
        };
        let reference = <[u8; 8]>::try_from(low).map_err(|_| DriverError::InvalidParameter)?;
        Ok(Self(WindowsFileId::from_u64(u64::from_le_bytes(
            reference,
        ))?))
    }

    /// Returns the referenced inode allocation.
    const fn file_id(self) -> WindowsFileId {
        self.0
    }
}

/// FILE_OBJECT name rooting after the raw UTF-16 boundary has been decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateNameRooting {
    /// Name starts at the mounted volume root.
    Absolute,
    /// Name starts at the related directory when one exists, otherwise the mounted volume root.
    Relative,
}

/// Decoded create path name supplied by the I/O Manager.
#[derive(Debug, Eq, PartialEq)]
struct CreatePathName {
    /// Rooting syntax encoded by the raw FILE_OBJECT name.
    rooting: CreateNameRooting,
    /// Validated Windows path components after removing the syntactic root prefix.
    components: PathComponents,
    /// Whether a separator follows the last component, so that it can only name a directory.
    trailing_separator: bool,
}

/// Keep a single leaf in the captured create. Only paths with parents need a list.
#[derive(Debug, Eq, PartialEq)]
enum PathComponents {
    /// The related object, volume, or root itself.
    Empty,
    /// A single lookup relative to the selected directory.
    Leaf(CreatePathComponent),
    /// Multiple components in traversal order.
    Nested(DriverVec<CreatePathComponent>),
}

impl CreatePathName {
    /// Decodes the captured name into a rooted or relative component sequence. An empty
    /// name is relative with no components.
    /// # Errors
    ///
    /// Propagates invalid component syntax, suffix length conversion and allocation
    /// failures from `PathComponents::decode`.
    fn decode(units: &[u16]) -> DriverResult<Self> {
        let (rooting, components) = Self::split_rooting(units);
        Ok(Self {
            rooting,
            components: PathComponents::decode(components)?,
            trailing_separator: components.ends_with(&[UTF16_BACKSLASH]),
        })
    }

    /// Refuses a leaf that is not a directory, or would be created as another kind, when a
    /// separator follows its name. A create that demands a directory keeps its own, more
    /// specific refusal.
    ///
    /// MS-FSA 2.1.5.1 step 31.1 assigns `STATUS_OBJECT_NAME_INVALID` here, but NTFS has
    /// returned `STATUS_NOT_A_DIRECTORY` since Windows 11 24H2. Callers see that on their other
    /// volumes, and it also distinguishes this refusal from a malformed name.
    /// # Errors
    /// Returns not-a-directory for such a leaf.
    fn admit_leaf(
        &self,
        leaf: ExistingLeafKind,
        requirement: CreateTargetRequirement,
    ) -> DriverResult<()> {
        if self.trailing_separator
            && leaf == ExistingLeafKind::NonDirectory
            && requirement != CreateTargetRequirement::Directory
        {
            return Err(DriverError::NotADirectory);
        }
        Ok(())
    }

    /// Returns the decoded rooting syntax.
    const fn rooting(&self) -> CreateNameRooting {
        self.rooting
    }

    /// Returns validated path components.
    fn components(&self) -> &[CreatePathComponent] {
        match &self.components {
            PathComponents::Empty => &[],
            PathComponents::Leaf(leaf) => core::slice::from_ref(leaf),
            PathComponents::Nested(components) => components.as_slice(),
        }
    }

    /// Returns whether this empty relative name selects the mounted volume itself.
    fn is_direct_volume_open(&self) -> bool {
        matches!(self.rooting, CreateNameRooting::Relative)
            && matches!(self.components, PathComponents::Empty)
    }

    /// Captures the related directory's own location only when lookup can return it.
    /// # Errors
    /// Returns an allocation failure when copying a selected directory entry.
    fn capture_related_location(
        &self,
        selection: CreateTargetSelection,
        location: &OpenedLocation,
    ) -> DriverResult<Option<OpenedLocation>> {
        // Each successful intermediate descent supplies its own child location.
        match (selection, self.components()) {
            (CreateTargetSelection::ParentDirectory, [_]) => {
                Ok(Some(location.try_to_owned_location()?))
            }
            _ => Ok(None),
        }
    }

    /// Splits the syntactic root prefix from the component payload. Windows forgives one repeated
    /// separator there; a further one stays and makes the first component empty.
    fn split_rooting(units: &[u16]) -> (CreateNameRooting, &[u16]) {
        match units.strip_prefix(&[UTF16_BACKSLASH]) {
            Some(rest) => (
                CreateNameRooting::Absolute,
                rest.strip_prefix(&[UTF16_BACKSLASH]).unwrap_or(rest),
            ),
            None => (CreateNameRooting::Relative, units),
        }
    }
}

/// One validated Windows path component and the suffix remaining after it.
#[derive(Debug, Eq, PartialEq)]
struct CreatePathComponent {
    /// Namespace name used for lookup in the current parent directory.
    name: WindowsName,
    /// Original FILE_OBJECT name suffix beginning with the following separator.
    unparsed_path: UnparsedPathLength,
}

impl PathComponents {
    /// Keeps the separator in each reparse suffix, including the one permitted
    /// trailing separator. An empty interior name cannot consume list capacity.
    /// # Errors
    /// Returns syntax, length or allocation failure before namespace traversal.
    fn decode(units: &[u16]) -> DriverResult<Self> {
        if units.is_empty() {
            return Ok(Self::Empty);
        }
        let (first, mut remaining) = CreatePathComponent::split(units)?;
        if remaining.is_empty() {
            return Ok(Self::Leaf(first));
        }
        let count = remaining
            .split_inclusive(|unit| *unit == UTF16_BACKSLASH)
            .try_fold(1_usize, |count, piece| {
                if piece == [UTF16_BACKSLASH] {
                    return Err(DriverError::InvalidName);
                }
                count.checked_add(1).ok_or(DriverError::InvalidBufferSize)
            })?;
        let mut components = DriverVec::try_with_capacity(count)?;
        components
            .push_reserved_owned(first)
            .map_err(|error| error.into_parts().0)?;
        while !remaining.is_empty() {
            let (entry, next) = CreatePathComponent::split(remaining)?;
            components
                .push_reserved_owned(entry)
                .map_err(|error| error.into_parts().0)?;
            remaining = next;
        }
        Ok(Self::Nested(components))
    }
}

impl CreatePathComponent {
    /// # Errors
    /// Rejects empty or invalid names and unrepresentable reparse suffix lengths.
    fn split(units: &[u16]) -> DriverResult<(Self, &[u16])> {
        let end = units
            .iter()
            .position(|unit| *unit == UTF16_BACKSLASH)
            .unwrap_or(units.len());
        let (component, suffix) = units
            .split_at_checked(end)
            .ok_or(DriverError::InternalInvariantViolation)?;
        let entry = Self {
            name: WindowsName::from_utf16(component)?,
            unparsed_path: UnparsedPathLength::from_utf16_suffix(suffix)?,
        };
        Ok((
            entry,
            suffix.strip_prefix(&[UTF16_BACKSLASH]).unwrap_or(suffix),
        ))
    }

    /// Returns the component name used for namespace lookup.
    const fn name(&self) -> &WindowsName {
        &self.name
    }

    /// Returns the suffix that remains after this component is consumed.
    const fn unparsed_path(&self) -> UnparsedPathLength {
        self.unparsed_path
    }
}

/// Create path starting directory after RelatedFileObject has been decoded.
#[derive(Debug, Eq, PartialEq)]
enum CreatePathAnchor {
    /// Mounted volume root directory.
    VolumeRoot,
    /// Existing opened directory supplied through FILE_OBJECT::RelatedFileObject.
    OpenedDirectory {
        /// Related directory inode.
        id: DirectoryNodeId,
        /// The related link is needed only if the anchor itself can be selected.
        location: Option<OpenedLocation>,
        /// Short spellings that opens below this directory inherit.
        aliases: OpenedAliases,
    },
}

impl CreatePathAnchor {
    /// Consumes the anchor into its directory identity, any retained namespace location and the
    /// short spellings above the first component.
    fn into_start(self) -> (DirectoryNodeId, Option<OpenedLocation>, OpenedAliases) {
        match self {
            Self::VolumeRoot => (
                DirectoryNodeId::ROOT,
                Some(OpenedLocation::Root),
                OpenedAliases::new(),
            ),
            Self::OpenedDirectory {
                id,
                location,
                aliases,
            } => (id, location, aliases),
        }
    }
}

/// Validates create semantics for FILE_OPEN_BY_FILE_ID.
/// # Errors
///
/// Returns an error when the request needs a parent/name namespace target that file-reference opens
/// do not provide.
fn validate_file_reference_create(disposition: CreateDisposition) -> DriverResult<()> {
    match disposition {
        CreateDisposition::Open => {}
        CreateDisposition::Create
        | CreateDisposition::OpenIf
        | CreateDisposition::Overwrite
        | CreateDisposition::OverwriteIf
        | CreateDisposition::Supersede => return Err(DriverError::InvalidParameter),
    }
    Ok(())
}

/// Resolves a file reference to the inode allocation it names.
/// # Errors
///
/// Rejects a parent-directory request before lookup. Returns object-name-not-found when no live
/// inode carries the requested number and generation, or propagates the read failure.
fn resolve_file_reference(
    reference: CreateFileReference,
    read: &mut impl CommittedReadPass,
    reparse_point_mode: CreateReparsePointMode,
    selection: CreateTargetSelection,
) -> DriverResult<CreateTargetLookup> {
    if selection == CreateTargetSelection::ParentDirectory {
        return Err(DriverError::InvalidParameter);
    }
    let file_id = reference.file_id();
    let current = read
        .load_inode_metadata(file_id.inode())
        .map_err(file_reference_lookup_error)?;
    if WindowsFileId::of(current) != file_id {
        return Err(DriverError::ObjectNameNotFound);
    }
    resolve_final_node(
        read,
        current.node(),
        (OpenedLocation::FileReference(file_id), OpenedAliases::new()),
        reparse_point_mode,
        UnparsedPathLength::ZERO,
    )
}

/// Maps file-reference lookup failures to create/open status.
fn file_reference_lookup_error(error: ext4_core::Error) -> DriverError {
    match error {
        ext4_core::Error::InvalidInode => DriverError::ObjectNameNotFound,
        _ => DriverError::from(error),
    }
}

/// Resolves a root-relative Windows path to an existing node or missing leaf.
/// # Errors
///
/// Returns the first traversal or location denial, an invalid intermediate component, a separator
/// after a name that is not a directory, or a lookup failure.
fn resolve_path<R: CommittedReadPass>(
    name: CreatePathName,
    anchor: CreatePathAnchor,
    options: LookupOptions<'_>,
    read: &mut R,
    ensure_directory_openable: impl Fn(DirectoryNodeId) -> DriverResult<()>,
    ensure_location_openable: impl Fn(NodeId, &OpenedLocation) -> DriverResult<()>,
    mut authorize_traverse: impl FnMut(DirectoryNodeId, &mut R) -> DriverResult<()>,
) -> DriverResult<CreateTargetLookup> {
    let LookupOptions {
        names,
        disposition,
        requirement,
        reparse_point_mode,
        name_case,
        target_selection,
    } = options;
    let (mut parent_id, mut parent_location, mut aliases) = anchor.into_start();
    let components = name.components();
    if components.is_empty() && matches!(target_selection, CreateTargetSelection::ParentDirectory) {
        return Err(DriverError::InvalidParameter);
    }
    let mut components = components.iter().peekable();
    while let Some(component) = components.next() {
        let position = if components.peek().is_none() {
            PathComponentPosition::Final
        } else {
            PathComponentPosition::Intermediate
        };
        ensure_directory_openable(parent_id)?;
        authorize_traverse(parent_id, read)?;
        let lookup = name_case.lookup(component.name()).encode()?;
        let child = match crate::namespace::lookup_child(read, parent_id, &lookup, names) {
            Ok(ChildLookup::Found(child)) => child,
            Ok(ChildLookup::NotFound)
                if position == PathComponentPosition::Final
                    && matches!(target_selection, CreateTargetSelection::ParentDirectory) =>
            {
                return Ok(CreateTargetLookup::ParentDirectory(
                    ResolvedParentDirectory {
                        directory: parent_id,
                        location: parent_location.ok_or(DriverError::InternalInvariantViolation)?,
                        leaf: TargetDirectoryLeaf::Missing,
                    },
                ));
            }
            Ok(ChildLookup::NotFound) if position == PathComponentPosition::Final => {
                // An existing-only lookup needs traversal, never add-child rights on the parent.
                if !disposition.allows_creation() {
                    return Err(DriverError::ObjectNameNotFound);
                }
                name.admit_leaf(ExistingLeafKind::NonDirectory, requirement)?;
                return Ok(CreateTargetLookup::Missing {
                    parent: parent_id,
                    name: lookup.into_requested(),
                    aliases,
                });
            }
            Ok(ChildLookup::Special(_))
                if position == PathComponentPosition::Final
                    && matches!(target_selection, CreateTargetSelection::ParentDirectory) =>
            {
                return Ok(CreateTargetLookup::ParentDirectory(
                    ResolvedParentDirectory {
                        directory: parent_id,
                        location: parent_location.ok_or(DriverError::InternalInvariantViolation)?,
                        leaf: TargetDirectoryLeaf::Existing,
                    },
                ));
            }
            Ok(ChildLookup::Special(_)) if position == PathComponentPosition::Final => {
                name.admit_leaf(ExistingLeafKind::NonDirectory, requirement)?;
                return Ok(CreateTargetLookup::SpecialFile);
            }
            Ok(ChildLookup::NotFound | ChildLookup::Special(_)) => {
                return Err(DriverError::ObjectPathNotFound);
            }
            Err(error) => return Err(error),
        };
        let (parent, stored_name, child_node) = child.into_parts();
        if &stored_name != lookup.requested() {
            aliases.record(parent, component.name(), &stored_name)?;
        }
        let child_location = OpenedLocation::DirectoryEntry {
            parent,
            name: stored_name,
        };
        ensure_location_openable(child_node, &child_location)?;
        if position == PathComponentPosition::Final
            && matches!(target_selection, CreateTargetSelection::ParentDirectory)
        {
            return Ok(CreateTargetLookup::ParentDirectory(
                ResolvedParentDirectory {
                    directory: parent_id,
                    location: parent_location.ok_or(DriverError::InternalInvariantViolation)?,
                    leaf: TargetDirectoryLeaf::Existing,
                },
            ));
        }
        let reparse_point = NodeSymlinkReparsePoint::load(read, child_node)?;
        if let Some(point) = reparse_point {
            match reparse_point_encounter(position, reparse_point_mode) {
                ReparsePointEncounter::Redirect => {
                    return Ok(CreateTargetLookup::ReparseSymlink {
                        point,
                        unparsed_path: component.unparsed_path(),
                    });
                }
                ReparsePointEncounter::OpenFinal => {
                    // An ext4 symlink does not record whether its target is a directory, so a
                    // trailing separator alone is no reason to refuse it.
                    if !matches!(child_node, NodeId::Symlink(_)) {
                        name.admit_leaf(ExistingLeafKind::of(child_node), requirement)?;
                    }
                    return Ok(CreateTargetLookup::Existing(
                        ResolvedNode {
                            node: child_node,
                            node_mode: OpenedNodeMode::ReparsePoint,
                            location: child_location,
                        },
                        aliases,
                    ));
                }
            }
        }
        if position == PathComponentPosition::Final {
            name.admit_leaf(ExistingLeafKind::of(child_node), requirement)?;
            return Ok(CreateTargetLookup::Existing(
                ResolvedNode {
                    node: child_node,
                    node_mode: OpenedNodeMode::Direct,
                    location: child_location,
                },
                aliases,
            ));
        }
        let NodeId::Directory(directory_id) = child_node else {
            return Err(DriverError::ObjectPathNotFound);
        };
        parent_location = Some(child_location);
        parent_id = directory_id;
    }

    Ok(CreateTargetLookup::Existing(
        ResolvedNode {
            node: NodeId::Directory(parent_id),
            node_mode: OpenedNodeMode::Direct,
            location: parent_location.ok_or(DriverError::InternalInvariantViolation)?,
        },
        aliases,
    ))
}

/// Position of one component in the original create name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PathComponentPosition {
    /// More path remains after this component.
    Intermediate,
    /// This is the final component supplied by the caller.
    Final,
}

/// Action required after a reparse point is encountered during path resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReparsePointEncounter {
    /// Return reparse data to the I/O Manager without opening an FCB/CCB.
    Redirect,
    /// Open the final reparse-point node itself.
    OpenFinal,
}

/// Selects Windows reparse behavior for one encountered path component.
const fn reparse_point_encounter(
    position: PathComponentPosition,
    mode: CreateReparsePointMode,
) -> ReparsePointEncounter {
    match (position, mode) {
        (PathComponentPosition::Intermediate, _)
        | (PathComponentPosition::Final, CreateReparsePointMode::ResolveFinalTarget) => {
            ReparsePointEncounter::Redirect
        }
        (PathComponentPosition::Final, CreateReparsePointMode::OpenFinalReparsePoint) => {
            ReparsePointEncounter::OpenFinal
        }
    }
}

/// Resolves one existing final node after applying reparse-point create semantics.
/// # Errors
///
/// Returns an error when reparse metadata cannot be loaded.
fn resolve_final_node(
    read: &mut impl CommittedReadPass,
    node: NodeId,
    (location, aliases): (OpenedLocation, OpenedAliases),
    reparse_point_mode: CreateReparsePointMode,
    unparsed_path: UnparsedPathLength,
) -> DriverResult<CreateTargetLookup> {
    let Some(point) = NodeSymlinkReparsePoint::load(read, node)? else {
        return Ok(CreateTargetLookup::Existing(
            ResolvedNode {
                node,
                node_mode: OpenedNodeMode::Direct,
                location,
            },
            aliases,
        ));
    };
    match reparse_point_encounter(PathComponentPosition::Final, reparse_point_mode) {
        ReparsePointEncounter::Redirect => Ok(CreateTargetLookup::ReparseSymlink {
            point,
            unparsed_path,
        }),
        ReparsePointEncounter::OpenFinal => Ok(CreateTargetLookup::Existing(
            ResolvedNode {
                node,
                node_mode: OpenedNodeMode::ReparsePoint,
                location,
            },
            aliases,
        )),
    }
}

impl ResolvedNode {
    /// Revalidates the exact namespace identity and reparse interpretation against committed state.
    /// # Errors
    ///
    /// Returns storage or metadata errors, or the private retry status when identity changed.
    pub(super) fn revalidate(&self, read: &mut impl CommittedReadPass) -> DriverResult<()> {
        let location_matches = match &self.location {
            OpenedLocation::Root => {
                let _root = read.load_directory(DirectoryNodeId::ROOT)?;
                self.node == NodeId::Directory(DirectoryNodeId::ROOT)
            }
            OpenedLocation::DirectoryEntry { parent, name } => {
                matches!(
                    read.lookup_child(*parent, name)?,
                    ChildLookup::Found(child) if *child.node() == self.node
                )
            }
            OpenedLocation::FileReference(file_id) => {
                let current = read.load_inode_metadata(file_id.inode())?;
                current.node() == self.node && WindowsFileId::of(current) == *file_id
            }
        };
        let current_mode = if NodeSymlinkReparsePoint::load(read, self.node)?.is_some() {
            OpenedNodeMode::ReparsePoint
        } else {
            OpenedNodeMode::Direct
        };
        if !location_matches || current_mode != self.node_mode {
            return Err(DriverError::PlanRevalidationRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
mod tests {
    use super::*;

    use crate::irp::ReceivedIrp;
    use alloc::vec::Vec;
    use wdk_sys::FILE_OBJECT;

    /// An empty namespace whose file-ID lookup records each attempt and fails.
    #[derive(Default)]
    struct EmptyNamespace {
        /// Records whether resolution submitted an inode lookup.
        inode_lookup_attempted: bool,
    }

    impl CommittedReadPass for EmptyNamespace {
        fn open_retained_link_identity(
            &mut self,
            _: DirectoryNodeId,
            _: &ext4_core::Ext4Name,
        ) -> ext4_core::Result<ext4_core::RetainedLinkIdentity> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn observe_node(&mut self, _: NodeId) -> ext4_core::Result<ext4_core::NodeObservation> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn child_access(
            &mut self,
            _: DirectoryNodeId,
            _: ext4_core::Ext4Security,
        ) -> ext4_core::Result<ext4_core::Ext4Access> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn load_file(
            &mut self,
            _: ext4_core::FileNodeId,
        ) -> ext4_core::Result<ext4_core::FileNode> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn load_directory(
            &mut self,
            _: DirectoryNodeId,
        ) -> ext4_core::Result<ext4_core::DirectoryNode> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn load_symlink(
            &mut self,
            _: ext4_core::SymlinkNodeId,
        ) -> ext4_core::Result<ext4_core::SymlinkNode> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn load_inode_metadata(
            &mut self,
            _: ext4_core::InodeId,
        ) -> ext4_core::Result<ext4_core::NodeMetadataSnapshot> {
            self.inode_lookup_attempted = true;
            Err(ext4_core::Error::DeviceIo)
        }

        fn read_xattrs(&mut self, _: NodeId) -> ext4_core::Result<ext4_core::XattrSet> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn read_xattr(
            &mut self,
            _: NodeId,
            _: &ext4_core::XattrName,
        ) -> ext4_core::Result<Option<ext4_core::XattrValue>> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn read_file(
            &mut self,
            _: ext4_core::FileNodeId,
            _: ext4_core::FileOffset,
            _: &mut [u8],
        ) -> ext4_core::Result<ext4_core::ReadBytes> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn read_symlink(&mut self, _: ext4_core::SymlinkNodeId) -> ext4_core::Result<Vec<u8>> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn next_directory_entry(
            &mut self,
            _: &mut ext4_core::DirectoryReader,
        ) -> ext4_core::Result<Option<ext4_core::ScannedDirectoryEntry>> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn read_hard_links(
            &mut self,
            _: ext4_core::HardLinkNodeId,
        ) -> ext4_core::Result<ext4_core::HardLinks> {
            Err(ext4_core::Error::DeviceIo)
        }

        fn lookup_child(
            &mut self,
            _: DirectoryNodeId,
            _: &Ext4Name,
        ) -> ext4_core::Result<ChildLookup> {
            Ok(ChildLookup::NotFound)
        }
    }

    #[test]
    fn missing_leaf_respects_disposition_after_traversal() -> DriverResult<()> {
        let leaf = "Cafe\u{301}-\u{1f4c1}.rs";
        let units: Vec<_> = leaf.encode_utf16().collect();
        let resolve_units = |units: &[u16],
                             disposition,
                             requirement,
                             target_selection,
                             traversal: DriverResult<()>| {
            resolve_path(
                CreatePathName::decode(units)?,
                CreatePathAnchor::VolumeRoot,
                LookupOptions {
                    names: &crate::namespace::NameIndex::default(),
                    disposition,
                    requirement,
                    name_case: NameCase::Exact,
                    reparse_point_mode: CreateReparsePointMode::ResolveFinalTarget,
                    target_selection,
                },
                &mut EmptyNamespace::default(),
                |_| Ok(()),
                |_, _| Ok(()),
                |_, _| traversal,
            )
        };
        let resolve = |disposition, target_selection, traversal| {
            resolve_units(
                &units,
                disposition,
                CreateTargetRequirement::Any,
                target_selection,
                traversal,
            )
        };
        let named = CreateTargetSelection::NamedObject;
        for disposition in [CreateDisposition::Open, CreateDisposition::Overwrite] {
            assert_eq!(
                resolve(disposition, named, Ok(())),
                Err(DriverError::ObjectNameNotFound)
            );
        }
        assert_eq!(
            resolve(
                CreateDisposition::Open,
                named,
                Err(DriverError::AccessDenied)
            ),
            Err(DriverError::AccessDenied)
        );
        for disposition in [
            CreateDisposition::Create,
            CreateDisposition::OpenIf,
            CreateDisposition::OverwriteIf,
            CreateDisposition::Supersede,
        ] {
            assert_eq!(
                resolve(disposition, named, Ok(())),
                Ok(CreateTargetLookup::Missing {
                    parent: DirectoryNodeId::ROOT,
                    name: Ext4Name::new(leaf.as_bytes())?,
                    aliases: OpenedAliases::new(),
                })
            );
        }
        assert_eq!(
            resolve(
                CreateDisposition::Open,
                CreateTargetSelection::ParentDirectory,
                Ok(())
            ),
            Ok(CreateTargetLookup::ParentDirectory(
                ResolvedParentDirectory {
                    directory: DirectoryNodeId::ROOT,
                    location: OpenedLocation::Root,
                    leaf: TargetDirectoryLeaf::Missing,
                }
            ))
        );

        let mut named_directory = units.clone();
        named_directory.push(UTF16_BACKSLASH);
        let missing = |requirement, disposition| {
            resolve_units(&named_directory, disposition, requirement, named, Ok(()))
        };
        for requirement in [
            CreateTargetRequirement::Any,
            CreateTargetRequirement::NonDirectory,
        ] {
            assert_eq!(
                missing(requirement, CreateDisposition::Open),
                Err(DriverError::ObjectNameNotFound)
            );
            for disposition in [CreateDisposition::Create, CreateDisposition::OpenIf] {
                assert_eq!(
                    missing(requirement, disposition),
                    Err(DriverError::NotADirectory)
                );
            }
        }
        assert!(matches!(
            missing(
                CreateTargetRequirement::Directory,
                CreateDisposition::Create
            ),
            Ok(CreateTargetLookup::Missing { .. })
        ));
        // A rename or link destination takes its kind from the source, not from this name.
        assert!(matches!(
            resolve_units(
                &named_directory,
                CreateDisposition::Open,
                CreateTargetRequirement::Any,
                CreateTargetSelection::ParentDirectory,
                Ok(())
            ),
            Ok(CreateTargetLookup::ParentDirectory(_))
        ));
        Ok(())
    }

    #[test]
    fn a_trailing_separator_names_only_a_directory() -> DriverResult<()> {
        use CreateTargetRequirement::{Any, Directory, NonDirectory};

        let decode = |name: &str| {
            let units: Vec<_> = name.encode_utf16().collect();
            CreatePathName::decode(&units)
        };
        for name in ["leaf\\", "\\parent\\leaf\\"] {
            let name = decode(name)?;
            for requirement in [Any, NonDirectory] {
                assert_eq!(
                    name.admit_leaf(ExistingLeafKind::NonDirectory, requirement),
                    Err(DriverError::NotADirectory)
                );
            }
            // Create options decide between a collision and not-a-directory.
            assert_eq!(
                name.admit_leaf(ExistingLeafKind::NonDirectory, Directory),
                Ok(())
            );
            for requirement in [Any, NonDirectory, Directory] {
                assert_eq!(
                    name.admit_leaf(ExistingLeafKind::Directory, requirement),
                    Ok(())
                );
            }
        }
        for name in ["leaf", "\\parent\\leaf"] {
            assert_eq!(
                decode(name)?.admit_leaf(ExistingLeafKind::NonDirectory, Any),
                Ok(())
            );
        }
        Ok(())
    }

    #[test]
    fn file_reference_rejects_parent_selection_before_inode_lookup() -> DriverResult<()> {
        let reference = CreateFileReference::decode(&[12, 0, 0, 0, 7, 0, 0, 0])?;
        let resolve = |target_selection, read: &mut EmptyNamespace| {
            NamespaceTarget(NamespaceName::FileReference(reference)).resolve(
                LookupOptions {
                    names: &crate::namespace::NameIndex::default(),
                    disposition: CreateDisposition::Open,
                    requirement: CreateTargetRequirement::Any,
                    name_case: NameCase::Exact,
                    reparse_point_mode: CreateReparsePointMode::ResolveFinalTarget,
                    target_selection,
                },
                read,
                |_| Ok(()),
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
        };
        let mut read = EmptyNamespace::default();
        assert_eq!(
            resolve(CreateTargetSelection::ParentDirectory, &mut read),
            Err(DriverError::InvalidParameter)
        );
        assert!(!read.inode_lookup_attempted);
        assert_eq!(
            resolve(CreateTargetSelection::NamedObject, &mut read),
            Err(DriverError::from(ext4_core::Error::DeviceIo))
        );
        assert!(read.inode_lookup_attempted);
        Ok(())
    }

    #[test]
    fn create_file_reference_decodes_inode_and_generation() {
        let reference = 0x0000_0007_0000_0003_u64;
        let decoded =
            CreateFileReference::decode(&reference.to_le_bytes()).map(CreateFileReference::file_id);
        assert_eq!(
            decoded.map(|id| (id.inode().as_u32(), id.as_u64())),
            Ok((3, reference))
        );
        let low = reference.to_le_bytes();
        let file_id_128: [u8; 16] =
            core::array::from_fn(|index| low.get(index).copied().unwrap_or(0));
        assert_eq!(
            CreateFileReference::decode(&file_id_128).map(CreateFileReference::file_id),
            decoded
        );
        assert_eq!(decoded.map(WindowsFileId::to_file_id_128), Ok(file_id_128));
    }

    #[test]
    fn create_file_reference_rejects_invalid_or_unsupported_wire_forms() {
        let zero_inode = (u64::from(u32::MAX) + 1).to_le_bytes();
        assert_eq!(
            CreateFileReference::decode(&zero_inode),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            CreateFileReference::decode(&[0_u8; 16]),
            Err(DriverError::InvalidParameter)
        );

        let mut beyond_published = [0_u8; 16];
        beyond_published[0] = 3;
        beyond_published[15] = 1;
        assert_eq!(
            CreateFileReference::decode(&beyond_published),
            Err(DriverError::ObjectNameNotFound)
        );
        assert_eq!(
            CreateFileReference::decode(&[]),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            CreateFileReference::decode(&[1_u8; 12]),
            Err(DriverError::NotSupported)
        );
    }

    #[test]
    fn file_reference_create_accepts_only_existing_opens() {
        assert_eq!(
            validate_file_reference_create(CreateDisposition::Open),
            Ok(())
        );
        assert_eq!(
            validate_file_reference_create(CreateDisposition::Create),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            validate_file_reference_create(CreateDisposition::OpenIf),
            Err(DriverError::InvalidParameter)
        );
    }

    #[test]
    fn uncertain_quota_allows_only_direct_volume_recovery() -> DriverResult<()> {
        let root = CreateTarget::Namespace(NamespaceTarget(NamespaceName::Path {
            name: CreatePathName::decode(&[UTF16_BACKSLASH])?,
            anchor: CreatePathAnchor::VolumeRoot,
        }));
        let recovery = CreateQuotaAdmission::DirectVolumeOnly;
        recovery.check(Some(&CreateTarget::Volume))?;
        assert_eq!(recovery.check(Some(&root)), Err(DriverError::DeviceBusy));
        assert_eq!(recovery.check(None), Err(DriverError::DeviceBusy));
        CreateQuotaAdmission::Normal.check(Some(&root))?;
        CreateQuotaAdmission::Normal.check(None)
    }

    #[test]
    fn volume_open_accepts_only_existing_open_disposition() {
        assert_eq!(validate_volume_open_create(CreateDisposition::Open), Ok(()));
        for disposition in [
            CreateDisposition::Create,
            CreateDisposition::OpenIf,
            CreateDisposition::Overwrite,
            CreateDisposition::OverwriteIf,
            CreateDisposition::Supersede,
        ] {
            assert_eq!(
                validate_volume_open_create(disposition),
                Err(DriverError::InvalidParameter)
            );
        }
    }

    #[test]
    fn create_path_name_decodes_absolute_relative_and_empty_names() {
        let absolute_units = [
            UTF16_BACKSLASH,
            UTF16_BACKSLASH,
            u16::from(b'd'),
            u16::from(b'i'),
            u16::from(b'r'),
            UTF16_BACKSLASH,
            u16::from(b'f'),
        ];
        let absolute = CreatePathName::decode(&absolute_units);
        assert!(absolute.is_ok());
        if let Ok(absolute) = absolute {
            assert_eq!(absolute.rooting(), CreateNameRooting::Absolute);
            assert_eq!(absolute.components().len(), 2);
            assert_eq!(
                absolute
                    .components()
                    .first()
                    .map(CreatePathComponent::name)
                    .map(WindowsName::utf16),
                Some([u16::from(b'd'), u16::from(b'i'), u16::from(b'r')].as_slice())
            );
            assert_eq!(
                absolute
                    .components()
                    .get(1)
                    .map(CreatePathComponent::name)
                    .map(WindowsName::utf16),
                Some([u16::from(b'f')].as_slice())
            );
            assert_eq!(
                absolute
                    .components()
                    .first()
                    .map(CreatePathComponent::unparsed_path),
                UnparsedPathLength::from_utf16_suffix(&[UTF16_BACKSLASH, u16::from(b'f')]).ok()
            );
            assert_eq!(
                absolute
                    .components()
                    .get(1)
                    .map(CreatePathComponent::unparsed_path),
                Some(UnparsedPathLength::ZERO)
            );
        }

        let relative_units = [u16::from(b'c'), u16::from(b'h'), u16::from(b'i')];
        let relative = CreatePathName::decode(&relative_units);
        assert!(relative.is_ok());
        if let Ok(relative) = relative {
            assert_eq!(relative.rooting(), CreateNameRooting::Relative);
            assert_eq!(relative.components().len(), 1);
            assert_eq!(
                relative
                    .components()
                    .first()
                    .map(CreatePathComponent::name)
                    .map(WindowsName::utf16),
                Some([u16::from(b'c'), u16::from(b'h'), u16::from(b'i')].as_slice())
            );
            assert_eq!(
                relative
                    .components()
                    .first()
                    .map(CreatePathComponent::unparsed_path),
                Some(UnparsedPathLength::ZERO)
            );
        }

        let empty = CreatePathName::decode(&[]);
        assert!(empty.is_ok());
        if let Ok(empty) = empty {
            assert_eq!(empty.rooting(), CreateNameRooting::Relative);
            assert!(empty.components().is_empty());
            assert!(empty.is_direct_volume_open());
        }

        let root_units = [UTF16_BACKSLASH];
        let root = CreatePathName::decode(&root_units);
        assert!(root.is_ok());
        if let Ok(root) = root {
            assert_eq!(root.rooting(), CreateNameRooting::Absolute);
            assert!(root.components().is_empty());
            assert!(!root.is_direct_volume_open());
        }
    }

    #[test]
    fn create_path_name_forgives_one_repeated_root_separator() {
        let file = CreatePathName::decode(&[UTF16_BACKSLASH, u16::from(b'f')]);
        assert!(file.is_ok());
        assert_eq!(
            CreatePathName::decode(&[UTF16_BACKSLASH, UTF16_BACKSLASH, u16::from(b'f')]),
            file
        );
        for units in [
            &[UTF16_BACKSLASH, UTF16_BACKSLASH, UTF16_BACKSLASH][..],
            &[
                UTF16_BACKSLASH,
                UTF16_BACKSLASH,
                UTF16_BACKSLASH,
                u16::from(b'f'),
            ],
        ] {
            assert_eq!(CreatePathName::decode(units), Err(DriverError::InvalidName));
        }
    }

    #[test]
    fn create_path_name_rejects_empty_inner_components() {
        let units = [
            u16::from(b'd'),
            UTF16_BACKSLASH,
            UTF16_BACKSLASH,
            u16::from(b'f'),
        ];
        assert_eq!(
            CreatePathName::decode(&units),
            Err(DriverError::InvalidName)
        );
    }

    #[test]
    fn deep_paths_keep_the_leaf_and_original_suffix_lengths() -> DriverResult<()> {
        let parents = "dir\\".repeat(512);
        let leaf = "終😀";
        let units: Vec<_> = parents.encode_utf16().chain(leaf.encode_utf16()).collect();
        let path = CreatePathName::decode(&units)?;
        let (last, directories) = path
            .components()
            .split_last()
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(directories.len(), 512);
        assert_eq!(last.name().utf16(), leaf.encode_utf16().collect::<Vec<_>>());
        assert_eq!(
            Ok(last.unparsed_path()),
            UnparsedPathLength::from_utf16_suffix(&[])
        );
        let first = directories
            .first()
            .ok_or(DriverError::InternalInvariantViolation)?;
        let suffix = units.get(3..).ok_or(DriverError::InvalidParameter)?;
        assert_eq!(
            Ok(first.unparsed_path()),
            UnparsedPathLength::from_utf16_suffix(suffix)
        );
        Ok(())
    }

    #[test]
    fn create_path_components_retain_component_specific_unparsed_suffixes() {
        let units = [
            u16::from(b'a'),
            UTF16_BACKSLASH,
            u16::from(b'b'),
            UTF16_BACKSLASH,
            u16::from(b'c'),
            UTF16_BACKSLASH,
        ];
        let path = CreatePathName::decode(&units);
        assert!(path.is_ok());
        let Ok(path) = path else {
            return;
        };

        let expected = [
            UnparsedPathLength::from_utf16_suffix(&[
                UTF16_BACKSLASH,
                u16::from(b'b'),
                UTF16_BACKSLASH,
                u16::from(b'c'),
                UTF16_BACKSLASH,
            ]),
            UnparsedPathLength::from_utf16_suffix(&[
                UTF16_BACKSLASH,
                u16::from(b'c'),
                UTF16_BACKSLASH,
            ]),
            UnparsedPathLength::from_utf16_suffix(&[UTF16_BACKSLASH]),
        ];
        assert_eq!(path.components().len(), expected.len());
        for (component, expected_suffix) in path.components().iter().zip(expected) {
            assert_eq!(Ok(component.unparsed_path()), expected_suffix);
        }
    }

    #[test]
    fn reparse_encounters_redirect_intermediate_and_respect_final_open_mode() {
        for mode in [
            CreateReparsePointMode::ResolveFinalTarget,
            CreateReparsePointMode::OpenFinalReparsePoint,
        ] {
            assert_eq!(
                reparse_point_encounter(PathComponentPosition::Intermediate, mode),
                ReparsePointEncounter::Redirect
            );
        }
        assert_eq!(
            reparse_point_encounter(
                PathComponentPosition::Final,
                CreateReparsePointMode::ResolveFinalTarget,
            ),
            ReparsePointEncounter::Redirect
        );
        assert_eq!(
            reparse_point_encounter(
                PathComponentPosition::Final,
                CreateReparsePointMode::OpenFinalReparsePoint,
            ),
            ReparsePointEncounter::OpenFinal
        );
    }

    #[test]
    fn empty_relative_name_reopens_any_related_object() -> DriverResult<()> {
        use CreateTargetSelection::{NamedObject, ParentDirectory};

        // A directory opened by its short name passes that spelling on to relative opens.
        let mut opened = OpenedAliases::new();
        opened.record(
            DirectoryNodeId::ROOT,
            &WindowsName::from_utf16(&"PARENT~1".encode_utf16().collect::<Vec<_>>())?,
            &Ext4Name::new(b"parent directory")?,
        )?;
        let relative = |mode, units: &[u16], selection| {
            NamespaceName::relative_to(
                NodeId::Directory(DirectoryNodeId::ROOT),
                mode,
                (&OpenedLocation::Root, &opened),
                CreatePathName::decode(units)?,
                selection,
            )
        };
        let reopened = Ok(NamespaceName::Reopened {
            node: NodeId::Directory(DirectoryNodeId::ROOT),
            location: OpenedLocation::Root,
            aliases: opened.try_copy()?,
        });
        let child = [u16::from(b'x')];
        assert_eq!(relative(OpenedNodeMode::Direct, &[], NamedObject), reopened);
        assert_eq!(
            relative(OpenedNodeMode::ReparsePoint, &[], NamedObject),
            reopened
        );
        assert_eq!(
            relative(OpenedNodeMode::Direct, &[], ParentDirectory),
            Err(DriverError::InvalidParameter)
        );
        assert_eq!(
            relative(OpenedNodeMode::ReparsePoint, &child, NamedObject),
            Err(DriverError::NotSupported)
        );
        assert_eq!(
            relative(OpenedNodeMode::Direct, &child, NamedObject)?,
            NamespaceName::Path {
                name: CreatePathName::decode(&child)?,
                anchor: CreatePathAnchor::OpenedDirectory {
                    id: DirectoryNodeId::ROOT,
                    location: None,
                    aliases: opened.try_copy()?,
                },
            }
        );
        Ok(())
    }

    #[test]
    fn related_link_capture_follows_the_selected_path_component() -> DriverResult<()> {
        use CreateTargetSelection::{NamedObject, ParentDirectory};

        let link = OpenedLocation::DirectoryEntry {
            parent: DirectoryNodeId::ROOT,
            name: Ext4Name::new(b"Related")?,
        };
        let a = u16::from(b'a');
        let b = u16::from(b'b');
        for (units, parent) in [
            (&[a][..], true),
            (&[a, UTF16_BACKSLASH][..], true),
            (&[a, UTF16_BACKSLASH, b][..], false),
            (&[a, UTF16_BACKSLASH, b, UTF16_BACKSLASH][..], false),
        ] {
            let path = CreatePathName::decode(units)?;
            for (selection, retain) in [(NamedObject, false), (ParentDirectory, parent)] {
                let captured = path.capture_related_location(selection, &link)?;
                assert_eq!(captured.as_ref(), retain.then_some(&link));
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "the live stack fixtures satisfy ReceivedIrp's raw dispatch-pair contract"
    )]
    fn relative_name_decoding_rejects_conflicting_absolute_related_object() {
        let vcb = NonNull::<VolumeControlBlock>::dangling();
        let mut related = FILE_OBJECT::default();
        let create = FILE_OBJECT {
            RelatedFileObject: core::ptr::addr_of_mut!(related),
            ..FILE_OBJECT::default()
        };
        let mut create = create;
        let mut device = wdk_sys::DEVICE_OBJECT::default();
        let mut stack = wdk_sys::IO_STACK_LOCATION {
            FileObject: core::ptr::addr_of_mut!(create),
            ..wdk_sys::IO_STACK_LOCATION::default()
        };
        let mut irp = wdk_sys::IRP::default();
        irp.Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation = core::ptr::addr_of_mut!(stack);
        let mut received = unsafe {
            // SAFETY: Both stack-local fixtures remain live through the active decode operation.
            ReceivedIrp::decode(
                core::ptr::addr_of_mut!(device),
                core::ptr::addr_of_mut!(irp),
            )
        };
        assert!(received.is_ok());
        let decoded = received.as_mut().map(|received| {
            received.with_active(|active| {
                let file_object =
                    UninitializedFileObject::decode(active.current_stack()?.file_object()?)?;
                let name = CreatePathName::decode(&[UTF16_BACKSLASH])?;
                NamespaceName::decode_path(
                    &file_object,
                    vcb,
                    name,
                    CreateTargetSelection::NamedObject,
                )
            })
        });

        assert_eq!(
            decoded.ok().and_then(Result::err),
            Some(DriverError::InvalidParameter)
        );
    }
}
