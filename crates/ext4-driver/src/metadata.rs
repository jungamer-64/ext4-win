//! Windows inode projections and the private xattr encoding boundary.

use crate::kernel::name_expression::NameCase;
use crate::kernel::status::{DriverError, DriverResult};
use crate::memory;
use crate::request::DriverMutationPass;
use ext4_core::{
    CommittedReadPass, DirectoryNodeId, Ext4LinkCount, Ext4Security, Ext4Times, FileAllocationSize,
    FileSize, InodeGeneration, InodeId, NodeDataPolicy, NodeId, SymlinkTarget, TransactionNode,
    XattrName, XattrNamespace, XattrSet, XattrValue,
};

/// Windows file reference naming one ext4 inode allocation.
///
/// The low 32 bits carry the inode number and the high 32 bits its `i_generation`. A reference
/// retained across deletion therefore names no file once the inode number is reused, instead of
/// opening the new allocation. `FILE_ID_128` carries the same value with a zero high half.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowsFileId {
    /// Reusable inode number.
    inode: InodeId,
    /// Allocation incarnation of `inode`.
    generation: InodeGeneration,
}

impl WindowsFileId {
    /// Identifies the allocation observed by one coherent inode snapshot.
    pub(crate) const fn of(inode: ext4_core::NodeMetadataSnapshot) -> Self {
        Self::from_inode(inode.node().inode(), inode.generation())
    }

    /// Encodes an inode allocation that has already been authenticated.
    pub(crate) const fn from_inode(inode: InodeId, generation: InodeGeneration) -> Self {
        Self { inode, generation }
    }

    /// Decodes an 8-byte Windows file reference.
    /// # Errors
    /// Returns invalid parameter when the inode field is zero, which no ext4 inode uses.
    pub(crate) fn from_u64(reference: u64) -> DriverResult<Self> {
        let [i0, i1, i2, i3, g0, g1, g2, g3] = reference.to_le_bytes();
        Ok(Self {
            inode: InodeId::try_from(u32::from_le_bytes([i0, i1, i2, i3]))
                .map_err(|_| DriverError::InvalidParameter)?,
            generation: InodeGeneration::from_u32(u32::from_le_bytes([g0, g1, g2, g3])),
        })
    }

    /// Inode whose current allocation must still carry this generation.
    pub(crate) const fn inode(self) -> InodeId {
        self.inode
    }

    /// 64-bit file reference used by `LARGE_INTEGER` and `ULONGLONG` file-id fields.
    pub(crate) fn as_u64(self) -> u64 {
        (u64::from(self.generation.as_u32()) << 32) | u64::from(self.inode.as_u32())
    }

    /// Little-endian `FILE_ID_128` bytes.
    pub(crate) fn to_file_id_128(self) -> [u8; 16] {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.as_u64().to_le_bytes();
        [b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0]
    }
}

/// Windows interpretation of one coherent ext4 inode/xattr observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowsNodeMetadata {
    /// Sole source for ext4 inode facts.
    inode: ext4_core::NodeMetadataSnapshot,
    /// In-EOF cache admission from the same inode and xattr publication.
    cached_write: bool,
    /// Validated Windows attribute overlay.
    attributes: WindowsAttributes,
    /// Authority of the read-only attribute on this volume.
    source: AttributeSource,
    /// Explicit Windows sparse policy, independent of holes in the ext4 data map.
    sparse: bool,
    /// Interpretation of the inode kind and validated private reparse xattr.
    reparse: WindowsReparsePoint,
}

/// Reparse classification exposed through Windows metadata queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WindowsReparsePoint {
    /// No Windows reparse interpretation applies.
    None,
    /// Native ext4 symbolic link or private Windows symbolic-link record.
    SymbolicLink,
}

impl WindowsNodeMetadata {
    /// Decodes only the private Windows attributes of an already coherent ext4 observation.
    /// # Errors
    /// Returns invalid private metadata or allocation failure while parsing a reparse target.
    pub(crate) fn from_ext4(
        inode: ext4_core::NodeMetadataSnapshot,
        xattrs: &XattrSet,
        source: AttributeSource,
    ) -> DriverResult<Self> {
        let attributes = WindowsOverlay::read_attributes(xattrs)?;
        let reparse = match inode.node() {
            NodeId::Symlink(_) => WindowsReparsePoint::SymbolicLink,
            NodeId::File(_) | NodeId::Directory(_) => {
                if WindowsSymlinkReparsePoint::lookup_in(xattrs)?.is_some() {
                    WindowsReparsePoint::SymbolicLink
                } else {
                    WindowsReparsePoint::None
                }
            }
        };
        Ok(Self {
            inode,
            cached_write: inode.permits_cached_write(xattrs),
            sparse: matches!(inode.node(), NodeId::File(_)) && sparse_marker(xattrs)?,
            attributes,
            source,
            reparse,
        })
    }
    /// Ext4 identity whose observation established this projection.
    pub(crate) const fn node(self) -> NodeId {
        self.inode.node()
    }

    /// Allocation generation from the same coherent inode observation, independent of its name.
    pub(crate) const fn allocation_generation(self) -> InodeGeneration {
        self.inode.generation()
    }

    /// Windows reference to the observed inode allocation.
    pub(crate) const fn file_id(self) -> WindowsFileId {
        WindowsFileId::of(self.inode)
    }
    /// Ext4 payload eligibility paired with the projected attributes.
    pub(crate) const fn data_policy(self) -> NodeDataPolicy {
        self.inode.data_policy()
    }
    /// Whether the Cache Manager can accept writes backed by the current inode layout.
    pub(crate) const fn permits_cached_write(self) -> bool {
        self.cached_write
    }
    /// Coherent logical payload length.
    pub(crate) const fn size(self) -> FileSize {
        self.inode.size()
    }
    /// Coherent physical allocation of the payload. Like NTFS, this leaves out the storage of
    /// the access policy and other attributes.
    pub(crate) const fn allocation_size(self) -> FileAllocationSize {
        FileAllocationSize::from_bytes(
            self.inode
                .allocation_size()
                .bytes()
                .saturating_sub(self.inode.attribute_allocation().bytes()),
        )
    }
    /// Coherent physical allocation charged for extended attributes.
    pub(crate) const fn attribute_allocation(self) -> FileAllocationSize {
        self.inode.attribute_allocation()
    }
    /// Coherent POSIX ownership and mode.
    pub(crate) const fn security(self) -> Ext4Security {
        self.inode.security()
    }
    /// Coherent ext4 timestamps.
    pub(crate) const fn times(self) -> Ext4Times {
        self.inode.times()
    }
    /// Coherent live namespace link count.
    pub(crate) const fn links_count(self) -> Ext4LinkCount {
        self.inode.links_count()
    }
    /// Private Windows attribute bits.
    pub(crate) const fn windows_attributes(self) -> WindowsAttributes {
        self.attributes
    }
    /// Windows reparse classification.
    pub(crate) const fn reparse_point(self) -> WindowsReparsePoint {
        self.reparse
    }
    /// Authority of the read-only attribute on this volume.
    pub(crate) const fn attribute_source(self) -> AttributeSource {
        self.source
    }
    /// Complete Windows file-attribute projection, including inode kind.
    pub(crate) fn windows_file_attributes(self) -> u32 {
        let mut attributes = self.attributes.bits();
        if self.source == AttributeSource::Mode {
            attributes &= !WindowsAttributes::READONLY;
            if self.inode.security().permissions().as_u16() & 0o222 == 0 {
                attributes |= WindowsAttributes::READONLY;
            }
        }
        if matches!(self.inode.node(), NodeId::Directory(_)) {
            attributes |= wdk_sys::FILE_ATTRIBUTE_DIRECTORY;
        }
        if self.sparse {
            attributes |= wdk_sys::FILE_ATTRIBUTE_SPARSE_FILE;
        }
        if self.reparse == WindowsReparsePoint::SymbolicLink {
            attributes |= wdk_sys::FILE_ATTRIBUTE_REPARSE_POINT;
        }
        if attributes == 0 {
            wdk_sys::FILE_ATTRIBUTE_NORMAL
        } else {
            attributes
        }
    }
}

/// Reads Windows metadata from one committed pass without retaining the pass across suspension.
/// # Errors
/// Returns ext4 observation, private metadata decoding or allocation failures.
pub(crate) fn load_node_metadata(
    read: &mut impl CommittedReadPass,
    node: NodeId,
    source: AttributeSource,
) -> DriverResult<WindowsNodeMetadata> {
    let inode = read.load_node_metadata(node)?;
    WindowsNodeMetadata::from_ext4(inode, &read.read_xattrs(node)?, source)
}

/// Prepares a Windows projection from the latest uncommitted ext4 inode and xattrs.
/// # Errors
/// Returns staged observation, private metadata decoding or allocation failures.
pub(crate) fn staged_node_metadata(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    source: AttributeSource,
) -> DriverResult<WindowsNodeMetadata> {
    let inode = mutation.staged_node_metadata(node)?;
    WindowsNodeMetadata::from_ext4(inode, &mutation.staged_xattrs(node)?, source)
}

/// Reads the private Windows symbolic-link record from a committed pass.
/// # Errors
/// Returns xattr storage, private metadata decoding or allocation failures.
pub(crate) fn read_symlink(
    read: &mut impl CommittedReadPass,
    node: NodeId,
) -> DriverResult<Option<WindowsSymlinkReparsePoint>> {
    read.read_xattr(node, &WindowsSymlinkReparsePoint::xattr_name()?)?
        .as_ref()
        .map(WindowsSymlinkReparsePoint::parse)
        .transpose()
}

/// Authority of the Windows read-only attribute, fixed by the volume's access model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AttributeSource {
    /// A file is read-only when its mode grants write access to nobody.
    Mode,
    /// The private attribute overlay alone decides; the mode belongs to Linux.
    Overlay,
}

/// File attributes stored beside the inode. The read-only bit is authoritative only under
/// `AttributeSource::Overlay`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowsAttributes(u32);

impl WindowsAttributes {
    /// No Windows-only attributes are attached to the inode.
    pub(crate) const NONE: Self = Self(0);
    /// Windows read-only attribute.
    pub(crate) const READONLY: u32 = 0x0000_0001;
    /// Windows hidden attribute.
    pub(crate) const HIDDEN: u32 = 0x0000_0002;
    /// Windows system attribute.
    pub(crate) const SYSTEM: u32 = 0x0000_0004;
    /// Windows archive attribute.
    pub(crate) const ARCHIVE: u32 = 0x0000_0020;
    /// Windows temporary-storage attribute.
    pub(crate) const TEMPORARY: u32 = 0x0000_0100;
    /// Windows offline-storage attribute.
    pub(crate) const OFFLINE: u32 = 0x0000_1000;
    /// Windows not-content-indexed attribute.
    pub(crate) const NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
    /// Attribute mask stored in the ext4win overlay xattr, which is exactly the set that
    /// applications may assign directly.
    pub(crate) const SUPPORTED_MASK: u32 = Self::READONLY
        | Self::HIDDEN
        | Self::SYSTEM
        | Self::ARCHIVE
        | Self::TEMPORARY
        | Self::OFFLINE
        | Self::NOT_CONTENT_INDEXED;

    /// Creates a validated attribute set.
    ///
    /// # Errors
    /// Rejects any bit outside `SUPPORTED_MASK`, including attributes derived from the ext4
    /// node kind.
    pub(crate) fn new(value: u32) -> DriverResult<Self> {
        if value & !Self::SUPPORTED_MASK != 0 {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        Ok(Self(value))
    }

    /// Returns raw Windows attribute bits.
    #[must_use]
    pub(crate) const fn bits(self) -> u32 {
        self.0
    }
}

/// Windows-specific inode metadata isolated in `user.ext4win.*` xattrs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowsOverlay {
    /// Attributes not represented by POSIX owner/mode or ext4 inode kind.
    attributes: WindowsAttributes,
}

impl WindowsOverlay {
    /// Local name for the private Windows attribute overlay.
    const LOCAL_XATTR_NAME: &[u8] = b"ext4win.attributes";

    /// Little-endian 32-bit version preceding the attribute mask.
    const ATTRIBUTES_VERSION: u32 = 1;

    /// Creates overlay metadata.
    #[must_use]
    pub(crate) const fn new(attributes: WindowsAttributes) -> Self {
        Self { attributes }
    }

    /// Stores this Windows interpretation through the generic ext4 xattr mutation boundary.
    /// # Errors
    /// Returns serialization, allocation or ext4 mutation failures before acceptance.
    pub(crate) fn store(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        node: TransactionNode,
    ) -> DriverResult<()> {
        Ok(mutation.set_xattr(node, Self::attributes_xattr_name()?, self.to_xattr_value()?)?)
    }

    /// Returns the xattr name storing Windows attributes.
    ///
    /// # Errors
    /// Propagates validation or allocation failure while owning `user.ext4win.attributes`.
    pub(crate) fn attributes_xattr_name() -> DriverResult<XattrName> {
        Ok(XattrName::new(
            XattrNamespace::User,
            Self::LOCAL_XATTR_NAME,
        )?)
    }

    /// Reads the private Windows attributes, defaulting to no overlay if absent.
    /// # Errors
    /// Returns an error when the present attribute overlay is invalid.
    fn read_attributes(xattrs: &XattrSet) -> DriverResult<WindowsAttributes> {
        Ok(xattrs
            .get_by_components(XattrNamespace::User, Self::LOCAL_XATTR_NAME)
            .map(Self::parse)
            .transpose()?
            .map(Self::attributes)
            .unwrap_or(WindowsAttributes::NONE))
    }

    /// Returns Windows-specific attributes.
    #[must_use]
    pub(crate) const fn attributes(self) -> WindowsAttributes {
        self.attributes
    }

    /// Encodes `user.ext4win.attributes` as a version and mask, each a little-endian `u32`.
    ///
    /// # Errors
    /// Reports an inconsistent field layout or a failure to copy the eight-byte image into
    /// an owned xattr value.
    pub(crate) fn to_xattr_value(self) -> DriverResult<XattrValue> {
        Ok(XattrValue::new(&self.encode_attributes()?)?)
    }

    /// Samples the same persisted representation for ordinary and retained metadata.
    /// # Errors
    /// Returns an invalid fixed field layout before copying any encoded bytes.
    fn encode_attributes(self) -> DriverResult<[u8; 8]> {
        let mut bytes = [0_u8; 8];
        let (version, attributes) = bytes
            .split_at_mut_checked(4)
            .ok_or(DriverError::InternalInvariantViolation)?;
        memory::copy_exact(version, &Self::ATTRIBUTES_VERSION.to_le_bytes())?;
        memory::copy_exact(attributes, &self.attributes.bits().to_le_bytes())?;
        Ok(bytes)
    }

    /// Binds archive-on-write while preserving all other attributes of the removed file.
    /// # Errors
    /// Returns attribute encoding or allocation failure before any retained unlink is staged.
    pub(crate) fn retained_archive_attribute(
        current: WindowsAttributes,
    ) -> DriverResult<ext4_core::RetainedWriteAttribute> {
        let archive = Self::new(WindowsAttributes::new(
            current.bits() | WindowsAttributes::ARCHIVE,
        )?);
        Ok(ext4_core::RetainedWriteAttribute::new(
            Self::attributes_xattr_name()?,
            archive.to_xattr_value()?,
        )?)
    }

    /// Requires the owner to keep exactly the ordinary persisted archive overlay on writes.
    /// # Errors
    /// Refuses a portable no-attribute owner or an overlay without the archive bit.
    pub(crate) fn require_retained_archive(owner: &ext4_core::RetainedNode) -> DriverResult<()> {
        let value = owner
            .write_attribute(Self::LOCAL_XATTR_NAME)
            .ok_or(DriverError::NotSupported)?;
        if Self::parse(value)?.attributes().bits() & WindowsAttributes::ARCHIVE != 0 {
            Ok(())
        } else {
            Err(DriverError::NotSupported)
        }
    }

    /// Parses the version and mask stored in `user.ext4win.attributes`.
    ///
    /// # Errors
    /// Rejects a length other than eight bytes, an unsupported version or an invalid mask.
    pub(crate) fn parse(value: &XattrValue) -> DriverResult<Self> {
        let bytes = value.bytes();
        if bytes.len() != 8 {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let version = u32::from_le_bytes(
            bytes
                .get(0..4)
                .ok_or(DriverError::InvalidWindowsMetadata)?
                .try_into()
                .map_err(|_| DriverError::InvalidWindowsMetadata)?,
        );
        if version != Self::ATTRIBUTES_VERSION {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let attributes = u32::from_le_bytes(
            bytes
                .get(4..8)
                .ok_or(DriverError::InvalidWindowsMetadata)?
                .try_into()
                .map_err(|_| DriverError::InvalidWindowsMetadata)?,
        );
        Ok(Self {
            attributes: WindowsAttributes::new(attributes)?,
        })
    }
}

/// Windows symbolic-link reparse metadata isolated in a `user.ext4win.*` xattr.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WindowsSymlinkReparsePoint {
    /// Target interpreted by the Windows symbolic-link reparse handler.
    target: SymlinkTarget,
    /// Whether the target is relative to the reparse point's containing directory.
    relative: bool,
}

impl WindowsSymlinkReparsePoint {
    /// Local name for the private symbolic-link reparse record.
    const LOCAL_XATTR_NAME: &[u8] = b"ext4win.reparse.symlink";

    /// Version field for the ext4win symbolic-link reparse xattr.
    const VERSION: u32 = 1;
    /// Flag stored in the xattr when the target is relative.
    const RELATIVE_FLAG: u32 = 1;
    /// Bytes preceding the target in the xattr value.
    const XATTR_HEADER_SIZE: usize = 12;

    /// Creates Windows symbolic-link reparse metadata.
    #[must_use]
    pub(crate) const fn new(target: SymlinkTarget, relative: bool) -> Self {
        Self { target, relative }
    }

    /// Stores a Windows reparse record on a regular file or directory.
    /// # Errors
    /// Returns a native-symlink conflict, invalid encoding, allocation or ext4 mutation failure.
    pub(crate) fn store(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        node: TransactionNode,
    ) -> DriverResult<()> {
        if matches!(node.id(), NodeId::Symlink(_)) {
            return Err(DriverError::InvalidReparseData);
        }
        Ok(mutation.set_xattr(node, Self::xattr_name()?, self.to_xattr_value()?)?)
    }

    /// Removes a private reparse record after validating its complete staged value.
    /// # Errors
    /// Rejects a native symlink and propagates name allocation, staged read, decoding and
    /// removal errors. A missing record yields `None` without staging a removal.
    pub(crate) fn remove(
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        node: TransactionNode,
    ) -> DriverResult<Option<Self>> {
        if matches!(node.id(), NodeId::Symlink(_)) {
            return Err(DriverError::InvalidReparseData);
        }
        let name = Self::xattr_name()?;
        let xattrs = mutation.staged_xattrs(node.id())?;
        let point = xattrs.get(&name).map(Self::parse).transpose()?;
        drop(xattrs);
        if point.is_some() {
            mutation.remove_xattr(node, &name)?;
        }
        Ok(point)
    }

    /// Returns the symbolic-link target.
    #[must_use]
    pub(crate) const fn target(&self) -> &SymlinkTarget {
        &self.target
    }

    /// Returns whether the target is relative.
    #[must_use]
    pub(crate) const fn is_relative(&self) -> bool {
        self.relative
    }

    /// Returns the xattr name storing the reparse metadata.
    ///
    /// # Errors
    /// Propagates validation or allocation failure while owning `user.ext4win.reparse.symlink`.
    pub(crate) fn xattr_name() -> DriverResult<XattrName> {
        Ok(XattrName::new(
            XattrNamespace::User,
            Self::LOCAL_XATTR_NAME,
        )?)
    }

    /// Reads the private symbolic-link record from an already captured xattr set.
    /// # Errors
    /// Returns an error when the present reparse record is invalid or cannot be allocated.
    fn lookup_in(xattrs: &XattrSet) -> DriverResult<Option<Self>> {
        xattrs
            .get_by_components(XattrNamespace::User, Self::LOCAL_XATTR_NAME)
            .map(Self::parse)
            .transpose()
    }

    /// Serializes this reparse point to its private xattr value.
    ///
    /// # Errors
    /// Returns an error when storage cannot be allocated or the target cannot
    /// be represented by the xattr payload.
    pub(crate) fn to_xattr_value(&self) -> DriverResult<XattrValue> {
        let target = self.target.bytes();
        let target_length =
            u32::try_from(target.len()).map_err(|_| DriverError::InvalidWindowsMetadata)?;
        let total_length = Self::XATTR_HEADER_SIZE
            .checked_add(target.len())
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        if total_length > XattrValue::MAX_BYTES {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let mut bytes = memory::try_repeated_vec(0_u8, total_length)?;
        memory::copy_exact(
            bytes
                .get_mut(0..4)
                .ok_or(DriverError::InvalidWindowsMetadata)?,
            &Self::VERSION.to_le_bytes(),
        )?;
        let flags = if self.relative {
            Self::RELATIVE_FLAG
        } else {
            0
        };
        memory::copy_exact(
            bytes
                .get_mut(4..8)
                .ok_or(DriverError::InvalidWindowsMetadata)?,
            &flags.to_le_bytes(),
        )?;
        memory::copy_exact(
            bytes
                .get_mut(8..12)
                .ok_or(DriverError::InvalidWindowsMetadata)?,
            &target_length.to_le_bytes(),
        )?;
        memory::copy_exact(
            bytes
                .get_mut(Self::XATTR_HEADER_SIZE..total_length)
                .ok_or(DriverError::InvalidWindowsMetadata)?,
            target,
        )?;
        Ok(XattrValue::from_owned(bytes)?)
    }

    /// Parses the private `user.ext4win.reparse.symlink` xattr value.
    ///
    /// # Errors
    /// Returns an error when the payload version, flags, length, or target is invalid.
    pub(crate) fn parse(value: &XattrValue) -> DriverResult<Self> {
        let bytes = value.bytes();
        if bytes.len() < Self::XATTR_HEADER_SIZE {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let version = decode_xattr_u32(bytes, 0)?;
        if version != Self::VERSION {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let flags = decode_xattr_u32(bytes, 4)?;
        if flags & !Self::RELATIVE_FLAG != 0 {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let target_length = usize::try_from(decode_xattr_u32(bytes, 8)?)
            .map_err(|_| DriverError::InvalidWindowsMetadata)?;
        let expected_length = Self::XATTR_HEADER_SIZE
            .checked_add(target_length)
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        if bytes.len() != expected_length {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        let target_bytes = bytes
            .get(Self::XATTR_HEADER_SIZE..)
            .ok_or(DriverError::InvalidWindowsMetadata)?;
        let target = match SymlinkTarget::new(target_bytes) {
            Ok(target) => target,
            Err(ext4_core::Error::InvalidName) => return Err(DriverError::InvalidWindowsMetadata),
            Err(error) => return Err(error.into()),
        };
        Ok(Self::new(target, flags & Self::RELATIVE_FLAG != 0))
    }
}

/// Windows comparison applied to names resolved inside one directory.
///
/// ext4 casefold is authoritative when present, including when Linux also left the Windows
/// marker on the inode. Otherwise the `user.ext4win.case_sensitive` marker selects strict
/// comparison; unmarked directories let each request choose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryNameComparison {
    /// ext4 compares names with the mounted encoding's case folding.
    Casefold,
    /// `FileCaseSensitiveInformation` marked the directory: Windows lookups never fall back to a
    /// case-insensitive or short-name match, whatever the request asked for.
    CaseSensitive,
    /// An exact ext4 spelling is tried first; a request without `SL_CASE_SENSITIVE` may then match
    /// case-insensitively or by short name.
    CallerSelected,
}

impl DirectoryNameComparison {
    /// Combines the ext4 comparison with the Windows marker read from the same inode.
    pub(crate) const fn from_parts(
        casefold: ext4_core::DirectoryCasefold,
        marker: Option<WindowsCaseSensitiveDirectory>,
    ) -> Self {
        match (casefold, marker) {
            (ext4_core::DirectoryCasefold::Enabled, _) => Self::Casefold,
            (ext4_core::DirectoryCasefold::Disabled, Some(WindowsCaseSensitiveDirectory)) => {
                Self::CaseSensitive
            }
            (ext4_core::DirectoryCasefold::Disabled, None) => Self::CallerSelected,
        }
    }

    /// Reads the inode facts that select one directory's comparison, without interpreting them.
    /// # Errors
    /// Propagates directory load, marker-name allocation or xattr read failures.
    pub(crate) fn observe(
        read: &mut impl CommittedReadPass,
        directory: DirectoryNodeId,
    ) -> ext4_core::Result<(ext4_core::DirectoryCasefold, Option<XattrValue>)> {
        let casefold = read.load_directory(directory)?.casefold();
        let marker = read.read_xattr(
            NodeId::Directory(directory),
            &XattrName::new(
                XattrNamespace::User,
                WindowsCaseSensitiveDirectory::XATTR_LOCAL_NAME,
            )?,
        )?;
        Ok((casefold, marker))
    }

    /// Interprets facts returned by [`Self::observe`].
    /// # Errors
    /// Returns invalid Windows metadata for a malformed marker.
    pub(crate) fn decode(
        casefold: ext4_core::DirectoryCasefold,
        marker: Option<&XattrValue>,
    ) -> DriverResult<Self> {
        let marker = marker
            .map(WindowsCaseSensitiveDirectory::parse)
            .transpose()?;
        Ok(Self::from_parts(casefold, marker))
    }

    /// Observes and interprets one directory's comparison from a single read pass.
    /// # Errors
    /// Returns directory load, xattr read or malformed marker failures.
    pub(crate) fn load(
        read: &mut impl CommittedReadPass,
        directory: DirectoryNodeId,
    ) -> DriverResult<Self> {
        let casefold = read.load_directory(directory)?.casefold();
        let xattrs = read.read_xattrs(NodeId::Directory(directory))?;
        let marker = xattrs.get_by_components(
            XattrNamespace::User,
            WindowsCaseSensitiveDirectory::XATTR_LOCAL_NAME,
        );
        Self::decode(casefold, marker)
    }

    /// Comparison actually applied to a request that asked for `requested`.
    pub(crate) const fn select(self, requested: NameCase) -> NameCase {
        match self {
            Self::CaseSensitive => NameCase::Exact,
            Self::Casefold | Self::CallerSelected => requested,
        }
    }
}

/// Marker recording that `FileCaseSensitiveInformation` made a directory case-sensitive.
///
/// The marker is Windows-only metadata in `user.ext4win.case_sensitive`; Linux neither honors nor
/// inherits it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowsCaseSensitiveDirectory;

impl WindowsCaseSensitiveDirectory {
    /// Version of the marker payload.
    const VERSION: u32 = 1;
    /// Local name of the marker in the `user` xattr namespace.
    const XATTR_LOCAL_NAME: &'static [u8] = b"ext4win.case_sensitive";

    /// Returns the xattr name storing the marker.
    /// # Errors
    /// Propagates validation or allocation failure while owning `user.ext4win.case_sensitive`.
    pub(crate) fn xattr_name() -> DriverResult<XattrName> {
        Ok(XattrName::new(
            XattrNamespace::User,
            Self::XATTR_LOCAL_NAME,
        )?)
    }

    /// Serializes the marker payload.
    /// # Errors
    /// Propagates failure to copy the four-byte version into an owned xattr value.
    pub(crate) fn to_xattr_value(self) -> DriverResult<XattrValue> {
        Ok(XattrValue::new(&Self::VERSION.to_le_bytes())?)
    }

    /// Parses the marker payload.
    /// # Errors
    /// Returns invalid Windows metadata for any length or version other than the current one.
    pub(crate) fn parse(value: &XattrValue) -> DriverResult<Self> {
        let bytes = value.bytes();
        if bytes.len() != core::mem::size_of::<u32>()
            || decode_xattr_u32(bytes, 0)? != Self::VERSION
        {
            return Err(DriverError::InvalidWindowsMetadata);
        }
        Ok(Self)
    }

    /// Marks a staged directory.
    /// # Errors
    /// Returns serialization, allocation or ext4 mutation failures before acceptance.
    pub(crate) fn store(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        node: TransactionNode,
    ) -> DriverResult<()> {
        Ok(mutation.set_xattr(node, Self::xattr_name()?, self.to_xattr_value()?)?)
    }

    /// Removes the marker from a staged directory.
    /// # Errors
    /// The marker name may fail to allocate. Propagates xattr removal and inode update
    /// errors even when the marker was not present.
    pub(crate) fn remove(
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        node: TransactionNode,
    ) -> DriverResult<()> {
        mutation.remove_xattr(node, &Self::xattr_name()?)?;
        Ok(())
    }
}

/// A missing private DWORD projects to zero. Zero is never persisted.
/// # Errors
/// A persisted word must be nonzero and exactly four bytes.
fn private_word(xattrs: &XattrSet, key: &XattrName) -> DriverResult<u32> {
    decode_private_word(xattrs.get(key))
}

/// Decodes the optional private DWORD shared by owned and borrowed name lookups.
/// # Errors
/// A persisted word must be nonzero and exactly four bytes.
fn decode_private_word(value: Option<&XattrValue>) -> DriverResult<u32> {
    let Some(value) = value else {
        return Ok(0);
    };
    let bytes = value
        .bytes()
        .try_into()
        .map_err(|_| DriverError::InvalidWindowsMetadata)?;
    let raw = u32::from_le_bytes(bytes);
    if raw == 0 {
        return Err(DriverError::InvalidWindowsMetadata);
    }
    Ok(raw)
}

/// Avoids issuing a remove for an absent marker and preserves the original change time on no-op.
/// # Errors
/// Propagates failures reading or decoding the staged word. On a change, selecting
/// the node, encoding a nonzero value or staging the xattr edit can also fail.
fn set_private_word(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    node: NodeId,
    key: XattrName,
    value: u32,
) -> DriverResult<()> {
    if private_word(&mutation.staged_xattrs(node)?, &key)? == value {
        return Ok(());
    }
    let selected = mutation.node(node)?;
    if value == 0 {
        mutation.remove_xattr(selected, &key)?;
    } else {
        mutation.set_xattr(selected, key, XattrValue::new(&value.to_le_bytes())?)?;
    }
    Ok(())
}

/// Checked Windows folder classification. Zero removes the inheritance source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KnownFolder(u32);

impl KnownFolder {
    /// Rejects reserved values before staging metadata.
    /// # Errors
    /// Only the native classification range 0 through 7 is accepted.
    pub(crate) fn decode(value: u32) -> DriverResult<Self> {
        if value > 7 {
            return Err(DriverError::InvalidParameter);
        }
        Ok(Self(value))
    }

    /// Native FILE_KNOWN_FOLDER_TYPE value.
    pub(crate) const fn raw(self) -> u32 {
        self.0
    }

    /// Directory-local classification, copied only at creation.
    /// # Errors
    /// Propagates ext4 name construction failure for the private directory key.
    fn key() -> DriverResult<XattrName> {
        Ok(XattrName::new(
            XattrNamespace::User,
            b"ext4win.known_folder",
        )?)
    }

    /// Non-directories never participate in directory inheritance.
    /// # Errors
    /// An unreadable or out-of-range directory classification prevents inheritance.
    pub(crate) fn load(read: &mut impl CommittedReadPass, node: NodeId) -> DriverResult<Self> {
        match node {
            NodeId::Directory(_) => Self::from_xattrs(&read.read_xattrs(node)?),
            NodeId::File(_) | NodeId::Symlink(_) => Ok(Self(0)),
        }
    }

    /// Decodes a directory's classification from its already observed attributes.
    /// # Errors
    /// An unreadable or out-of-range classification is invalid stored metadata.
    pub(crate) fn from_xattrs(xattrs: &XattrSet) -> DriverResult<Self> {
        let value = private_word(xattrs, &Self::key()?)?;
        Self::decode(value).map_err(|_| DriverError::InvalidWindowsMetadata)
    }

    /// Stores the classification alongside the directory's other creation or metadata edits.
    /// # Errors
    /// Propagates xattr capacity and directory edit failures.
    pub(crate) fn store(
        self,
        mutation: &mut DriverMutationPass<'_, '_, '_>,
        directory: DirectoryNodeId,
    ) -> DriverResult<()> {
        set_private_word(mutation, NodeId::Directory(directory), Self::key()?, self.0)
    }
}

/// Local name for the private Windows sparse policy.
const SPARSE_LOCAL_NAME: &[u8] = b"ext4win.sparse";

/// File-local sparse policy cannot be changed through the ordinary attribute mask.
/// # Errors
/// Returns name construction failure for the private allocation policy key.
fn sparse_key() -> DriverResult<XattrName> {
    Ok(XattrName::new(XattrNamespace::User, SPARSE_LOCAL_NAME)?)
}

/// Rejects unknown sparse encodings before they can authorize releasing file blocks.
/// # Errors
/// Only absence and the four-byte marker value one are valid.
fn sparse_marker(xattrs: &XattrSet) -> DriverResult<bool> {
    match decode_private_word(xattrs.get_by_components(XattrNamespace::User, SPARSE_LOCAL_NAME))? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DriverError::InvalidWindowsMetadata),
    }
}

/// Publishes the marker with the corresponding allocation changes.
/// # Errors
/// Propagates allocation-policy xattr admission and removal failures.
pub(crate) fn set_sparse(
    mutation: &mut DriverMutationPass<'_, '_, '_>,
    file: ext4_core::FileNodeId,
    enabled: bool,
) -> DriverResult<()> {
    set_private_word(
        mutation,
        NodeId::File(file),
        sparse_key()?,
        u32::from(enabled),
    )
}

/// Decodes one fixed-width little-endian field from a reparse xattr payload.
/// # Errors
///
/// Returns an error when the requested field lies outside the xattr payload.
fn decode_xattr_u32(bytes: &[u8], offset: usize) -> DriverResult<u32> {
    let end = offset
        .checked_add(core::mem::size_of::<u32>())
        .ok_or(DriverError::InvalidWindowsMetadata)?;
    let field = bytes
        .get(offset..end)
        .ok_or(DriverError::InvalidWindowsMetadata)?;
    Ok(u32::from_le_bytes(
        field
            .try_into()
            .map_err(|_| DriverError::InvalidWindowsMetadata)?,
    ))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
mod tests {
    use alloc::vec;

    use crate::kernel::status::DriverError;
    use ext4_core::SymlinkTarget;
    use ext4_core::XattrValue;

    use super::{
        DirectoryNameComparison, WindowsAttributes, WindowsCaseSensitiveDirectory, WindowsOverlay,
        WindowsSymlinkReparsePoint,
    };
    use crate::kernel::name_expression::NameCase;
    use ext4_core::DirectoryCasefold;

    #[test]
    fn case_sensitive_marker_round_trips_and_rejects_other_payloads() {
        let value = WindowsCaseSensitiveDirectory.to_xattr_value();
        assert_eq!(
            value.as_ref().map(XattrValue::bytes),
            Ok([1_u8, 0, 0, 0].as_slice())
        );
        if let Ok(value) = value {
            assert_eq!(
                WindowsCaseSensitiveDirectory::parse(&value),
                Ok(WindowsCaseSensitiveDirectory)
            );
        }
        for bytes in [
            &[][..],
            &[1, 0, 0][..],
            &[2, 0, 0, 0][..],
            &[1, 0, 0, 0, 0][..],
        ] {
            let value = XattrValue::new(bytes);
            assert!(value.is_ok());
            if let Ok(value) = value {
                assert_eq!(
                    WindowsCaseSensitiveDirectory::parse(&value),
                    Err(DriverError::InvalidWindowsMetadata)
                );
                assert_eq!(
                    DirectoryNameComparison::decode(DirectoryCasefold::Enabled, Some(&value)),
                    Err(DriverError::InvalidWindowsMetadata)
                );
            }
        }
    }

    #[test]
    fn directory_comparison_prefers_casefold_and_marks_strict_directories() {
        let marker = Some(WindowsCaseSensitiveDirectory);
        assert_eq!(
            DirectoryNameComparison::from_parts(DirectoryCasefold::Enabled, marker),
            DirectoryNameComparison::Casefold
        );
        assert_eq!(
            DirectoryNameComparison::from_parts(DirectoryCasefold::Disabled, marker),
            DirectoryNameComparison::CaseSensitive
        );
        assert_eq!(
            DirectoryNameComparison::from_parts(DirectoryCasefold::Disabled, None),
            DirectoryNameComparison::CallerSelected
        );
        for requested in [NameCase::Exact, NameCase::Insensitive] {
            assert_eq!(
                DirectoryNameComparison::CaseSensitive.select(requested),
                NameCase::Exact
            );
            assert_eq!(
                DirectoryNameComparison::Casefold.select(requested),
                requested
            );
            assert_eq!(
                DirectoryNameComparison::CallerSelected.select(requested),
                requested
            );
        }
    }

    #[test]
    fn fixed_metadata_lookups_preserve_absent_and_present_values() {
        use ext4_core::{XattrName, XattrNamespace, XattrSet};

        let result = (|| -> super::DriverResult<()> {
            let empty = XattrSet::empty();
            assert_eq!(
                WindowsOverlay::read_attributes(&empty)?,
                WindowsAttributes::NONE
            );
            assert_eq!(WindowsSymlinkReparsePoint::lookup_in(&empty)?, None);
            assert!(!super::sparse_marker(&empty)?);

            let attributes = WindowsAttributes::new(WindowsAttributes::HIDDEN)?;
            let other_attributes = WindowsAttributes::new(WindowsAttributes::ARCHIVE)?;
            let reparse =
                WindowsSymlinkReparsePoint::new(SymlinkTarget::new(b"relative\\target")?, true);
            let xattrs = XattrSet::from_entries(vec![
                (
                    XattrName::new(XattrNamespace::Trusted, WindowsOverlay::LOCAL_XATTR_NAME)?,
                    WindowsOverlay::new(other_attributes).to_xattr_value()?,
                ),
                (
                    WindowsOverlay::attributes_xattr_name()?,
                    WindowsOverlay::new(attributes).to_xattr_value()?,
                ),
                (
                    WindowsSymlinkReparsePoint::xattr_name()?,
                    reparse.to_xattr_value()?,
                ),
                (super::sparse_key()?, XattrValue::new(&1_u32.to_le_bytes())?),
            ])?;
            assert_eq!(WindowsOverlay::read_attributes(&xattrs)?, attributes);
            assert_eq!(
                WindowsSymlinkReparsePoint::lookup_in(&xattrs)?,
                Some(reparse)
            );
            assert!(super::sparse_marker(&xattrs)?);
            Ok(())
        })();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn windows_overlay_round_trips_supported_attributes() {
        let attributes =
            WindowsAttributes::new(WindowsAttributes::HIDDEN | WindowsAttributes::ARCHIVE);
        if let Ok(attributes) = attributes {
            let overlay = WindowsOverlay::new(attributes);
            let value = overlay.to_xattr_value();
            if let Ok(value) = value {
                assert_eq!(WindowsOverlay::parse(&value), Ok(overlay));
            }
        }
    }

    #[test]
    fn windows_overlay_rejects_attributes_derived_from_the_inode() {
        for derived in [
            wdk_sys::FILE_ATTRIBUTE_DIRECTORY,
            wdk_sys::FILE_ATTRIBUTE_SPARSE_FILE,
            wdk_sys::FILE_ATTRIBUTE_REPARSE_POINT,
        ] {
            assert!(WindowsAttributes::new(derived).is_err());
        }
    }

    #[test]
    fn windows_symlink_reparse_point_round_trips_target_and_relative_flag() {
        let target = SymlinkTarget::new(b"relative\\target");
        assert!(target.is_ok());
        let Ok(target) = target else {
            return;
        };
        let point = WindowsSymlinkReparsePoint::new(target, true);
        let value = point.to_xattr_value();
        assert!(value.is_ok());
        let Ok(value) = value else {
            return;
        };

        assert_eq!(WindowsSymlinkReparsePoint::parse(&value), Ok(point));
    }

    #[test]
    fn windows_symlink_reparse_point_rejects_invalid_xattr_payload() {
        let value = XattrValue::new(&[0_u8; 12]);
        assert!(value.is_ok());
        let Ok(value) = value else {
            return;
        };

        assert_eq!(
            WindowsSymlinkReparsePoint::parse(&value),
            Err(DriverError::InvalidWindowsMetadata)
        );
    }

    #[test]
    fn windows_symlink_reparse_point_rejects_target_larger_than_xattr_capacity() {
        let target = vec![b'a'; XattrValue::MAX_BYTES - 12 + 1];
        let target = SymlinkTarget::new(&target);
        assert!(target.is_ok());
        let Ok(target) = target else {
            return;
        };
        let point = WindowsSymlinkReparsePoint::new(target, false);

        assert_eq!(
            point.to_xattr_value(),
            Err(DriverError::InvalidWindowsMetadata)
        );
    }
}
