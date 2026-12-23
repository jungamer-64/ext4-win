#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use super::*;
use crate::request::file_info::test_support::*;
use alloc::vec;

#[test]
fn posix_birth_time_is_zero_only_when_missing() -> Result<(), DriverError> {
    let mut metadata = test_metadata(super::FileMetadataKind::File)
        .ok_or(DriverError::InternalInvariantViolation)?;
    let stamp = Ext4Timestamp::from_seconds(164);
    for (birth, expected) in [(Some(Ext4Timestamp::from_seconds(-9)), -9), (None, 0)] {
        metadata.times = Ext4Times::new(stamp, stamp, stamp, birth);
        let stat = metadata.linux_stat(crate::kernel::stream::StreamSizes::EMPTY)?;
        assert_eq!((stat.changed, stat.created), (164, expected));
    }
    Ok(())
}

#[test]
fn large_file_information_preserves_eof_and_inode_allocation_size() {
    let metadata = test_metadata(super::FileMetadataKind::File);
    assert!(metadata.is_some());
    let Some(mut metadata) = metadata else {
        return;
    };
    let eof = (1_u64 << 32) + 17;
    let allocation_size = 4096_u64;
    metadata.size = FileSize::from_bytes(eof);
    metadata.allocation_size = FileAllocationSize::from_bytes(allocation_size);
    let stream_sizes = ext4_core::ClusterSize::new(4_096)
        .map_err(DriverError::from)
        .and_then(|cluster| {
            crate::kernel::stream::StreamSizes::try_from_ext4(
                metadata.size,
                metadata.allocation_size,
                cluster,
            )
        });
    assert!(stream_sizes.is_ok());
    let Ok(stream_sizes) = stream_sizes else {
        return;
    };

    let mut standard = [0_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_INFORMATION>()];
    assert!(
        super::pack_standard_information(
            &mut standard,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            },
            stream_sizes
        )
        .is_ok()
    );
    assert_eq!(
        standard[core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, DeletePending)],
        0
    );
    assert!(
        super::pack_standard_information(
            &mut standard,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: true,
                pending_links: 1
            },
            stream_sizes
        )
        .is_ok()
    );
    assert_eq!(
        standard[core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, DeletePending)],
        1
    );
    assert_eq!(le_i64(&standard, 0), i64::try_from(allocation_size).ok());
    assert_eq!(le_i64(&standard, 8), i64::try_from(eof).ok());

    let mut network = [0_u8; core::mem::size_of::<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>()];
    assert!(super::pack_network_open_information(&mut network, metadata, stream_sizes).is_ok());
    assert_eq!(le_i64(&network, 32), i64::try_from(allocation_size).ok());
    assert_eq!(le_i64(&network, 40), i64::try_from(eof).ok());
    assert_eq!(
        crate::request::file_info::set::file_size_from_large_integer(wdk_sys::LARGE_INTEGER {
            QuadPart: i64::try_from(eof).unwrap_or(i64::MAX),
        }),
        Ok(FileSize::from_bytes(eof))
    );
}

#[test]
fn file_information_uses_stream_sizes_and_rejects_short_buffers() -> Result<(), DriverError> {
    let mut metadata = test_metadata(super::FileMetadataKind::File)
        .ok_or(DriverError::InternalInvariantViolation)?;
    metadata.size = FileSize::from_bytes(1);
    metadata.allocation_size = FileAllocationSize::from_bytes(512);
    let stream_sizes = crate::kernel::stream::StreamSizes::try_from_ext4(
        FileSize::from_bytes(8_193),
        FileAllocationSize::from_bytes(4_096),
        ext4_core::ClusterSize::new(4_096)?,
    )?;
    let mut standard = [0xA5; core::mem::size_of::<wdk_sys::FILE_STANDARD_INFORMATION>()];
    for length in 0..standard.len() {
        let short = standard
            .get_mut(..length)
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(
            super::pack_standard_information(
                short,
                metadata,
                crate::state::LinkDeletionInformation {
                    selected_pending: false,
                    pending_links: 0
                },
                stream_sizes
            ),
            Err(DriverError::BufferTooSmall)
        );
    }
    super::pack_standard_information(
        &mut standard,
        metadata,
        crate::state::LinkDeletionInformation {
            selected_pending: false,
            pending_links: 0,
        },
        stream_sizes,
    )?;
    assert_eq!(le_i64(&standard, 0), Some(4_096));
    assert_eq!(le_i64(&standard, 8), Some(8_193));

    let mut network = [0xA5; core::mem::size_of::<wdk_sys::FILE_NETWORK_OPEN_INFORMATION>()];
    for length in 0..network.len() {
        let short = network
            .get_mut(..length)
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(
            super::pack_network_open_information(short, metadata, stream_sizes),
            Err(DriverError::BufferTooSmall)
        );
    }
    super::pack_network_open_information(&mut network, metadata, stream_sizes)?;
    assert_eq!(le_i64(&network, 32), Some(4_096));
    assert_eq!(le_i64(&network, 40), Some(8_193));
    Ok(())
}

#[test]
fn standard_link_information_projects_link_lifecycle_and_node_kind() {
    let metadata = test_metadata(super::FileMetadataKind::File);
    assert!(metadata.is_some());
    let Some(mut metadata) = metadata else {
        return;
    };
    let three_links = Ext4LinkCount::new(3);
    assert!(three_links.is_ok());
    let Ok(three_links) = three_links else {
        return;
    };
    metadata.links_count = three_links;
    let size = core::mem::size_of::<wdk_sys::FILE_STANDARD_LINK_INFORMATION>();

    let mut live = vec![0_u8; size];
    assert_eq!(
        super::pack_standard_link_information(
            &mut live,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            }
        ),
        IrpCompletion::from_usize(size)
    );
    assert_eq!(
        le_u32(
            &live,
            core::mem::offset_of!(
                wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                NumberOfAccessibleLinks
            )
        ),
        Some(3)
    );
    assert_eq!(
        le_u32(
            &live,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks)
        ),
        Some(3)
    );
    assert_eq!(
        byte_at(
            &live,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, DeletePending)
        ),
        Some(0)
    );
    assert_eq!(
        byte_at(
            &live,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, Directory)
        ),
        Some(0)
    );

    let mut pending = vec![0_u8; size];
    assert_eq!(
        super::pack_standard_link_information(
            &mut pending,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: true,
                pending_links: 1
            }
        ),
        IrpCompletion::from_usize(size)
    );
    assert_eq!(
        le_u32(
            &pending,
            core::mem::offset_of!(
                wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                NumberOfAccessibleLinks
            )
        ),
        Some(2)
    );
    assert_eq!(
        le_u32(
            &pending,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks)
        ),
        Some(3)
    );
    assert_eq!(
        byte_at(
            &pending,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, DeletePending)
        ),
        Some(1)
    );

    for (pending_links, accessible, delete_pending) in [(2, 1, 0), (3, 0, 1)] {
        let deletion = crate::state::LinkDeletionInformation {
            selected_pending: false,
            pending_links,
        };
        let mut link_information = vec![0_u8; size];
        assert_eq!(
            super::pack_standard_link_information(&mut link_information, metadata, deletion),
            IrpCompletion::from_usize(size)
        );
        assert_eq!(
            le_u32(
                &link_information,
                core::mem::offset_of!(
                    wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                    NumberOfAccessibleLinks
                )
            ),
            Some(accessible)
        );
        assert_eq!(
            le_u32(
                &link_information,
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks)
            ),
            Some(3)
        );
        assert_eq!(
            byte_at(
                &link_information,
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, DeletePending)
            ),
            Some(delete_pending)
        );
        let mut standard = vec![0_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_INFORMATION>()];
        assert_eq!(
            super::pack_standard_information(
                &mut standard,
                metadata,
                deletion,
                crate::kernel::stream::StreamSizes::EMPTY
            ),
            IrpCompletion::from_usize(standard.len())
        );
        assert_eq!(
            le_u32(
                &standard,
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, NumberOfLinks)
            ),
            Some(accessible)
        );
        assert_eq!(
            byte_at(
                &standard,
                core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, DeletePending)
            ),
            Some(delete_pending)
        );
    }

    metadata.links_count = Ext4LinkCount::ONE;
    let mut single_pending = vec![0_u8; size];
    assert_eq!(
        super::pack_standard_link_information(
            &mut single_pending,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: true,
                pending_links: 1
            }
        ),
        IrpCompletion::from_usize(size)
    );
    assert_eq!(
        le_u32(
            &single_pending,
            core::mem::offset_of!(
                wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                NumberOfAccessibleLinks
            )
        ),
        Some(0)
    );
    assert_eq!(
        le_u32(
            &single_pending,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks)
        ),
        Some(1)
    );

    metadata.kind = super::FileMetadataKind::Directory;
    let five_links = Ext4LinkCount::new(5);
    assert!(five_links.is_ok());
    let Ok(five_links) = five_links else {
        return;
    };
    metadata.links_count = five_links;
    let mut directory = vec![0_u8; size];
    assert_eq!(
        super::pack_standard_link_information(
            &mut directory,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            }
        ),
        IrpCompletion::from_usize(size)
    );
    assert_eq!(
        le_u32(
            &directory,
            core::mem::offset_of!(
                wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                NumberOfAccessibleLinks
            )
        ),
        Some(1)
    );
    assert_eq!(
        le_u32(
            &directory,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, TotalNumberOfLinks)
        ),
        Some(1)
    );
    assert_eq!(
        byte_at(
            &directory,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, Directory)
        ),
        Some(1)
    );

    let mut standard = vec![0_u8; core::mem::size_of::<wdk_sys::FILE_STANDARD_INFORMATION>()];
    assert_eq!(
        super::pack_standard_information(
            &mut standard,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            },
            crate::kernel::stream::StreamSizes::EMPTY
        ),
        IrpCompletion::from_usize(standard.len())
    );
    assert_eq!(
        le_u32(
            &standard,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_INFORMATION, NumberOfLinks)
        ),
        Some(1)
    );

    metadata.kind = super::FileMetadataKind::Symlink;
    metadata.links_count = three_links;
    let mut symlink = vec![0_u8; size];
    assert_eq!(
        super::pack_standard_link_information(
            &mut symlink,
            metadata,
            crate::state::LinkDeletionInformation {
                selected_pending: false,
                pending_links: 0
            }
        ),
        IrpCompletion::from_usize(size)
    );
    assert_eq!(
        le_u32(
            &symlink,
            core::mem::offset_of!(
                wdk_sys::FILE_STANDARD_LINK_INFORMATION,
                NumberOfAccessibleLinks
            )
        ),
        Some(3)
    );
    assert_eq!(
        byte_at(
            &symlink,
            core::mem::offset_of!(wdk_sys::FILE_STANDARD_LINK_INFORMATION, Directory)
        ),
        Some(0)
    );
}
