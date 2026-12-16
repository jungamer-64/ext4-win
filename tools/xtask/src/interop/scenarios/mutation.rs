//! Internal-journal mutation and allocation scenarios checked with Linux oracles.

use super::*;
use ext4_core::CommittedReadPass;

use super::debugfs::{
    debugfs_block_sequence, debugfs_free_space, debugfs_request_output, debugfs_require_absent,
    debugfs_require_file, debugfs_require_xattr, debugfs_require_xattr_absent,
    require_free_space_delta, verify_internal_e2fsck_clean,
};
use super::image::copy_exact_bytes;

/// Generates fresh 4 KiB and BIGALLOC images, mutates them through ext4-core, and validates each
/// final state with debugfs and e2fsck.
///
/// # Errors
///
/// Returns an error for image generation, production mutation failure, independent-oracle
/// mismatch, accounting drift, or e2fsck rejection.
pub(super) fn verify_internal_mutation_profiles(
    linux: LinuxEnvironment,
    temporary_root: &Path,
) -> TaskResult<()> {
    let regular_root = temporary_root.join("mutation-4k");
    fs::create_dir(&regular_root)?;
    let regular_image = regular_root.join("filesystem.img");
    format_mutation_image(linux, &regular_image, None, true)?;
    verify_regular_mutation_profile(linux, &regular_root, &regular_image)?;

    let bigalloc_root = temporary_root.join("mutation-bigalloc-16k");
    fs::create_dir(&bigalloc_root)?;
    let bigalloc_image = bigalloc_root.join("filesystem.img");
    format_mutation_image(linux, &bigalloc_image, Some(16_384), true)?;
    verify_bigalloc_mutation_profile(linux, &bigalloc_root, &bigalloc_image)?;
    verify_bigalloc_directory_growth(linux, &bigalloc_root)?;

    println!("ext4-core fresh-image mutation profiles: PASS");
    Ok(())
}

/// Creates one deterministic fresh ext4 image accepted by the production mount validator.
///
/// # Errors
///
/// Returns an error when image allocation, path conversion, or mke2fs execution fails.
pub(super) fn format_mutation_image(
    linux: LinuxEnvironment,
    image: &Path,
    cluster_bytes: Option<u32>,
    directory_indexing: bool,
) -> TaskResult<()> {
    const IMAGE_BYTES: u64 = 256 * 1024 * 1024;

    File::create(image)?.set_len(IMAGE_BYTES)?;
    let image_path = linux.tool_path(image)?;
    let features = if cluster_bytes.is_some() {
        "metadata_csum,64bit,bigalloc,^metadata_csum_seed"
    } else {
        "metadata_csum,64bit,^metadata_csum_seed"
    };
    let features = format!(
        "{features},{}",
        if directory_indexing {
            "dir_index"
        } else {
            "^dir_index"
        }
    );
    let mut mke2fs = linux.command("mke2fs");
    mke2fs.args([
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-O",
        &features,
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-J",
        "size=8",
    ]);
    if let Some(cluster_bytes) = cluster_bytes {
        mke2fs.args(["-C", &cluster_bytes.to_string()]);
    }
    mke2fs.arg(&image_path);
    run_checked(mke2fs, "fresh mutation image format")
}

/// Exercises create, initialized overwrite, multi-block write, grow, shrink, rename, hard link, unlink, and xattr
/// set/update/delete on one fresh 4 KiB filesystem.
///
/// # Errors
///
/// Returns an error for typed mutation failure or any independent debugfs/e2fsck mismatch.
fn verify_regular_mutation_profile(
    linux: LinuxEnvironment,
    case_root: &Path,
    image: &Path,
) -> TaskResult<()> {
    const INITIAL_BYTES: usize = 20_480;
    const FINAL_BYTES: usize = 12_288;
    const FINAL_SIZE: u64 = 12_288;
    const GROWN_BYTES: u64 = 28_672;
    const TAIL_OFFSET: u64 = 24_576;

    let baseline = debugfs_free_space(linux, image)?;
    let source = ext4_core::Ext4Name::new(b"source.bin").map_err(core_task_error)?;
    let renamed = ext4_core::Ext4Name::new(b"renamed.bin").map_err(core_task_error)?;
    let linked = ext4_core::Ext4Name::new(b"linked.bin").map_err(core_task_error)?;
    let mut initial = vec![0x5A_u8; INITIAL_BYTES];
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        let file = pass.create_file(root, &source, mutation_file_metadata()?)?;
        let staged = pass.file(file.id())?;
        pass.reserve_file_allocation(staged, ext4_core::FileAllocationSize::from_bytes(20_480))?;
        let node = pass.node(ext4_core::NodeId::File(file.id()))?;
        pass.set_xattr(
            node,
            mutation_xattr_name()?,
            ext4_core::XattrValue::new(b"created-value")?,
        )
    })?;
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/source.bin",
        &[],
        1,
        "preallocated-empty",
    )?;
    debugfs_require_xattr(
        linux,
        case_root,
        image,
        "/source.bin",
        b"created-value",
        "staged-child-metadata",
    )?;
    let allocation = debugfs_block_sequence(linux, &linux.tool_path(image)?, "blocks /source.bin")?;
    if allocation.len() != 5 {
        return Err(io::Error::other("empty file allocation bound was not reserved").into());
    }
    verify_internal_e2fsck_clean(linux, image, "preallocated empty file")?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.set_file_allocation(file, ext4_core::FileAllocationSize::from_bytes(6144))
    })?;
    let resized = drive_internal_core_read(image, |pass| {
        let root = pass.load_directory(ext4_core::DirectoryNodeId::ROOT)?;
        let child = ext4_core::CommittedReadPass::lookup_child(pass, root.id(), &source)?;
        let ext4_core::ChildLookup::Found(child) = child else {
            return Err(ext4_core::Error::WrongInodeKind);
        };
        ext4_core::CommittedReadPass::load_node_metadata(pass, *child.node())
    })?;
    if resized.size().bytes() != 0 || resized.allocation_size().bytes() != 8192 {
        return Err(
            io::Error::other("allocation resize changed EOF or retained excess blocks").into(),
        );
    }
    verify_internal_e2fsck_clean(linux, image, "resized unwritten allocation")?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        if !pass.trim_file_allocation(file)? {
            return Err(ext4_core::Error::InvalidWriteRange);
        }
        Ok(())
    })?;
    if !debugfs_block_sequence(linux, &linux.tool_path(image)?, "blocks /source.bin")?.is_empty() {
        return Err(io::Error::other("unused payload allocation survived release").into());
    }
    verify_internal_e2fsck_clean(linux, image, "released unused allocation")?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.reserve_file_allocation(file, ext4_core::FileAllocationSize::from_bytes(8192))
    })?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.extend_file(file, ext4_core::FileSize::from_bytes(8192))
    })?;
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/source.bin",
        &[0; 8192],
        1,
        "preallocated-zero-extension",
    )?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.write_file_range(file, ext4_core::FileOffset::from_bytes(31), b"abc")
    })?;
    let mut expected = vec![0_u8; 8192];
    copy_exact_bytes(
        expected
            .get_mut(31..34)
            .ok_or_else(|| io::Error::other("reserved partial-write fixture range"))?,
        b"abc",
    )?;
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/source.bin",
        &expected,
        1,
        "reserved-partial-write",
    )?;
    verify_internal_e2fsck_clean(linux, image, "partial reserved extent initialization")?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.truncate_file(file, ext4_core::FileSize::from_bytes(4097))
    })?;
    expected.truncate(4097);
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/source.bin",
        &expected,
        1,
        "reserved-truncation",
    )?;
    verify_internal_e2fsck_clean(linux, image, "reserved extent truncation")?;
    drive_internal_core_mutation(image, |pass| {
        let (_, id) = mutation_root_file(pass, &source)?;
        let file = pass.file(id)?;
        pass.write_file_range(file, ext4_core::FileOffset::ZERO, &initial)
    })?;

    let image_path = linux.tool_path(image)?;
    let allocated = debugfs_block_sequence(linux, &image_path, "blocks /source.bin")?;
    let space = debugfs_free_space(linux, image)?;
    drive_internal_core_mutation(image, |pass| {
        let (_root, file_id) = mutation_root_file(pass, &source)?;
        let file = pass.file(file_id)?;
        pass.write_file_range(file, ext4_core::FileOffset::from_bytes(4096), &[0x62; 4096])?;
        pass.write_file_range(file, ext4_core::FileOffset::from_bytes(8188), &[0x17; 12])
    })?;
    initial
        .get_mut(4096..8192)
        .ok_or_else(|| io::Error::other("overwrite oracle range"))?
        .fill(0x62);
    initial
        .get_mut(8188..8200)
        .ok_or_else(|| io::Error::other("partial overwrite oracle range"))?
        .fill(0x17);
    if debugfs_block_sequence(linux, &image_path, "blocks /source.bin")? != allocated
        || debugfs_free_space(linux, image)? != space
    {
        return Err(io::Error::other("initialized overwrite changed block ownership").into());
    }
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/source.bin",
        &initial,
        1,
        "initialized-overwrite",
    )?;

    drive_internal_core_mutation(image, |pass| {
        let (_root, file_id) = mutation_root_file(pass, &source)?;
        let file = pass.file(file_id)?;
        pass.extend_file(file, ext4_core::FileSize::from_bytes(GROWN_BYTES))?;
        pass.write_file_range(
            file,
            ext4_core::FileOffset::from_bytes(TAIL_OFFSET),
            &[0xE5_u8; 4096],
        )?;
        let node = pass.node(ext4_core::NodeId::File(file_id))?;
        pass.set_xattr(
            node,
            mutation_xattr_name()?,
            ext4_core::XattrValue::new(b"set-value")?,
        )?;
        Ok(())
    })?;
    debugfs_require_xattr(
        linux,
        case_root,
        image,
        "/source.bin",
        b"set-value",
        "regular-set",
    )?;
    verify_payload_allocation(linux, image, b"source.bin", 8)?;
    // Initialized destinations remain writable when an unrelated extent is unwritten.
    let unwritten_image = case_root.join("unwritten.img");
    fs::copy(image, &unwritten_image)?;
    let image_path = linux.tool_path(&unwritten_image)?;
    let mut fallocate = linux.command("debugfs");
    fallocate.args(["-w", "-R", "fallocate /source.bin 5 5", &image_path]);
    run_checked(fallocate, "unwritten payload allocation fixture")?;
    verify_payload_allocation(linux, &unwritten_image, b"source.bin", 8)?;
    let unwritten_blocks = debugfs_block_sequence(linux, &image_path, "blocks /source.bin")?;
    drive_internal_core_mutation(&unwritten_image, |pass| {
        let (_root, file_id) = mutation_root_file(pass, &source)?;
        let file = pass.file(file_id)?;
        pass.write_file_range(file, ext4_core::FileOffset::ZERO, &[0x5A; 64])
    })?;
    if debugfs_block_sequence(linux, &image_path, "blocks /source.bin")? != unwritten_blocks {
        return Err(
            io::Error::other("initialized overwrite changed unrelated unwritten storage").into(),
        );
    }
    verify_internal_e2fsck_clean(linux, &unwritten_image, "unwritten allocation read profile")?;

    drive_internal_core_mutation(image, |pass| {
        let (root, file_id) = mutation_root_file(pass, &source)?;
        let file = pass.file(file_id)?;
        pass.truncate_file(file, ext4_core::FileSize::from_bytes(FINAL_SIZE))?;
        pass.rename_child(
            root,
            &source,
            root,
            &renamed,
            ext4_core::NamespaceDestination::Vacant,
        )?;
        let hard_link = pass.hard_link_source(ext4_core::HardLinkNodeId::File(file_id))?;
        pass.create_hard_link(
            hard_link,
            root,
            &linked,
            ext4_core::NamespaceDestination::Vacant,
        )?;
        let node = pass.node(ext4_core::NodeId::File(file_id))?;
        pass.set_xattr(
            node,
            mutation_xattr_name()?,
            ext4_core::XattrValue::new(b"updated-value")?,
        )
    })?;
    debugfs_require_xattr(
        linux,
        case_root,
        image,
        "/renamed.bin",
        b"updated-value",
        "regular-update",
    )?;

    let existing = ext4_core::Ext4Name::new(b"CaseTarget.bin").map_err(core_task_error)?;
    let requested = ext4_core::Ext4Name::new(b"casetarget.bin").map_err(core_task_error)?;
    let expected = initial
        .get(..FINAL_BYTES)
        .ok_or_else(|| io::Error::other("regular expected-content range is absent"))?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        let _file = pass.create_file(root, &existing, mutation_file_metadata()?)?;
        Ok(())
    })?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        pass.rename_child(
            root,
            &renamed,
            root,
            &requested,
            ext4_core::NamespaceDestination::Replace {
                existing_name: &existing,
            },
        )
    })?;
    debugfs_require_absent(linux, image, "/CaseTarget.bin")?;
    debugfs_require_absent(linux, image, "/renamed.bin")?;
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/casetarget.bin",
        expected,
        2,
        "selected-replacement",
    )?;
    verify_internal_e2fsck_clean(linux, image, "selected rename replacement")?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        pass.rename_child(
            root,
            &requested,
            root,
            &existing,
            ext4_core::NamespaceDestination::Vacant,
        )
    })?;
    debugfs_require_absent(linux, image, "/casetarget.bin")?;
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/CaseTarget.bin",
        expected,
        2,
        "case-only-rename",
    )?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        pass.rename_child(
            root,
            &existing,
            root,
            &renamed,
            ext4_core::NamespaceDestination::Vacant,
        )
    })?;

    drive_internal_core_mutation(image, |pass| {
        let (root, file_id) = mutation_root_file(pass, &linked)?;
        pass.unlink_file(root, &renamed)?;
        let node = pass.node(ext4_core::NodeId::File(file_id))?;
        let removed = pass.remove_xattr(node, &mutation_xattr_name()?)?;
        if removed.is_none() {
            return Err(ext4_core::Error::InvalidXattr);
        }
        Ok(())
    })?;

    debugfs_require_file(
        linux,
        case_root,
        image,
        "/linked.bin",
        expected,
        1,
        "regular",
    )?;
    debugfs_require_absent(linux, image, "/source.bin")?;
    debugfs_require_absent(linux, image, "/renamed.bin")?;
    verify_payload_allocation(linux, image, b"linked.bin", 4)?;
    debugfs_require_xattr_absent(linux, image, "/linked.bin", b"user.ext4win.interop")?;
    require_free_space_delta(baseline, debugfs_free_space(linux, image)?, 3, 1, "regular")?;
    verify_internal_e2fsck_clean(linux, image, "regular mutation profile")?;
    verify_symlink_namespace(linux, image)
}

/// Checks native symlink storage boundaries and link lifetime against the independent fsck oracle.
/// # Errors
/// Returns a mutation, payload, link-count, or disk-format conformance failure.
fn verify_symlink_namespace(linux: LinuxEnvironment, image: &Path) -> TaskResult<()> {
    for length in [59, 60, 61, 4095] {
        let first = ext4_core::Ext4Name::new(b"symlink-first").map_err(core_task_error)?;
        let second = ext4_core::Ext4Name::new(b"symlink-second").map_err(core_task_error)?;
        let target = ext4_core::SymlinkTarget::new(&vec![b'x'; length]).map_err(core_task_error)?;
        let id = drive_internal_core_mutation(image, |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            Ok(pass
                .create_symlink(
                    root,
                    &first,
                    &target,
                    ext4_core::NewSymlinkMetadata::new(
                        ext4_core::Ext4Owner::new(
                            ext4_core::Ext4Uid::from_u32(1000),
                            ext4_core::Ext4Gid::from_u32(100),
                        ),
                        ext4_core::Ext4Permissions::new(0o777)?,
                    ),
                )?
                .id())
        })?;
        verify_internal_e2fsck_clean(linux, image, "native symlink storage")?;
        drive_internal_core_mutation(image, |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            let source = pass.hard_link_source(ext4_core::HardLinkNodeId::Symlink(id))?;
            pass.create_hard_link(
                source,
                root,
                &second,
                ext4_core::NamespaceDestination::Vacant,
            )
        })?;
        drive_internal_core_mutation(image, |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            pass.remove_symlink(root, &first)
        })?;
        verify_internal_e2fsck_clean(linux, image, "surviving symlink hard link")?;
        let observed = drive_internal_core_read(image, |pass| {
            ext4_core::CommittedReadPass::read_symlink(pass, id)
        })?;
        if observed != target.bytes() {
            return Err(io::Error::other("surviving symlink changed its target").into());
        }
        drive_internal_core_mutation(image, |pass| {
            let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            pass.remove_symlink(root, &second)
        })?;
        verify_internal_e2fsck_clean(linux, image, "final symlink unlink")?;
    }
    Ok(())
}

/// Exercises allocation, truncation, unlink, and deterministic cluster reuse on one fresh
/// 4 KiB-block/16 KiB-cluster BIGALLOC filesystem.
///
/// # Errors
///
/// Returns an error for typed mutation failure, non-reuse, accounting drift, or oracle rejection.
fn verify_bigalloc_mutation_profile(
    linux: LinuxEnvironment,
    case_root: &Path,
    image: &Path,
) -> TaskResult<()> {
    let baseline = debugfs_free_space(linux, image)?;
    let alpha = ext4_core::Ext4Name::new(b"alpha.bin").map_err(core_task_error)?;
    let beta = ext4_core::Ext4Name::new(b"beta.bin").map_err(core_task_error)?;
    let alpha_content = vec![0xA6_u8; 20_480];
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        let file = pass.create_file(root, &alpha, mutation_file_metadata()?)?;
        pass.reserve_file_allocation(file, ext4_core::FileAllocationSize::from_bytes(20_480))?;
        pass.write_file_range(file, ext4_core::FileOffset::ZERO, &alpha_content)
    })?;
    drive_internal_core_mutation(image, |pass| {
        let (_root, file_id) = mutation_root_file(pass, &alpha)?;
        let file = pass.file(file_id)?;
        pass.truncate_file(file, ext4_core::FileSize::from_bytes(4096))
    })?;
    let image_path = linux.tool_path(image)?;
    let alpha_blocks = debugfs_block_sequence(linux, &image_path, "blocks /alpha.bin")?;
    let alpha_cluster = first_bigalloc_cluster(&alpha_blocks)?;

    drive_internal_core_mutation(image, |pass| {
        let (root, _file_id) = mutation_root_file(pass, &alpha)?;
        pass.unlink_file(root, &alpha)
    })?;
    drive_internal_core_mutation(image, |pass| {
        let root = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
        let file = pass.create_file(root, &beta, mutation_file_metadata()?)?;
        pass.write_file_range(file, ext4_core::FileOffset::ZERO, &[0xB7_u8; 4096])
    })?;
    let beta_blocks = debugfs_block_sequence(linux, &image_path, "blocks /beta.bin")?;
    let beta_cluster = first_bigalloc_cluster(&beta_blocks)?;
    if beta_cluster != alpha_cluster {
        return Err(io::Error::other(format!(
            "BIGALLOC cluster was not reused: released={alpha_cluster} allocated={beta_cluster}"
        ))
        .into());
    }
    debugfs_require_file(
        linux,
        case_root,
        image,
        "/beta.bin",
        &[0xB7_u8; 4096],
        1,
        "bigalloc",
    )?;
    debugfs_require_absent(linux, image, "/alpha.bin")?;
    verify_payload_allocation(linux, image, b"beta.bin", 5)?;
    require_free_space_delta(
        baseline,
        debugfs_free_space(linux, image)?,
        4,
        1,
        "BIGALLOC",
    )?;
    verify_internal_e2fsck_clean(linux, image, "BIGALLOC mutation profile")
}

/// Grows linear and indexed directories across BIGALLOC cluster boundaries, then releases them.
/// # Errors
/// Returns format, mutation, enumeration, allocation-accounting, or independent fsck failures.
fn verify_bigalloc_directory_growth(linux: LinuxEnvironment, root: &Path) -> TaskResult<()> {
    const ENTRIES: usize = 96;
    const BATCH: usize = 24;
    for indexed in [false, true] {
        let image = root.join(format!("directory-indexed-{indexed}.img"));
        format_mutation_image(linux, &image, Some(16_384), indexed)?;
        let baseline = debugfs_free_space(linux, &image)?;
        let directory_name = ext4_core::Ext4Name::new(b"grown").map_err(core_task_error)?;
        let source_name = ext4_core::Ext4Name::new(b"source").map_err(core_task_error)?;
        let (directory, source) = drive_internal_core_mutation(&image, |pass| {
            let parent = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            let source = pass.create_file(parent, &source_name, mutation_file_metadata()?)?;
            let directory = pass.create_directory(
                parent,
                &directory_name,
                ext4_core::NewDirectoryMetadata::new(
                    mutation_file_metadata()?.owner(),
                    ext4_core::Ext4Permissions::new(0o755)?,
                ),
            )?;
            Ok((directory.id(), source.id()))
        })?;
        let names = (0..ENTRIES)
            .map(|index| {
                ext4_core::Ext4Name::new(format!("entry-{index:03}-{}", "x".repeat(200)).as_bytes())
            })
            .collect::<ext4_core::Result<Vec<_>>>()
            .map_err(core_task_error)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the fixture's fixed batch width is nonzero, so chunk construction cannot panic"
        )]
        let batches = names.chunks(BATCH);
        for batch in batches {
            drive_internal_core_mutation(&image, |pass| {
                let parent = pass.directory(directory)?;
                let source = pass.hard_link_source(ext4_core::HardLinkNodeId::File(source))?;
                for name in batch {
                    pass.create_hard_link(
                        source,
                        parent,
                        name,
                        ext4_core::NamespaceDestination::Vacant,
                    )?;
                }
                Ok(())
            })?;
        }
        let size = drive_internal_core_read(&image, |pass| {
            Ok(
                ext4_core::CommittedReadPass::load_directory(pass, directory)?
                    .size()
                    .bytes(),
            )
        })?;
        if size <= 16_384 {
            return Err(
                io::Error::other("BIGALLOC directory did not cross a logical cluster").into(),
            );
        }
        let mut expected = alloc::collections::BTreeSet::new();
        expected.insert(b".".to_vec());
        expected.insert(b"..".to_vec());
        for name in &names {
            expected.insert(name.bytes().to_vec());
        }
        drive_directory_enumeration(&image, directory, &mut expected)?;
        verify_internal_e2fsck_clean(linux, &image, "BIGALLOC directory growth")?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the fixture's fixed batch width is nonzero, so chunk construction cannot panic"
        )]
        let batches = names.chunks(BATCH);
        for batch in batches {
            drive_internal_core_mutation(&image, |pass| {
                let parent = pass.directory(directory)?;
                for name in batch {
                    pass.unlink_file(parent, name)?;
                }
                Ok(())
            })?;
        }
        drive_internal_core_mutation(&image, |pass| {
            let parent = pass.directory(ext4_core::DirectoryNodeId::ROOT)?;
            pass.remove_empty_directory(parent, &directory_name)?;
            pass.unlink_file(parent, &source_name)
        })?;
        require_free_space_delta(
            baseline,
            debugfs_free_space(linux, &image)?,
            0,
            0,
            "BIGALLOC directory release",
        )?;
        verify_internal_e2fsck_clean(linux, &image, "BIGALLOC directory release")?;
    }
    Ok(())
}

/// Returns deterministic POSIX metadata used by interoperability-created regular files.
///
/// # Errors
///
/// Returns an error only if the fixed permission representation becomes invalid.
pub(super) fn mutation_file_metadata() -> ext4_core::Result<ext4_core::NewFileMetadata> {
    Ok(ext4_core::NewFileMetadata::new(
        ext4_core::Ext4Owner::new(
            ext4_core::Ext4Uid::from_u32(1000),
            ext4_core::Ext4Gid::from_u32(1000),
        ),
        ext4_core::Ext4Permissions::new(0o644)?,
    ))
}

/// Compares committed payload locations and sparse/EOF boundaries with independent debugfs bmap
/// observations. These profiles use 4 KiB blocks; allocation units may contain multiple blocks.
/// # Errors
/// Propagates image reads, namespace traversal, allocation, mapping and oracle failures. A
/// mapping that differs from the independent block observation also fails the check.
fn verify_payload_allocation(
    linux: LinuxEnvironment,
    image: &Path,
    name: &[u8],
    blocks: u64,
) -> TaskResult<()> {
    let locations = drive_internal_core_read(image, |pass| {
        let root = pass.load_directory(ext4_core::DirectoryNodeId::ROOT)?;
        let child = ext4_core::CommittedReadPass::lookup_child(
            pass,
            root.id(),
            &ext4_core::Ext4Name::new(name)?,
        )?;
        let node = match child {
            ext4_core::ChildLookup::Found(child) => *child.node(),
            ext4_core::ChildLookup::Special(_) => return Err(ext4_core::Error::WrongInodeKind),
            ext4_core::ChildLookup::NotFound => {
                return Err(ext4_core::Error::InvalidDirectoryEntry);
            }
        };
        let mut locations = Vec::new();
        locations
            .try_reserve_exact(
                usize::try_from(blocks).map_err(|_| ext4_core::Error::ArithmeticOverflow)?,
            )
            .map_err(|_| ext4_core::Error::OutOfMemory)?;
        for logical in 0..blocks {
            let offset = ext4_core::FileOffset::from_bytes(
                logical
                    .checked_mul(4096)
                    .ok_or(ext4_core::Error::ArithmeticOverflow)?,
            );
            let run = pass.node_data_allocation(node, offset)?;
            let physical = run
                .and_then(ext4_core::DataAllocationRun::physical)
                .map_or(0, ext4_core::ByteOffset::get);
            if !physical.is_multiple_of(4096) {
                return Err(ext4_core::Error::InvalidExtentTree);
            }
            locations.push(
                physical
                    .checked_div(4096)
                    .ok_or(ext4_core::Error::ArithmeticOverflow)?,
            );
        }
        Ok(locations)
    })?;
    let path = core::str::from_utf8(name)?;
    for (logical, observed) in locations.iter().copied().enumerate() {
        let output = debugfs_request_output(linux, image, &format!("bmap /{path} {logical}"))?;
        let expected = output
            .lines()
            .filter_map(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .and_then(|word| word.parse::<u64>().ok())
            })
            .collect::<Vec<_>>();
        if expected.as_slice() != [observed] {
            return Err(io::Error::other(format!("payload allocation /{path} block {logical} disagrees with debugfs: core={observed}, oracle={output}")).into());
        }
    }
    println!("payload allocation /{path}: PASS ({blocks} independently mapped blocks)");
    Ok(())
}

/// Returns the fixed public xattr name exercised by mutation interoperability.
///
/// # Errors
///
/// The fixture validates `user.ext4win.interop` and allocates an owned copy of its
/// local name; either step can fail.
pub(super) fn mutation_xattr_name() -> ext4_core::Result<ext4_core::XattrName> {
    ext4_core::XattrName::new(ext4_core::XattrNamespace::User, b"ext4win.interop")
}

/// Resolves one named root child into its typed transaction directory and file identities.
///
/// # Errors
///
/// Returns an error when the root or child cannot be read, the name is absent, or it is not a
/// regular file.
pub(super) fn mutation_root_file(
    pass: &mut ext4_core::MutationResolvePass<'_, '_, '_>,
    name: &ext4_core::Ext4Name,
) -> ext4_core::Result<(ext4_core::TransactionDirectory, ext4_core::FileNodeId)> {
    let root =
        ext4_core::CommittedReadPass::load_directory(pass, ext4_core::DirectoryNodeId::ROOT)?;
    let child = ext4_core::CommittedReadPass::lookup_child(pass, root.id(), name)?;
    let file_id = match child {
        ext4_core::ChildLookup::Found(child) => match *child.node() {
            ext4_core::NodeId::File(file) => file,
            ext4_core::NodeId::Directory(_) | ext4_core::NodeId::Symlink(_) => {
                return Err(ext4_core::Error::WrongInodeKind);
            }
        },
        ext4_core::ChildLookup::Special(_) => return Err(ext4_core::Error::WrongInodeKind),
        ext4_core::ChildLookup::NotFound => return Err(ext4_core::Error::InvalidDirectoryEntry),
    };
    Ok((pass.directory(root.id())?, file_id))
}

/// Converts the first physical block into its 16 KiB BIGALLOC cluster identity.
///
/// # Errors
///
/// Rejects an empty block list. The caller has already collected the `debugfs` observations.
fn first_bigalloc_cluster(blocks: &[u64]) -> TaskResult<u64> {
    blocks
        .first()
        .copied()
        .and_then(|block| block.checked_div(4))
        .ok_or_else(|| io::Error::other("BIGALLOC file has no physical cluster").into())
}
