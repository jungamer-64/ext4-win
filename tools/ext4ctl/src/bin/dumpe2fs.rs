//! Report the superblock and block groups of an image or raw volume without modifying it.
use ext4ctl::{
    clock,
    media::{
        self, Media, be32,
        group::{BLOCK_UNINIT, Group, INODE_UNINIT, ITABLE_ZEROED, groups, inode_table_blocks},
        inode::{Inode, Mapping},
        join, le16, le32, le64,
        superblock::{COMPAT_SPARSE_SUPER2, INCOMPAT_JOURNAL_DEV, Selection, Superblock},
        text,
    },
    options::Options,
};
use std::{
    io::{self, Write},
    process::ExitCode,
};

/// Image conversion is a separate tool and is not offered here.
const USAGE: &str = "Usage: dumpe2fs [-bfghxV] [-o superblock=NUM] [-o blocksize=NUM] DEVICE
  -b  print the blocks reserved as bad
  -f  continue with features this program does not know
  -g  print group locations as colon-separated fields
  -h  print only the superblock
  -x  print group block numbers in hexadecimal
  -o  use a backup superblock, or its block size
  -V  show version

DEVICE is an image file, a drive such as X: or a volume path. A drive needs an
elevated process. A mounted volume can change while it is read.";

/// Names of compatible, incompatible and read-only compatible features by bit.
const FEATURES: [&[(u32, &str)]; 3] = [
    &[
        (0, "dir_prealloc"),
        (1, "imagic_inodes"),
        (2, "has_journal"),
        (3, "ext_attr"),
        (4, "resize_inode"),
        (5, "dir_index"),
        (6, "lazy_bg"),
        (8, "snapshot_bitmap"),
        (9, "sparse_super2"),
        (10, "fast_commit"),
        (11, "stable_inodes"),
        (12, "orphan_file"),
    ],
    &[
        (0, "compression"),
        (1, "filetype"),
        (2, "needs_recovery"),
        (3, "journal_dev"),
        (4, "meta_bg"),
        (6, "extent"),
        (7, "64bit"),
        (8, "mmp"),
        (9, "flex_bg"),
        (10, "ea_inode"),
        (12, "dirdata"),
        (13, "metadata_csum_seed"),
        (14, "large_dir"),
        (15, "inline_data"),
        (16, "encrypt"),
        (17, "casefold"),
    ],
    &[
        (0, "sparse_super"),
        (1, "large_file"),
        (3, "huge_file"),
        (4, "uninit_bg"),
        (5, "dir_nlink"),
        (6, "extra_isize"),
        (8, "quota"),
        (9, "bigalloc"),
        (10, "metadata_csum"),
        (11, "replica"),
        (12, "read-only"),
        (13, "project"),
        (14, "shared_blocks"),
        (15, "verity"),
        (16, "orphan_present"),
    ],
];

/// Names of journal features in the same order.
const JOURNAL_FEATURES: [&[(u32, &str)]; 3] = [
    &[(0, "journal_checksum")],
    &[
        (0, "journal_incompat_revoke"),
        (1, "journal_64bit"),
        (2, "journal_async_commit"),
        (3, "journal_checksum_v2"),
        (4, "journal_checksum_v3"),
        (5, "fast_commit"),
    ],
    &[],
];

/// Feature that adds a fast-commit area to the journal.
const JOURNAL_FAST_COMMIT: u32 = 0x20;

/// Lists set bits in format order, numbering the ones without a name.
fn feature_names(bits: [u32; 3], names: [&[(u32, &str)]; 3]) -> Vec<String> {
    let mut found = Vec::new();
    for ((bits, names), class) in bits.into_iter().zip(names).zip(["C", "I", "R"]) {
        for bit in (0..32).filter(|bit| bits >> bit & 1 != 0) {
            found.push(names.iter().find(|(known, _)| *known == bit).map_or_else(
                || format!("FEATURE_{class}{bit}"),
                |(_, name)| (*name).into(),
            ));
        }
    }
    found
}

/// Joins names, or states that there are none.
fn listed(names: &[String]) -> String {
    if names.is_empty() {
        "(none)".into()
    } else {
        names.join(" ")
    }
}

/// Prints a 16-byte identifier in canonical form.
fn uuid(bytes: [u8; 16]) -> String {
    let mut text = String::new();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Prints a superblock time, whose 40 bits count forward from 1970.
fn time(seconds: u64) -> String {
    clock::time(i64::try_from(seconds).unwrap_or(i64::MAX))
}

/// Prints a check interval in calendar units, with the remainder as a clock.
fn interval(period: u64) -> String {
    if period == 0 {
        return "<none>".into();
    }
    let mut parts = Vec::new();
    let weeks = period % 2_592_000;
    let days = weeks % 604_800;
    let seconds = days % 86_400;
    for (count, name) in [
        (period / 2_592_000, "month"),
        (weeks / 604_800, "week"),
        (days / 86_400, "day"),
    ] {
        if count != 0 {
            parts.push(format!(
                "{count} {name}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    if seconds != 0 {
        parts.push(format!(
            "{}:{:02}:{:02}",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        ));
    }
    parts.join(", ")
}

/// Rounds a KiB count to the smallest unit that needs at most four digits. The unit follows the
/// exact count, so 8192 MB is still reported in MB when it was only reached by rounding.
fn written(kib: u64) -> String {
    let (shift, unit) = [(0, "kB"), (10, "MB"), (20, "GB"), (30, "TB")]
        .into_iter()
        .find(|(shift, _)| kib >> shift < 8192)
        .unwrap_or((40, "PB"));
    let half = (1_u64 << shift) >> 1;
    format!("{} {unit}", kib.saturating_add(half) >> shift)
}

/// Selected report sections.
#[derive(Debug, Default)]
struct Report {
    /// Print block numbers of groups in hexadecimal with at least this many digits.
    hex: Option<usize>,
    /// Omit the groups.
    header: bool,
    /// Accept unknown features.
    force: bool,
    /// Print only the bad block list.
    bad: bool,
    /// Print groups as colon-separated fields.
    fields: bool,
}

/// Writes one aligned label and value.
/// # Errors
/// Reports a closed output.
fn line(out: &mut impl Write, label: &str, value: impl core::fmt::Display) -> io::Result<()> {
    writeln!(out, "{:<26}{value}", format!("{label}:"))
}

/// Writes one line for each nonzero field.
/// # Errors
/// Reports a truncated superblock or closed output.
fn nonzero(out: &mut impl Write, sb: &Superblock, rows: &[(&str, usize)]) -> io::Result<()> {
    for (label, offset) in rows {
        let value = sb.u32(*offset)?;
        if value != 0 {
            line(out, label, value)?;
        }
    }
    Ok(())
}

/// Writes identity, state and capacity.
/// # Errors
/// Reports a truncated superblock or closed output.
fn identity(out: &mut impl Write, sb: &Superblock) -> io::Result<()> {
    let name = |value: String, absent: &str| {
        if value.is_empty() {
            absent.to_owned()
        } else {
            value
        }
    };
    line(
        out,
        "Filesystem volume name",
        name(text(&sb.bytes::<16>(0x78)?), "<none>"),
    )?;
    line(
        out,
        "Last mounted on",
        name(text(&sb.bytes::<64>(0x88)?), "<not available>"),
    )?;
    line(out, "Filesystem UUID", uuid(sb.bytes(0x68)?))?;
    line(
        out,
        "Filesystem magic number",
        format!("0x{:04X}", sb.u16(0x38)?),
    )?;
    let revision = sb.u32(0x4c)?;
    let kind = match revision {
        0 => " (original)",
        1 => " (dynamic)",
        _ => " (unknown)",
    };
    line(out, "Filesystem revision #", format!("{revision}{kind}"))?;
    line(
        out,
        "Filesystem features",
        listed(&feature_names(sb.features()?, FEATURES)),
    )?;
    let flags = sb.u32(0x160)?;
    if flags != 0 {
        let mut names = String::new();
        for (bit, name) in [
            (1, "signed_directory_hash "),
            (2, "unsigned_directory_hash "),
            (4, "test_filesystem "),
        ] {
            if flags & bit != 0 {
                names.push_str(name);
            }
        }
        if names.is_empty() {
            names.push_str("(none)");
        }
        line(out, "Filesystem flags", names)?;
    }
    line(out, "Default mount options", mount_options(sb.u32(0x100)?))?;
    let options = text(&sb.bytes::<64>(0x200)?);
    if !options.is_empty() {
        line(out, "Mount options", options)?;
    }
    let state = sb.u16(0x3a)?;
    line(
        out,
        "Filesystem state",
        format!(
            "{}clean{}",
            if state & 1 != 0 { "" } else { "not " },
            if state & 2 != 0 { " with errors" } else { "" }
        ),
    )?;
    line(
        out,
        "Errors behavior",
        match sb.u16(0x3c)? {
            1 => "Continue",
            2 => "Remount read-only",
            3 => "Panic",
            _ => "Unknown (continue)",
        },
    )?;
    line(
        out,
        "Filesystem OS type",
        match sb.u32(0x48)? {
            0 => "Linux",
            1 => "Hurd",
            2 => "Masix",
            3 => "FreeBSD",
            4 => "Lites",
            _ => "(unknown os)",
        },
    )
}

/// Names the default mount options, whose journal mode occupies two bits.
fn mount_options(bits: u32) -> String {
    let mut names: Vec<String> = match bits & 0x60 {
        0x20 => vec!["journal_data".into()],
        0x40 => vec!["journal_data_ordered".into()],
        0x60 => vec!["journal_data_writeback".into()],
        _ => Vec::new(),
    };
    for bit in (0..32).filter(|bit| bits & !0x60 & (1 << bit) != 0) {
        names.push(match bit {
            0 => "debug".into(),
            1 => "bsdgroups".into(),
            2 => "user_xattr".into(),
            3 => "acl".into(),
            4 => "uid16".into(),
            8 => "nobarrier".into(),
            9 => "block_validity".into(),
            10 => "discard".into(),
            11 => "nodelalloc".into(),
            _ => format!("MNTOPT_{bit}"),
        });
    }
    listed(&names)
}

/// Writes allocation counts and group geometry.
/// # Errors
/// Reports a truncated superblock or closed output.
fn geometry(out: &mut impl Write, sb: &Superblock) -> io::Result<()> {
    let high = |offset| if sb.wide()? { sb.u32(offset) } else { Ok(0) };
    let bigalloc = sb.bigalloc()?;
    line(out, "Inode count", sb.u32(0)?)?;
    line(out, "Block count", sb.blocks)?;
    line(out, "Reserved block count", join(sb.u32(8)?, high(0x154)?))?;
    nonzero(out, sb, &[("Overhead clusters", 0x248)])?;
    line(out, "Free blocks", join(sb.u32(0xc)?, high(0x158)?))?;
    line(out, "Free inodes", sb.u32(0x10)?)?;
    line(out, "First block", sb.first_data_block)?;
    line(out, "Block size", sb.block_size)?;
    let unit = 1024_u64.checked_shl(sb.u32(0x1c)?).unwrap_or_default();
    line(
        out,
        if bigalloc {
            "Cluster size"
        } else {
            "Fragment size"
        },
        unit,
    )?;
    if sb.wide()? {
        line(out, "Group descriptor size", sb.descriptor_size)?;
    }
    let reserved = sb.u16(0xce)?;
    if reserved != 0 {
        line(out, "Reserved GDT blocks", reserved)?;
    }
    line(out, "Blocks per group", sb.blocks_per_group)?;
    let units = if bigalloc {
        "Clusters per group"
    } else {
        "Fragments per group"
    };
    line(out, units, sb.u32(0x24)?)?;
    line(out, "Inodes per group", sb.inodes_per_group)?;
    line(out, "Inode blocks per group", inode_table_blocks(sb))?;
    let stride = sb.u16(0x164)?;
    if stride != 0 {
        line(out, "RAID stride", stride)?;
    }
    nonzero(
        out,
        sb,
        &[
            ("RAID stripe width", 0x170),
            ("First meta block group", 0x104),
        ],
    )?;
    let [flex] = sb.bytes::<1>(0x174)?;
    if flex != 0 {
        line(
            out,
            "Flex block group size",
            1_u32.checked_shl(flex.into()).unwrap_or_default(),
        )?;
    }
    Ok(())
}

/// Writes times, limits and reserved identities.
/// # Errors
/// Reports a truncated superblock or closed output.
fn history(out: &mut impl Write, sb: &Superblock) -> io::Result<()> {
    let stamp = |low, high: usize| {
        let [upper] = sb.bytes::<1>(high)?;
        Ok::<_, io::Error>(join(sb.u32(low)?, upper.into()))
    };
    let optional = |seconds| {
        if seconds == 0 {
            "n/a".into()
        } else {
            time(seconds)
        }
    };
    line(out, "Filesystem created", time(stamp(0x108, 0x276)?))?;
    line(out, "Last mount time", optional(stamp(0x2c, 0x275)?))?;
    line(out, "Last write time", time(stamp(0x30, 0x274)?))?;
    line(out, "Mount count", sb.u16(0x34)?)?;
    line(out, "Maximum mount count", sb.u16(0x36)?.cast_signed())?;
    let checked = stamp(0x40, 0x277)?;
    line(out, "Last checked", time(checked))?;
    let period = u64::from(sb.u32(0x44)?);
    line(
        out,
        "Check interval",
        format!("{period} ({})", interval(period)),
    )?;
    if period != 0 {
        line(
            out,
            "Next check after",
            time(checked.saturating_add(period)),
        )?;
    }
    let lifetime = join(sb.u32(0x178)?, sb.u32(0x17c)?);
    if lifetime != 0 {
        line(out, "Lifetime writes", written(lifetime))?;
    }
    // Windows has no account database that owns these numbers.
    line(
        out,
        "Reserved blocks uid",
        format!("{} (user unknown)", sb.u16(0x50)?),
    )?;
    line(
        out,
        "Reserved blocks gid",
        format!("{} (group unknown)", sb.u16(0x52)?),
    )?;
    if sb.u32(0x4c)? != 0 {
        line(out, "First inode", sb.u32(0x54)?)?;
        writeln!(out, "Inode size:\t          {}", sb.u16(0x58)?)?;
        for (label, offset) in [
            ("Required extra isize", 0x15c),
            ("Desired extra isize", 0x15e),
        ] {
            let size = sb.u16(offset)?;
            if size != 0 {
                line(out, label, size)?;
            }
        }
    }
    Ok(())
}

/// Writes the optional structures that the superblock refers to.
/// # Errors
/// Reports a truncated superblock or closed output.
fn references(out: &mut impl Write, sb: &Superblock) -> io::Result<()> {
    let journal = sb.bytes::<16>(0xd0)?;
    if journal != [0; 16] {
        line(out, "Journal UUID", uuid(journal))?;
    }
    nonzero(out, sb, &[("Journal inode", 0xe0)])?;
    let device = sb.u32(0xe4)?;
    if device != 0 {
        writeln!(out, "Journal device:\t          0x{device:04x}")?;
    }
    nonzero(out, sb, &[("First orphan inode", 0xe8)])?;
    let [hash, backup] = sb.bytes(0xfc)?;
    let hash = match hash {
        0 => "legacy".into(),
        1 => "half_md4".into(),
        2 => "tea".into(),
        6 if sb.features()?[1] & 0x2_0000 != 0 => "siphash".into(),
        other => format!("HASHALG_{other}"),
    };
    line(out, "Default directory hash", hash)?;
    line(out, "Directory Hash Seed", uuid(sb.bytes(0xec)?))?;
    if backup == 1 {
        line(out, "Journal backup", "inode blocks")?;
    } else if backup != 0 {
        line(out, "Journal backup", format!("type {backup}"))?;
    }
    if sb.features()?[0] & COMPAT_SPARSE_SUPER2 != 0 {
        let mut groups = String::new();
        for offset in [0x24c, 0x250] {
            let group = sb.u32(offset)?;
            if group != 0 {
                groups.push_str(&format!("{group} "));
            }
        }
        if groups.is_empty() {
            groups.push_str("(none)");
        }
        line(out, "Backup block groups", groups)?;
    }
    if sb.u32(0x180)? != 0 {
        line(out, "Snapshot inode", sb.u32(0x180)?)?;
        line(out, "Snapshot ID", sb.u32(0x184)?)?;
        line(
            out,
            "Snapshot reserved blocks",
            join(sb.u32(0x188)?, sb.u32(0x18c)?),
        )?;
        line(out, "Snapshot list head", sb.u32(0x190)?)?;
    }
    nonzero(out, sb, &[("FS Error count", 0x194)])?;
    for (when, base, high) in [("First", 0x198, 0x278), ("Last", 0x1cc, 0x279)] {
        // The last error stores its line before its block, unlike the first one.
        let (inode, line_number, block, function) = if when == "First" {
            (0x19c, 0x1c8, 0x1a0, 0x1a8)
        } else {
            (0x1d0, 0x1d4, 0x1d8, 0x1e0)
        };
        let [upper] = sb.bytes::<1>(high)?;
        let seconds = join(sb.u32(base)?, upper.into());
        if seconds == 0 {
            continue;
        }
        line(out, &format!("{when} error time"), time(seconds))?;
        line(
            out,
            &format!("{when} error function"),
            text(&sb.bytes::<32>(function)?),
        )?;
        line(out, &format!("{when} error line #"), sb.u32(line_number)?)?;
        line(out, &format!("{when} error inode #"), sb.u32(inode)?)?;
        line(
            out,
            &format!("{when} error block #"),
            join(sb.u32(block)?, le32(&sb.bytes::<8>(block)?, 4)?),
        )?;
    }
    if sb.features()?[1] & 0x100 != 0 {
        line(
            out,
            "MMP block number",
            join(sb.u32(0x168)?, sb.u32(0x16c)?),
        )?;
        line(out, "MMP update interval", sb.u16(0x166)?)?;
    }
    nonzero(
        out,
        sb,
        &[
            ("User quota inode", 0x240),
            ("Group quota inode", 0x244),
            ("Project quota inode", 0x26c),
            ("Orphan file inode", 0x280),
        ],
    )?;
    if sb.checksum_seed()?.is_some() {
        let [kind] = sb.bytes::<1>(0x175)?;
        line(
            out,
            "Checksum type",
            if kind == 1 { "crc32c" } else { "unknown" },
        )?;
        line(out, "Checksum", format!("0x{:08x}", sb.u32(0x3fc)?))?;
    }
    if let Some(seed) = sb.stored_seed()? {
        line(out, "Checksum seed", format!("0x{seed:08x}"))?;
    }
    if sb.features()?[1] & 0x2_0000 != 0 {
        let encoding = match sb.u16(0x27c)? {
            1 => "utf8-12.1".into(),
            other => format!("(unknown {other})"),
        };
        line(out, "Character encoding", encoding)?;
    }
    Ok(())
}

/// Writes the journal superblock, which describes its own size on every kind of journal.
/// # Errors
/// Reports an unreadable or foreign journal.
fn journal(out: &mut impl Write, media: &Media, sb: &Superblock) -> io::Result<()> {
    let external = sb.features()?[1] & INCOMPAT_JOURNAL_DEV != 0;
    let block = if external {
        1024_u64
            .checked_div(sb.block_size.into())
            .unwrap_or_default()
            .saturating_add(1)
    } else {
        let number = sb.u32(0xe0)?;
        if number == 0 {
            return Ok(());
        }
        Inode::read(media, sb, number)?
            .map(media, sb, 0)?
            .map(|(block, _)| block)
            .ok_or_else(|| media::damaged("journal inode has no first block"))?
    };
    let raw = sb.read_block(media, block)?;
    let kind = be32(&raw, 4)?;
    if be32(&raw, 0)? != 0xc03b_3998 || !matches!(kind, 3 | 4) {
        return Err(media::damaged("journal superblock magic number is invalid"));
    }
    let features = if kind == 4 {
        [be32(&raw, 0x24)?, be32(&raw, 0x28)?, be32(&raw, 0x2c)?]
    } else {
        [0; 3]
    };
    let [compatible, incompatible, _] = features;
    line(
        out,
        "Journal features",
        listed(&feature_names(features, JOURNAL_FEATURES)),
    )?;
    let blocks = be32(&raw, 0x10)?;
    let fast = match be32(&raw, 0x54)? {
        _ if incompatible & JOURNAL_FAST_COMMIT == 0 => 0,
        0 => 256,
        blocks => blocks,
    };
    let kib = u64::from(blocks).saturating_mul((sb.block_size / 1024).into());
    let size = if kib < 8192 {
        format!("{kib}k")
    } else {
        format!("{}M", kib / 1024)
    };
    line(out, "Total journal size", size)?;
    line(out, "Total journal blocks", blocks)?;
    line(out, "Max transaction length", blocks.saturating_sub(fast))?;
    line(out, "Fast commit length", fast)?;
    if external {
        line(out, "Journal first block", be32(&raw, 0x14)?)?;
    }
    line(
        out,
        "Journal sequence",
        format!("0x{:08x}", be32(&raw, 0x18)?),
    )?;
    line(out, "Journal start", be32(&raw, 0x1c)?)?;
    let [checksum] = media::field::<1>(&raw, 0x50)?;
    if compatible & 1 != 0 {
        line(out, "Journal checksum type", "crc32")?;
    }
    if incompatible & 0x18 != 0 {
        let name = if checksum == 4 { "crc32c" } else { "unknown" };
        line(out, "Journal checksum type", name)?;
        line(
            out,
            "Journal checksum",
            format!("0x{:08x}", be32(&raw, 0xfc)?),
        )?;
    }
    let error = be32(&raw, 0x20)?.cast_signed();
    if error != 0 {
        line(out, "Journal errno", error)?;
    }
    if external {
        let users = be32(&raw, 0x40)?;
        line(out, "Journal number of users", users)?;
        let ids = raw.get(0x100..).unwrap_or_default().as_chunks::<16>().0;
        for (index, id) in ids
            .iter()
            .take(users.min(48).try_into().unwrap_or(48))
            .enumerate()
        {
            let label = if index == 0 { "Journal users:" } else { "" };
            writeln!(out, "{label:<26}{}", uuid(*id))?;
        }
    }
    Ok(())
}

/// Writes the multi-mount protection record.
/// # Errors
/// Reports an unreadable record.
fn protection(out: &mut impl Write, media: &Media, sb: &Superblock) -> io::Result<()> {
    if sb.features()?[1] & 0x100 == 0 {
        return Ok(());
    }
    let raw = sb.read_block(media, join(sb.u32(0x168)?, sb.u32(0x16c)?))?;
    let seconds = le64(&raw, 8)?;
    writeln!(
        out,
        "MMP_block:\n    mmp_magic: 0x{:x}\n    mmp_check_interval: {}\n    mmp_sequence: 0x{:08x}",
        le32(&raw, 0)?,
        le16(&raw, 0x70)?,
        le32(&raw, 4)?
    )?;
    writeln!(
        out,
        "    mmp_update_date: {}\n    mmp_update_time: {seconds}\n    mmp_node_name: {}\n    mmp_device_name: {}",
        time(seconds),
        text(&media::field::<64>(&raw, 0x10)?),
        text(&media::field::<32>(&raw, 0x50)?)
    )
}

/// Lists blocks assigned to the bad block inode.
/// # Errors
/// Reports an unreadable inode.
fn bad_blocks(media: &Media, sb: &Superblock) -> io::Result<Vec<u64>> {
    if sb.features()?[1] & INCOMPAT_JOURNAL_DEV != 0 {
        return Ok(Vec::new());
    }
    Ok(Inode::read(media, sb, 1)?
        .mappings(media, sb)?
        .into_iter()
        .filter(Mapping::is_data)
        .flat_map(|extent| extent.physical..extent.physical.saturating_add(extent.blocks))
        .collect())
}

impl Report {
    /// Prints one block number in the selected base.
    fn number(&self, value: u64) -> String {
        match self.hex {
            Some(digits) => format!("0x{value:0digits$x}"),
            None => value.to_string(),
        }
    }

    /// Prints inclusive ranges, collapsing single positions.
    fn ranges(&self, ranges: &[(u64, u64)]) -> String {
        ranges
            .iter()
            .map(|(from, to)| {
                if from == to {
                    self.number(*from)
                } else {
                    format!("{}-{}", self.number(*from), self.number(*to))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Names a location relative to the group that contains it, or nothing outside every group.
    fn relative(sb: &Superblock, group: u32, block: u64) -> String {
        let (first, last) = sb.group_blocks(group);
        if (first..=last).contains(&block) {
            return format!(" (+{})", block.saturating_sub(first));
        }
        let owner = block
            .checked_sub(sb.first_data_block)
            .and_then(|offset| offset.checked_div(sb.blocks_per_group.into()))
            .and_then(|owner| u32::try_from(owner).ok())
            .filter(|owner| *owner < sb.groups);
        owner.map_or_else(String::new, |owner| {
            let (first, _) = sb.group_blocks(owner);
            format!(" (bg #{owner} + {})", block.saturating_sub(first))
        })
    }

    /// Writes the metadata copies stored in one group.
    /// # Errors
    /// Reports a truncated superblock or closed output.
    fn copies(&self, out: &mut impl Write, sb: &Superblock, group: u32) -> io::Result<()> {
        let copy = sb.superblock_copy(group)?;
        let descriptors = sb.descriptor_blocks(group)?;
        let mut parts = Vec::new();
        if let Some(block) = copy {
            let kind = if group == 0 { "Primary" } else { "Backup" };
            parts.push(format!("{kind} superblock at {}", self.number(block)));
        }
        if let Some((from, to, contiguous)) = descriptors {
            parts.push(if contiguous {
                format!(
                    "Group descriptors at {}-{}",
                    self.number(from),
                    self.number(to)
                )
            } else {
                format!("Group descriptor at {}", self.number(from))
            });
        }
        if !parts.is_empty() {
            writeln!(out, "  {}", parts.join(", "))?;
        }
        let reserved = u64::from(sb.u16(0xce)?);
        if let Some((_, to, true)) = descriptors
            && reserved != 0
        {
            writeln!(
                out,
                "  Reserved GDT blocks at {}-{}",
                self.number(to.saturating_add(1)),
                self.number(to.saturating_add(reserved))
            )?;
        }
        Ok(())
    }

    /// Writes one group and reports whether both bitmaps were readable.
    /// # Errors
    /// Reports a truncated superblock or closed output.
    fn group(
        &self,
        out: &mut impl Write,
        media: &Media,
        sb: &Superblock,
        group: &Group,
    ) -> io::Result<bool> {
        let (first, last) = sb.group_blocks(group.number);
        write!(
            out,
            "Group {}: (Blocks {}-{})",
            group.number,
            self.number(first),
            self.number(last)
        )?;
        if sb.descriptor_checksums()? {
            write!(out, " csum 0x{:04x}", group.checksum)?;
            if let Some(expected) = group.expected_checksum.filter(|sum| *sum != group.checksum) {
                write!(out, " (EXPECTED 0x{expected:04x})")?;
            }
        }
        let states: Vec<_> = [
            (INODE_UNINIT, "INODE_UNINIT"),
            (BLOCK_UNINIT, "BLOCK_UNINIT"),
            (ITABLE_ZEROED, "ITABLE_ZEROED"),
        ]
        .into_iter()
        .filter(|(bit, _)| group.flags & bit != 0)
        .map(|(_, name)| name)
        .collect();
        if states.is_empty() {
            writeln!(out)?;
        } else {
            writeln!(out, " [{}]", states.join(", "))?;
        }
        self.copies(out, sb, group.number)?;
        let checksums = sb.checksum_seed()?.is_some();
        for (name, block, checksum) in [
            ("Block", group.block_bitmap, group.block_bitmap_checksum),
            ("Inode", group.inode_bitmap, group.inode_bitmap_checksum),
        ] {
            write!(
                out,
                "  {name} bitmap at {}{}",
                self.number(block),
                Self::relative(sb, group.number, block)
            )?;
            if checksums {
                write!(out, ", csum 0x{checksum:08x}")?;
            }
            writeln!(out)?;
        }
        let table = group.inode_table;
        writeln!(
            out,
            "  Inode table at {}-{}{}",
            self.number(table),
            self.number(table.saturating_add(inode_table_blocks(sb).saturating_sub(1))),
            Self::relative(sb, group.number, table)
        )?;
        write!(
            out,
            "  {} free {}, {} free inodes, {} directories",
            group.free_clusters,
            if sb.bigalloc()? { "clusters" } else { "blocks" },
            group.free_inodes,
            group.directories
        )?;
        if group.unused_inodes != 0 {
            write!(out, ", {} unused inodes", group.unused_inodes)?;
        }
        writeln!(out)?;
        let mut complete = true;
        for (name, ranges) in [
            ("blocks", group.free_blocks(media, sb)),
            ("inodes", group.free_inodes(media, sb)),
        ] {
            match ranges {
                Ok(ranges) => writeln!(out, "  Free {name}: {}", self.ranges(&ranges))?,
                Err(error) => {
                    eprintln!("dumpe2fs: group {}: free {name}: {error}", group.number);
                    complete = false;
                }
            }
        }
        Ok(complete)
    }

    /// Writes one group as colon-separated locations, with -1 for absent copies.
    /// # Errors
    /// Reports a truncated superblock or closed output.
    fn group_fields(&self, out: &mut impl Write, sb: &Superblock, group: &Group) -> io::Result<()> {
        let absent = || "-1".to_owned();
        let copy = sb.superblock_copy(group.number)?;
        let descriptors = sb.descriptor_blocks(group.number)?;
        writeln!(
            out,
            "{}:{}:{}:{}:{}:{}:{}",
            group.number,
            self.number(sb.group_blocks(group.number).0),
            copy.map_or_else(absent, |block| self.number(block)),
            descriptors.map_or_else(absent, |(from, to, contiguous)| if contiguous {
                format!("{}-{}", self.number(from), self.number(to))
            } else {
                self.number(from)
            }),
            self.number(group.block_bitmap),
            self.number(group.inode_bitmap),
            self.number(group.inode_table)
        )
    }

    /// Writes the selected sections and reports whether every group was complete.
    /// # Errors
    /// Reports unknown features, unreadable metadata or closed output. Sections already written
    /// stay valid.
    fn write(&self, out: &mut impl Write, media: &Media, sb: &Superblock) -> io::Result<bool> {
        let mut complete = true;
        let [compatible, incompatible, read_only] = sb.features()?;
        let unknown: Vec<_> = feature_names([0, incompatible, read_only], FEATURES)
            .into_iter()
            .filter(|name| name.starts_with("FEATURE_"))
            .collect();
        if !self.force && !unknown.is_empty() {
            return Err(media::damaged(format!(
                "unknown features {} (use -f to continue)",
                unknown.join(" ")
            )));
        }
        if self.bad {
            for block in bad_blocks(media, sb)? {
                writeln!(out, "{block}")?;
            }
            return Ok(complete);
        }
        let device = incompatible & INCOMPAT_JOURNAL_DEV != 0;
        if self.fields {
            writeln!(out, "\ngroup:block:super:gdt:bbitmap:ibitmap:itable")?;
            if !device {
                for group in groups(media, sb) {
                    self.group_fields(out, sb, &group?)?;
                }
            }
            return Ok(complete);
        }
        identity(out, sb)?;
        geometry(out, sb)?;
        history(out, sb)?;
        references(out, sb)?;
        let bad = bad_blocks(media, sb)?;
        if !bad.is_empty() {
            let list: Vec<_> = bad.iter().map(u64::to_string).collect();
            writeln!(out, "Bad blocks: {}", list.join(", "))?;
        }
        if device || compatible & 4 != 0 {
            journal(out, media, sb)?;
        }
        protection(out, media, sb)?;
        if device {
            return Ok(complete);
        }
        writeln!(out)?;
        if !self.header {
            // The bad block list replaces one of the separating lines.
            if bad.is_empty() {
                writeln!(out)?;
            }
            for group in groups(media, sb) {
                complete &= self.group(out, media, sb, &group?)?;
            }
        }
        Ok(complete)
    }
}

/// Reads `superblock=N` and `blocksize=N`, separated by commas.
/// # Errors
/// Rejects unknown names, malformed numbers and impossible block sizes.
fn extended(value: &str, selection: &mut Selection) -> Result<(), String> {
    for option in value.split(',') {
        let invalid = || format!("invalid extended option '{option}'");
        let (name, number) = option.split_once('=').ok_or_else(invalid)?;
        match name {
            "superblock" => selection.block = Some(number.parse().map_err(|_| invalid())?),
            "blocksize" => {
                let size: u32 = number.parse().map_err(|_| invalid())?;
                if !size.is_power_of_two() || !(1024..=65536).contains(&size) {
                    return Err(invalid());
                }
                selection.block_size = Some(size);
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

/// # Errors
/// Reports invalid options before opening the media, then the first unreadable structure.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "bfghxVo", &[]);
    let mut report = Report::default();
    let mut hex = false;
    let mut selection = Selection::default();
    while let Some(flag) = options.next_flag()? {
        match flag {
            'b' => report.bad = true,
            'f' => report.force = true,
            'g' => report.fields = true,
            'h' => report.header = true,
            'x' => hex = true,
            'V' => {
                println!("dumpe2fs (ext4-win) {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            _ => extended(&options.value()?, &mut selection)?,
        }
    }
    let operands = options.into_operands();
    let [name] = operands.as_slice() else {
        return Err("expected one device or image".into());
    };
    let failed = |error: io::Error| format!("'{name}': {error}");
    let media = Media::open(name).map_err(failed)?;
    let superblock = Superblock::read(&media, selection).map_err(failed)?;
    if hex {
        let wide = superblock.wide().map_err(failed)?;
        report.hex = Some(if wide { 8 } else { 4 });
    }
    let mut status = ExitCode::SUCCESS;
    if !superblock.checksum_matches().map_err(failed)? {
        eprintln!("dumpe2fs: '{name}': superblock checksum does not match");
        status = ExitCode::FAILURE;
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    let written = report.write(&mut out, &media, &superblock);
    out.flush().map_err(failed)?;
    if !written.map_err(failed)? {
        status = ExitCode::FAILURE;
    }
    Ok(status)
}
fn main() -> ExitCode {
    ext4ctl::command("dumpe2fs", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Units, unnamed bits and option syntax must not lose information.
    #[test]
    fn values_keep_their_magnitude() {
        for (seconds, text) in [
            (0, "<none>"),
            (90, "0:01:30"),
            (694_861, "1 week, 1 day, 1:01:01"),
            (15_552_000, "6 months"),
        ] {
            assert_eq!(interval(seconds), text);
        }
        for (kib, text) in [
            (8191, "8191 kB"),
            (8192, "8 MB"),
            (8_388_607, "8192 MB"),
            (8_388_608, "8 GB"),
        ] {
            assert_eq!(written(kib), text);
        }
        assert_eq!(
            feature_names([0x80, 0x40, 1], FEATURES),
            ["FEATURE_C7", "extent", "sparse_super"]
        );
        assert_eq!(mount_options(0x100c), "user_xattr acl MNTOPT_12");
        let mut selection = Selection::default();
        assert!(extended("superblock=32768,blocksize=4096", &mut selection).is_ok());
        assert_eq!(
            (selection.block, selection.block_size),
            (Some(32768), Some(4096))
        );
        for invalid in ["superblock", "superblock=x", "blocksize=1000", "other=1"] {
            assert!(extended(invalid, &mut selection).is_err());
        }
    }
}
