//! Inspect an image or raw volume and extract files without modifying it.
use ext4ctl::{
    clock,
    media::{
        Media,
        attributes::{self, Attribute},
        directory::{ROOT, directory_path, entries, lookup},
        group::Group,
        inode::{Content, EXTENTS, INLINE_DATA, Inode, Kind, Mapping, visit_linked},
        le32,
        superblock::{Selection, Superblock},
    },
    options::Options,
};
use std::{
    fs::{self, File},
    io::{self, BufRead, Write},
    path::Path,
    process::ExitCode,
};

/// Editing requests are not offered, so `-w` is rejected instead of ignored.
const USAGE: &str =
    "Usage: debugfs [-b BLOCKSIZE] [-s SUPERBLOCK] [-f FILE | -R REQUEST] [-V] [DEVICE]
  -b  block size used with -s
  -s  use the superblock copy at this block
  -f  run requests from a file, or - for standard input
  -R  run one request
  -V  show version

DEVICE is an image file, a drive such as X: or a volume path. A drive needs an
elevated process. A mounted volume can change while it is read.
Media is opened read-only. Requests that would change it are not implemented.
The exit status is 1 when any request failed.

Requests:
  open DEVICE, close, params, quit
  cd DIR, chroot DIR, pwd, ls [-l | -p] [DIR]
  stat FILE, cat FILE, dump FILE OUTPUT, rdump PATH... DIRECTORY
  blocks FILE, ex [-l | -n] FILE, bmap FILE BLOCK, imap FILE
  testi FILE, testb BLOCK [COUNT], icheck BLOCK..., ncheck INODE...
  ea_list FILE, ea_get [-x | -V | -f OUTPUT] FILE NAME

FILE is a path or <INODE>. Quote names that contain spaces.";

/// Error text for one request, or the reason that ends it.
type Outcome = Result<(), String>;

/// Open media with the directories that relative names use.
struct Filesystem {
    /// Name given by the operator.
    name: String,
    /// Unmounted media.
    media: Media,
    /// Selected superblock copy.
    superblock: Superblock,
    /// Directory that stands for `/`.
    root: u32,
    /// Directory that relative names start from.
    current: u32,
}

/// Splits a request into words. Double quotes group text, and a doubled quote stands for one.
/// # Errors
/// Rejects an unterminated quote.
fn words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut text = line.chars().peekable();
    while let Some(character) = text.next() {
        match character {
            '"' if quoted && text.next_if_eq(&'"').is_some() => {
                word.get_or_insert_default().push('"');
            }
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            ' ' | '\t' | '\r' | '\n' if !quoted => words.extend(word.take()),
            other => word.get_or_insert_default().push(other),
        }
    }
    if quoted {
        return Err("unbalanced quotes".into());
    }
    words.extend(word);
    Ok(words)
}

/// Prints bytes as text, escaping everything that could act on a terminal.
fn printable(bytes: &[u8]) -> String {
    let mut text = String::new();
    for character in String::from_utf8_lossy(bytes).chars() {
        if character.is_control() {
            text.extend(character.escape_default());
        } else {
            text.push(character);
        }
    }
    text
}

/// Prints an attribute value as quoted text, or as hexadecimal bytes.
fn value_text(value: &[u8], hexadecimal: bool) -> String {
    let plain = value
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ');
    if plain && !hexadecimal {
        return format!("\"{}\"", String::from_utf8_lossy(value));
    }
    value.iter().map(|byte| format!("{byte:02x} ")).collect()
}

/// Names inclusive ranges in the compact notation of inode reports.
fn mapping_text(mapping: &Mapping) -> String {
    let range = |first: u64| {
        if mapping.blocks <= 1 {
            first.to_string()
        } else {
            format!(
                "{first}-{}",
                first.saturating_add(mapping.blocks.saturating_sub(1))
            )
        }
    };
    let label = match mapping.content {
        Content::Written => range(mapping.logical),
        Content::Unwritten => format!("{}[u]", range(mapping.logical)),
        Content::ExtentTree(level) => format!("ETB{level}"),
        Content::Indirect(1) => "IND".into(),
        Content::Indirect(2) => "DIND".into(),
        Content::Indirect(_) => "TIND".into(),
    };
    format!("({label}):{}", range(mapping.physical))
}

impl Filesystem {
    /// # Errors
    /// Reports unreadable media and media without a usable superblock.
    fn open(name: &str, selection: Selection) -> Result<Self, String> {
        let failed = |error: io::Error| format!("'{name}': {error}");
        let media = Media::open(name).map_err(failed)?;
        let superblock = Superblock::read(&media, selection).map_err(failed)?;
        if !superblock.checksum_matches().map_err(failed)? {
            eprintln!("debugfs: '{name}': superblock checksum does not match");
        }
        Ok(Self {
            name: name.into(),
            media,
            superblock,
            root: ROOT,
            current: ROOT,
        })
    }

    /// Resolves one operand.
    /// # Errors
    /// Reports missing names and unreadable inodes with the operand.
    fn find(&self, path: &str) -> Result<Inode, String> {
        lookup(&self.media, &self.superblock, self.root, self.current, path)
            .and_then(|number| self.inode(number))
            .map_err(|error| format!("{path}: {error}"))
    }

    /// # Errors
    /// Reports numbers outside the filesystem and unreadable tables.
    fn inode(&self, number: u32) -> io::Result<Inode> {
        Inode::read(&self.media, &self.superblock, number)
    }

    /// # Errors
    /// Reports operands that are missing or not directories.
    fn directory(&self, path: &str) -> Result<u32, String> {
        let inode = self.find(path)?;
        if inode.kind().map_err(|error| error.to_string())? != Kind::Directory {
            return Err(format!("{path}: not a directory"));
        }
        Ok(inode.number)
    }

    /// Writes the stored and decoded fields of one inode.
    /// # Errors
    /// Reports malformed attributes and mappings after the fields that precede them.
    fn stat(&self, out: &mut dyn Write, inode: &Inode) -> io::Result<()> {
        let wide = inode.extra(0x98)?;
        let kind = match inode.kind()? {
            Kind::Regular => "regular",
            Kind::Directory => "directory",
            Kind::Character => "character special",
            Kind::Block => "block special",
            Kind::Symlink => "symlink",
            Kind::Fifo => "FIFO",
            Kind::Socket => "socket",
            Kind::Unknown => "bad type",
        };
        writeln!(
            out,
            "Inode: {}   Type: {kind}    Mode:  0{:03o}   Flags: 0x{:x}",
            inode.number,
            inode.mode()? & 0o7777,
            inode.flags()?
        )?;
        write!(out, "Generation: {}    Version: 0x", inode.u32(0x64)?)?;
        if let Some(high) = wide {
            write!(out, "{high:08x}:")?;
        }
        writeln!(out, "{:08x}", inode.u32(0x24)?)?;
        write!(
            out,
            "User: {:>5}   Group: {:>5}   ",
            inode.owner()?,
            inode.group()?
        )?;
        if wide.is_some() {
            let project = inode.extra(0x9c)?.unwrap_or_default();
            write!(out, "Project: {project:>5}   ")?;
        }
        writeln!(
            out,
            "Size: {}\nFile ACL: {}\nLinks: {}   Blockcount: {}\nFragment:  Address: {}    Number: 0    Size: 0",
            inode.size()?,
            inode.attribute_block()?,
            inode.u16(0x1a)?,
            inode.sectors()?,
            inode.u32(0x70)?
        )?;
        for (label, base, extra) in [
            ("ctime", 0x0c, 0x84),
            ("atime", 0x08, 0x8c),
            ("mtime", 0x10, 0x88),
        ] {
            let date = clock::time(inode.time(base, extra)?);
            let seconds = inode.u32(base)?;
            match (wide, inode.extra(extra)?) {
                (Some(_), Some(extra)) => {
                    writeln!(out, " {label}: 0x{seconds:08x}:{extra:08x} -- {date}")?;
                }
                _ => writeln!(out, "{label}: 0x{seconds:08x} -- {date}")?,
            }
        }
        if wide.is_some()
            && let (Some(seconds), Some(extra)) = (inode.extra(0x90)?, inode.extra(0x94)?)
        {
            let date = clock::time(inode.time(0x90, 0x94)?);
            writeln!(out, "crtime: 0x{seconds:08x}:{extra:08x} -- {date}")?;
        }
        let deleted = inode.u32(0x14)?;
        if deleted != 0 {
            // The deletion time borrows the epoch bits of the change time.
            let date = clock::time(inode.time(0x14, 0x84)?);
            if wide.is_some() {
                let extra = inode.extra(0x84)?.unwrap_or_default();
                writeln!(out, " dtime: 0x{deleted:08x}:({extra:08x}) -- {date}")?;
            } else {
                writeln!(out, "dtime: 0x{deleted:08x} -- {date}")?;
            }
        }
        let extra = inode.extra_size()?;
        if let Some(size) = extra {
            writeln!(out, "Size of extra inode fields: {size}")?;
        }
        self.list_attributes(out, inode)?;
        if self.superblock.checksum_seed()?.is_some() {
            let high = match extra {
                Some(4..) => inode.u16(0x82)?,
                _ => 0,
            };
            writeln!(out, "Inode checksum: 0x{high:04x}{:04x}", inode.u16(0x7c)?)?;
        }
        self.contents(out, inode)
    }

    /// Writes the part of an inode report that depends on its type.
    /// # Errors
    /// Reports malformed mappings.
    fn contents(&self, out: &mut dyn Write, inode: &Inode) -> io::Result<()> {
        let inline = inode.flags()? & INLINE_DATA != 0;
        let kind = inode.kind()?;
        if kind == Kind::Symlink && (inline || inode.is_fast_symlink()?) {
            let mut target = Vec::new();
            inode.read_all(&self.media, &self.superblock, &mut |bytes| {
                target.extend_from_slice(bytes);
                Ok(())
            })?;
            return writeln!(out, "Fast link dest: \"{}\"", printable(&target));
        }
        if matches!(kind, Kind::Character | Kind::Block) {
            let area = inode.mapping_area()?;
            let old = le32(area, 0)?;
            let (note, major, minor) = if old == 0 {
                let device = le32(area, 4)?;
                (
                    "(New-style) ",
                    device >> 8 & 0xfff,
                    device & 0xff | device >> 12 & 0xf_ff00,
                )
            } else {
                ("", old >> 8 & 0xff, old & 0xff)
            };
            return writeln!(
                out,
                "{note}Device major/minor number: {major:02}:{minor:02} (hex {major:02x}:{minor:02x})"
            );
        }
        if inline {
            let size = inode.inline_data(&self.media, &self.superblock)?.len();
            return writeln!(out, "Size of inline data: {size}");
        }
        let mappings = inode.mappings(&self.media, &self.superblock)?;
        let list: Vec<_> = mappings.iter().map(mapping_text).collect();
        let list = list.join(", ");
        if inode.flags()? & EXTENTS != 0 {
            return writeln!(out, "EXTENTS:\n{list}");
        }
        writeln!(out, "BLOCKS:\n{list}")?;
        if !mappings.is_empty() {
            let total = mappings
                .iter()
                .fold(0_u64, |total, mapping| total.saturating_add(mapping.blocks));
            writeln!(out, "TOTAL: {total}\n")?;
        }
        Ok(())
    }

    /// Writes every attribute with its value when the value is short text.
    /// # Errors
    /// Reports malformed attribute storage.
    fn list_attributes(&self, out: &mut dyn Write, inode: &Inode) -> io::Result<()> {
        let found = attributes::read(&self.media, &self.superblock, inode)?;
        if found.is_empty() {
            return Ok(());
        }
        writeln!(out, "Extended attributes:")?;
        for attribute in found {
            write!(
                out,
                "  {} ({})",
                printable(&attribute.name),
                self.shown_length(inode, &attribute)?
            )?;
            if (1..40).contains(&attribute.length) && attribute.name != b"system.data" {
                let value = attribute.value(&self.media, &self.superblock)?;
                write!(out, " = {}", value_text(&value, false))?;
            }
            writeln!(out)?;
        }
        Ok(())
    }

    /// Length of a value. Inline contents are listed without their unused capacity.
    /// # Errors
    /// Reports a truncated inode.
    fn shown_length(&self, inode: &Inode, attribute: &Attribute) -> io::Result<u64> {
        let length = u64::from(attribute.length);
        if attribute.name == b"system.data" {
            return Ok(length.min(inode.size()?.saturating_sub(60)));
        }
        Ok(length)
    }

    /// Lists a directory in columns, in detail or as colon-free records.
    /// # Errors
    /// Reports unreadable directories and entries that name unreadable inodes.
    fn list(&self, out: &mut dyn Write, directory: &Inode, style: Listing) -> io::Result<()> {
        let mut column = 0_usize;
        for entry in entries(&self.media, &self.superblock, directory)? {
            let name = printable(&entry.name);
            if style == Listing::Columns {
                let text = format!(" {}  ({}) {name}   ", entry.inode, entry.length);
                let width = text.chars().count();
                if column.saturating_add(width) > 80 {
                    writeln!(out)?;
                    column = 0;
                }
                write!(out, "{text}")?;
                column = column.saturating_add(width);
                continue;
            }
            let inode = self.inode(entry.inode)?;
            let (mode, owner, group, size) =
                (inode.mode()?, inode.owner()?, inode.group()?, inode.size()?);
            if style == Listing::Detailed {
                writeln!(
                    out,
                    " {:>6}  {mode:>6o} ({})  {owner:>5}  {group:>5}   {size:>5} {} {name}",
                    entry.inode,
                    entry.kind,
                    clock::minute(inode.time(0x10, 0x88)?)
                )?;
                continue;
            }
            write!(out, "/{}/{mode:06o}/{owner}/{group}/{name}/", entry.inode)?;
            if inode.kind()? == Kind::Directory {
                writeln!(out, "/")?;
            } else {
                writeln!(out, "{size}/")?;
            }
        }
        writeln!(out)
    }

    /// Copies one file to a new or replaced local file.
    /// # Errors
    /// Reports unreadable contents and local write failures. A partial copy can remain.
    fn extract(&self, inode: &Inode, mut output: File) -> io::Result<()> {
        inode.read_all(&self.media, &self.superblock, &mut |bytes| {
            output.write_all(bytes)
        })?;
        output.sync_all()
    }

    /// Copies a tree without replacing anything. A failed entry does not stop its siblings.
    /// # Errors
    /// Counts entries that could not be copied after reporting each one.
    fn extract_tree(&self, number: u32, name: &[u8], parent: &Path, depth: u32) -> u32 {
        let shown = printable(name);
        let result = self.extract_entry(number, name, parent, depth);
        result.unwrap_or_else(|error| {
            eprintln!("rdump: {}: {error}", parent.join(shown).display());
            1
        })
    }

    /// # Errors
    /// Reports the failure of this entry. The count covers entries below it.
    fn extract_entry(
        &self,
        number: u32,
        name: &[u8],
        parent: &Path,
        depth: u32,
    ) -> io::Result<u32> {
        let target = parent.join(local_name(name)?);
        let inode = self.inode(number)?;
        match inode.kind()? {
            Kind::Regular => {
                self.extract(&inode, File::create_new(&target)?)?;
                Ok(0)
            }
            Kind::Directory => {
                let below = depth
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("directories are nested too deeply"))?;
                let listed = entries(&self.media, &self.superblock, &inode)?;
                fs::create_dir(&target)?;
                Ok(listed
                    .into_iter()
                    .filter(|entry| entry.name != b"." && entry.name != b"..")
                    .map(|entry| self.extract_tree(entry.inode, &entry.name, &target, below))
                    .fold(0, u32::saturating_add))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only regular files and directories are copied",
            )),
        }
    }

    /// Reports whether an allocation bitmap marks one inode.
    /// # Errors
    /// Reports numbers outside the filesystem and unreadable bitmaps.
    fn inode_in_use(&self, number: u32) -> io::Result<bool> {
        let (group, ..) = Inode::location(&self.media, &self.superblock, number)?;
        let free = Group::read(&self.media, &self.superblock, group)?
            .free_inodes(&self.media, &self.superblock)?;
        Ok(!contains(&free, number.into()))
    }

    /// Reports whether an allocation bitmap marks one block.
    /// # Errors
    /// Reports numbers outside every group and unreadable bitmaps.
    fn block_in_use(&self, block: u64) -> io::Result<bool> {
        let group = block
            .checked_sub(self.superblock.first_data_block)
            .and_then(|offset| offset.checked_div(self.superblock.blocks_per_group.into()))
            .and_then(|group| u32::try_from(group).ok())
            .filter(|_| block < self.superblock.blocks)
            .ok_or_else(|| io::Error::other(format!("block {block} is outside every group")))?;
        let free = Group::read(&self.media, &self.superblock, group)?
            .free_blocks(&self.media, &self.superblock)?;
        // Ranges name the first block of their last cluster.
        let ratio = u64::from(self.superblock.cluster_blocks).saturating_sub(1);
        Ok(!free
            .iter()
            .any(|(from, to)| (*from..=to.saturating_add(ratio)).contains(&block)))
    }

    /// Finds the inode that owns each block, including mapping and attribute blocks.
    /// # Errors
    /// Reports unreadable inode tables. Malformed inodes are reported and skipped.
    fn owners(&self, blocks: &[u64]) -> io::Result<(Vec<Option<u32>>, bool)> {
        let mut owners = vec![None; blocks.len()];
        let mut complete = true;
        visit_linked(&self.media, &self.superblock, &mut |inode| {
            let attribute = inode.attribute_block()?;
            let mappings = inode
                .mappings(&self.media, &self.superblock)
                .unwrap_or_else(|error| {
                    eprintln!("icheck: inode {}: {error}", inode.number);
                    complete = false;
                    Vec::new()
                });
            for (owner, block) in owners.iter_mut().zip(blocks) {
                let mapped = mappings.iter().any(|mapping| {
                    block
                        .checked_sub(mapping.physical)
                        .is_some_and(|offset| offset < mapping.blocks)
                });
                if owner.is_none() && (mapped || attribute != 0 && attribute == *block) {
                    *owner = Some(inode.number);
                }
            }
            Ok(())
        })?;
        Ok((owners, complete))
    }

    /// Prints every directory entry that names one of the inodes.
    /// # Errors
    /// Reports unreadable inode tables. Malformed directories are reported and skipped.
    fn names(&self, out: &mut dyn Write, wanted: &[u32]) -> io::Result<bool> {
        let mut complete = true;
        visit_linked(&self.media, &self.superblock, &mut |inode| {
            if inode.kind()? != Kind::Directory {
                return Ok(());
            }
            let listed = entries(&self.media, &self.superblock, inode).unwrap_or_else(|error| {
                eprintln!("ncheck: directory {}: {error}", inode.number);
                complete = false;
                Vec::new()
            });
            for entry in listed {
                if !wanted.contains(&entry.inode) || entry.name == b"." || entry.name == b".." {
                    continue;
                }
                let parent = directory_path(&self.media, &self.superblock, inode.number)
                    .unwrap_or_else(|_| format!("<{}>", inode.number));
                writeln!(out, "{}\t{parent}/{}", entry.inode, printable(&entry.name))?;
            }
            Ok(())
        })?;
        Ok(complete)
    }
}

/// Finds a position in inclusive ranges.
fn contains(ranges: &[(u64, u64)], position: u64) -> bool {
    ranges
        .iter()
        .any(|(from, to)| (*from..=*to).contains(&position))
}

/// Directory listing formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Listing {
    /// Inode, entry length and name in columns.
    Columns,
    /// One line with owner, size and modification time.
    Detailed,
    /// Slash-separated records.
    Records,
}

/// Accepts only names that stay inside their directory and that Windows stores unchanged.
/// # Errors
/// Reports names with separators, device syntax, control characters or trailing dots.
fn local_name(name: &[u8]) -> io::Result<&str> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidFilename,
            "name cannot be created in the local filesystem",
        )
    };
    let text = core::str::from_utf8(name).map_err(|_| invalid())?;
    let stem = text.split('.').next().unwrap_or_default().trim_end();
    let numbered = |prefix: &str| {
        stem.get(..3)
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && matches!(
                stem.get(3..),
                Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
            )
    };
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
        || numbered("COM")
        || numbered("LPT");
    if text.is_empty()
        || text.ends_with(['.', ' '])
        || text.contains(|character: char| character < ' ' || r#"<>:"/\|?*"#.contains(character))
        || device
    {
        return Err(invalid());
    }
    Ok(text)
}

/// Reads a non-negative number in decimal, or in hexadecimal after `0x`.
/// # Errors
/// Reports malformed numbers with the operand.
fn number(text: &str) -> Result<u64, String> {
    text.strip_prefix("0x")
        .map_or_else(|| text.parse(), |digits| u64::from_str_radix(digits, 16))
        .map_err(|_| format!("invalid number '{text}'"))
}

/// Adds the request name to a failure below it.
fn during(request: &str) -> impl Fn(io::Error) -> String {
    move |error| format!("{request}: {error}")
}

/// Turns reported partial results into a failed request.
/// # Errors
/// Reports that earlier diagnostics made the result incomplete.
fn whole(request: &str, complete: bool) -> Outcome {
    if complete {
        Ok(())
    } else {
        Err(format!("{request}: some structures could not be read"))
    }
}

/// Interpreter state between requests.
struct Session {
    /// Open media.
    filesystem: Option<Filesystem>,
    /// Superblock copy used by every open request.
    selection: Selection,
}

impl Session {
    /// # Errors
    /// Reports requests that need open media.
    fn filesystem(&mut self, request: &str) -> Result<&mut Filesystem, String> {
        self.filesystem
            .as_mut()
            .ok_or_else(|| format!("{request}: filesystem not open"))
    }

    /// Runs one request and reports whether the session continues.
    /// # Errors
    /// Reports unknown requests, invalid operands and unreadable media.
    fn run(&mut self, out: &mut dyn Write, line: &str) -> Result<bool, String> {
        let words = words(line)?;
        let Some((request, args)) = words.split_first() else {
            return Ok(true);
        };
        let request = request.as_str();
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let usage = || format!("{request}: invalid operands (see --help)");
        let failed = during(request);
        match (request, args.as_slice()) {
            ("quit" | "q", []) => return Ok(false),
            ("help" | "?", []) => writeln!(out, "{USAGE}").map_err(failed)?,
            ("open" | "open_filesys", [name]) => {
                if let Some(open) = &self.filesystem {
                    return Err(format!("{request}: '{}' is still open", open.name));
                }
                self.filesystem = Some(Filesystem::open(name, self.selection)?);
            }
            ("close" | "close_filesys", []) => {
                self.filesystem(request)?;
                self.filesystem = None;
            }
            ("params" | "show_debugfs_params", []) => {
                let name = self.filesystem.as_ref().map(|open| open.name.as_str());
                if name.is_some() {
                    writeln!(out, "Open mode: read-only").map_err(&failed)?;
                }
                writeln!(out, "Filesystem in use: {}", name.unwrap_or("--none--"))
                    .map_err(failed)?;
            }
            _ => self.inspect(out, request, &args).unwrap_or_else(|| {
                Err(match request {
                    "ls"
                    | "list_directory"
                    | "stat"
                    | "show_inode_info"
                    | "cd"
                    | "change_working_directory"
                    | "chroot"
                    | "change_root_directory"
                    | "pwd"
                    | "print_working_directory"
                    | "cat"
                    | "dump"
                    | "dump_inode"
                    | "rdump"
                    | "blocks"
                    | "ex"
                    | "extents"
                    | "dump_extents"
                    | "bmap"
                    | "imap"
                    | "testi"
                    | "testb"
                    | "icheck"
                    | "ncheck"
                    | "ea_list"
                    | "ea_get"
                    | "open"
                    | "close"
                    | "params"
                    | "quit"
                    | "help" => usage(),
                    _ => format!("{request}: request is not implemented"),
                })
            })?,
        }
        Ok(true)
    }

    /// Runs a request on open media, or returns nothing when its form is not recognized.
    fn inspect(&mut self, out: &mut dyn Write, request: &str, args: &[&str]) -> Option<Outcome> {
        Some(match (request, args) {
            ("cd" | "change_working_directory", [path]) => {
                self.filesystem(request).and_then(|open| {
                    open.current = open.directory(path)?;
                    Ok(())
                })
            }
            ("chroot" | "change_root_directory", [path]) => {
                self.filesystem(request).and_then(|open| {
                    open.root = open.directory(path)?;
                    Ok(())
                })
            }
            ("pwd" | "print_working_directory", []) => self
                .filesystem(request)
                .and_then(|open| working_directory(out, open).map_err(during(request))),
            ("ls" | "list_directory", args) => {
                let (style, path) = match args {
                    ["-l", path @ ..] => (Listing::Detailed, path),
                    ["-p", path @ ..] => (Listing::Records, path),
                    path => (Listing::Columns, path),
                };
                let path = match path {
                    [] => ".",
                    [path] if !path.starts_with('-') => path,
                    _ => return None,
                };
                self.filesystem(request).and_then(|open| {
                    let directory = if path == "." {
                        open.inode(open.current).map_err(during(path))?
                    } else {
                        open.find(path)?
                    };
                    open.list(out, &directory, style).map_err(during(path))
                })
            }
            ("rdump", [sources @ .., target]) if !sources.is_empty() => self
                .filesystem(request)
                .and_then(|open| extract_all(open, sources, target)),
            ("testb" | "icheck" | "ncheck", [_, ..]) => self
                .filesystem(request)
                .and_then(|open| search(out, open, request, args)),
            (_, args) => return self.inspect_file(out, request, args),
        })
    }

    /// Runs a request whose main operand is one file.
    fn inspect_file(
        &mut self,
        out: &mut dyn Write,
        request: &str,
        args: &[&str],
    ) -> Option<Outcome> {
        let (path, action) = match FileRequest::parse(request, args)? {
            Ok(parsed) => parsed,
            Err(error) => return Some(Err(format!("{request}: {error}"))),
        };
        Some(self.filesystem(request).and_then(|open| {
            let inode = open.find(path)?;
            action
                .run(open, &inode, out)
                .map_err(during(&format!("{request}: {path}")))
        }))
    }
}

/// Request that reports or copies something about one inode.
enum FileRequest<'a> {
    /// Print every field.
    Stat,
    /// Print the contents.
    Cat,
    /// Copy the contents to a local file, replacing it.
    Dump(&'a str),
    /// Print every physical block.
    Blocks,
    /// Print the selected parts of the extent tree.
    Extents {
        /// Include entries that refer to tree blocks.
        nodes: bool,
        /// Include entries that refer to data.
        leaves: bool,
    },
    /// Translate one logical block.
    Map(u64),
    /// Print the location of the record.
    Locate,
    /// Print the allocation bitmap state.
    Allocation,
    /// List extended attributes.
    Attributes,
    /// Read one extended attribute.
    Attribute(&'a str, Value<'a>),
}

impl<'a> FileRequest<'a> {
    /// Recognizes the operands of one request and returns the file among them.
    fn parse(request: &str, args: &[&'a str]) -> Option<Result<(&'a str, Self), String>> {
        Some(Ok(match (request, args) {
            ("stat" | "show_inode_info", [path]) => (path, Self::Stat),
            ("cat", [path]) => (path, Self::Cat),
            ("dump" | "dump_inode", [path, output]) if !path.starts_with('-') => {
                (path, Self::Dump(output))
            }
            ("blocks", [path]) => (path, Self::Blocks),
            ("ex" | "extents" | "dump_extents", [options @ .., path])
                if matches!(options, [] | ["-l" | "-n"]) =>
            {
                let nodes = options != ["-l"];
                let leaves = options != ["-n"];
                (path, Self::Extents { nodes, leaves })
            }
            ("bmap", [path, block]) => match number(block) {
                Ok(block) => (path, Self::Map(block)),
                Err(error) => return Some(Err(error)),
            },
            ("imap", [path]) => (path, Self::Locate),
            ("testi", [path]) => (path, Self::Allocation),
            ("ea_list", [path]) => (path, Self::Attributes),
            ("ea_get", ["-f", output, path, name]) => {
                (path, Self::Attribute(name, Value::File(output)))
            }
            ("ea_get", ["-x", path, name]) => (path, Self::Attribute(name, Value::Hexadecimal)),
            ("ea_get", ["-V", path, name]) => (path, Self::Attribute(name, Value::Raw)),
            ("ea_get", [path, name]) => (path, Self::Attribute(name, Value::Text)),
            _ => return None,
        }))
    }

    /// # Errors
    /// Reports malformed metadata, unreadable contents and local write failures.
    fn run(&self, open: &Filesystem, inode: &Inode, out: &mut dyn Write) -> io::Result<()> {
        match self {
            Self::Stat => open.stat(out, inode),
            Self::Cat => inode.read_all(&open.media, &open.superblock, &mut |bytes| {
                out.write_all(bytes)
            }),
            Self::Dump(output) => open.extract(inode, File::create(output)?),
            Self::Blocks => list_blocks(open, inode, out),
            Self::Extents { nodes, leaves } => list_extents(open, inode, out, *nodes, *leaves),
            Self::Map(logical) => match inode.map(&open.media, &open.superblock, *logical)? {
                Some((block, true)) => writeln!(out, "{block}"),
                Some((block, false)) => writeln!(out, "{block} (uninit)"),
                None => writeln!(out, "0"),
            },
            Self::Locate => {
                let (group, block, offset) =
                    Inode::location(&open.media, &open.superblock, inode.number)?;
                writeln!(
                    out,
                    "Inode {} is part of block group {group}\n\tlocated at block {block}, offset 0x{offset:04x}",
                    inode.number
                )
            }
            Self::Allocation => {
                let state = if open.inode_in_use(inode.number)? {
                    "marked"
                } else {
                    "not"
                };
                writeln!(out, "Inode {} is {state} in use", inode.number)
            }
            Self::Attributes => open.list_attributes(out, inode),
            Self::Attribute(name, output) => write_attribute(open, inode, out, name, output),
        }
    }
}

/// Destination and form of one attribute value.
enum Value<'a> {
    /// Quoted when it is plain text, hexadecimal otherwise.
    Text,
    /// Always hexadecimal.
    Hexadecimal,
    /// Unchanged bytes and a line break.
    Raw,
    /// Unchanged bytes in a local file.
    File(&'a str),
}

/// # Errors
/// Reports absent attributes, unreadable values and local write failures.
fn write_attribute(
    open: &Filesystem,
    inode: &Inode,
    out: &mut dyn Write,
    name: &str,
    output: &Value<'_>,
) -> io::Result<()> {
    let attribute = attributes::read(&open.media, &open.superblock, inode)?
        .into_iter()
        .find(|attribute| attribute.name == name.as_bytes())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("attribute '{name}' not found"),
            )
        })?;
    let value = attribute.value(&open.media, &open.superblock)?;
    match output {
        Value::File(path) => {
            let mut file = File::create(path)?;
            file.write_all(&value)?;
            file.sync_all()
        }
        Value::Raw => {
            out.write_all(&value)?;
            writeln!(out)
        }
        form => {
            write!(out, "{name} ({})", attribute.length)?;
            if !value.is_empty() {
                let hexadecimal = matches!(form, Value::Hexadecimal);
                write!(out, " = {}", value_text(&value, hexadecimal))?;
            }
            writeln!(out, "\n")
        }
    }
}

/// # Errors
/// Reports directories that their parents do not list.
fn working_directory(out: &mut dyn Write, open: &Filesystem) -> io::Result<()> {
    for (label, number) in [("[pwd] ", open.current), ("[root]", open.root)] {
        let path = directory_path(&open.media, &open.superblock, number)?;
        writeln!(out, "{label}  INODE: {number:>6}  PATH: {path}")?;
    }
    Ok(())
}

/// # Errors
/// Reports malformed mappings.
fn list_blocks(open: &Filesystem, inode: &Inode, out: &mut dyn Write) -> io::Result<()> {
    for mapping in inode.mappings(&open.media, &open.superblock)? {
        for block in mapping.physical..mapping.physical.saturating_add(mapping.blocks) {
            write!(out, "{block} ")?;
        }
    }
    writeln!(out)
}

/// Prints the extent tree in walk order.
/// # Errors
/// Reports malformed trees and inodes that do not use extents.
fn list_extents(
    open: &Filesystem,
    inode: &Inode,
    out: &mut dyn Write,
    nodes: bool,
    leaves: bool,
) -> io::Result<()> {
    let digits = |value: u64| value.max(1).ilog10().saturating_add(1).max(5);
    let extents = inode.extents(&open.media, &open.superblock)?;
    let size = inode.size()?.div_ceil(open.superblock.block_size.into());
    let [logical, physical] = [digits(size), digits(open.superblock.blocks)]
        .map(|digits| usize::try_from(digits).unwrap_or(5));
    writeln!(
        out,
        "Level Entries {:>2$} {:>3$} Length Flags",
        "Logical",
        "Physical",
        logical.saturating_mul(2).saturating_add(3),
        physical.saturating_mul(2).saturating_add(3)
    )?;
    for extent in extents {
        let mapping = extent.mapping;
        if !(if mapping.is_data() { leaves } else { nodes }) {
            continue;
        }
        write!(
            out,
            "{:>2}/{:>2} {:>3}/{:>3} {:>logical$} - {:>logical$} {:>physical$}",
            extent.level,
            extent.depth,
            extent.index,
            extent.entries,
            mapping.logical,
            extent.last,
            mapping.physical,
        )?;
        if mapping.is_data() {
            let last = mapping
                .physical
                .saturating_add(mapping.blocks)
                .saturating_sub(1);
            let flags = if mapping.content == Content::Unwritten {
                "Uninit"
            } else {
                ""
            };
            writeln!(out, " - {last:>physical$} {:>6} {flags}", mapping.blocks)?;
        } else {
            let length = extent
                .last
                .saturating_sub(mapping.logical)
                .saturating_add(1);
            writeln!(out, "{:>1$} {length:>6}", "", physical.saturating_add(3))?;
        }
    }
    Ok(())
}

/// Copies every source below an existing local directory.
/// # Errors
/// Reports a missing destination first, then the number of failed entries.
fn extract_all(open: &Filesystem, sources: &[&str], target: &str) -> Outcome {
    let target = Path::new(target);
    if !target.is_dir() {
        return Err(format!("rdump: '{}' is not a directory", target.display()));
    }
    let mut failures = 0_u32;
    for source in sources {
        let inode = open.find(source)?;
        let name = source.trim_end_matches('/').rsplit('/').next();
        let name = name.unwrap_or_default();
        let count = if name.is_empty() && inode.number == open.root {
            // The root directory has no name of its own, so its entries are copied.
            entries(&open.media, &open.superblock, &inode)
                .map_err(during(source))?
                .into_iter()
                .filter(|entry| entry.name != b"." && entry.name != b"..")
                .map(|entry| open.extract_tree(entry.inode, &entry.name, target, DEPTH))
                .fold(0, u32::saturating_add)
        } else {
            open.extract_tree(inode.number, name.as_bytes(), target, DEPTH)
        };
        failures = failures.saturating_add(count);
    }
    if failures == 0 {
        Ok(())
    } else {
        Err(format!("rdump: {failures} of the entries were not copied"))
    }
}

/// Deepest directory tree that extraction follows. Damaged media can contain cycles.
const DEPTH: u32 = 128;

/// Runs a request on block or inode numbers.
/// # Errors
/// Reports malformed numbers and unreadable media.
fn search(out: &mut dyn Write, open: &Filesystem, request: &str, args: &[&str]) -> Outcome {
    let numbers = args
        .iter()
        .map(|arg| number(arg))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{request}: {error}"))?;
    let failed = during(request);
    if request == "ncheck" {
        let inodes = numbers
            .into_iter()
            .map(u32::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "ncheck: inode number is out of range".to_owned())?;
        writeln!(out, "Inode\tPathname").map_err(&failed)?;
        return whole(request, open.names(out, &inodes).map_err(failed)?);
    }
    if request == "icheck" {
        let (owners, complete) = open.owners(&numbers).map_err(&failed)?;
        writeln!(out, "Block\tInode number").map_err(&failed)?;
        for (block, owner) in numbers.iter().zip(owners) {
            let owner = owner.map_or_else(|| "<block not found>".into(), |owner| owner.to_string());
            writeln!(out, "{block}\t{owner}").map_err(&failed)?;
        }
        return whole(request, complete);
    }
    let (first, count) = match numbers.as_slice() {
        [first] => (*first, 1),
        [first, count] => (*first, *count),
        _ => return Err("testb: expected a block and an optional count".into()),
    };
    for block in first..first.saturating_add(count) {
        let state = if open.block_in_use(block).map_err(&failed)? {
            "marked"
        } else {
            "not"
        };
        writeln!(out, "Block {block} {state} in use").map_err(&failed)?;
    }
    Ok(())
}

/// Runs requests from a stream and reports whether all of them succeeded.
/// # Errors
/// Reports a failed read or closed output.
fn serve(
    session: &mut Session,
    input: impl BufRead,
    out: &mut dyn Write,
    interactive: bool,
) -> Result<bool, String> {
    let failed = |error: io::Error| format!("request input: {error}");
    let mut success = true;
    let mut lines = input.lines();
    loop {
        if interactive {
            write!(out, "debugfs:  ")
                .and_then(|()| out.flush())
                .map_err(failed)?;
        }
        let Some(line) = lines.next() else {
            break;
        };
        let line = line.map_err(failed)?;
        if !interactive {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            writeln!(out, "debugfs: {line}").map_err(failed)?;
        }
        let result = session.run(out, &line);
        out.flush().map_err(failed)?;
        match result {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => {
                eprintln!("{error}");
                success = false;
            }
        }
    }
    Ok(success)
}

/// # Errors
/// Reports invalid options, unreadable request files and media that cannot be opened.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut options = Options::new(args, "bsfRV", &[]);
    let mut selection = Selection::default();
    let (mut file, mut request) = (None, None);
    while let Some(flag) = options.next_flag()? {
        match flag {
            'b' => {
                let size = u32::try_from(number(&options.value()?)?).unwrap_or(u32::MAX);
                if !size.is_power_of_two() || !(1024..=65536).contains(&size) {
                    return Err("invalid block size".into());
                }
                selection.block_size = Some(size);
            }
            's' => selection.block = Some(number(&options.value()?)?),
            'f' => file = Some(options.value()?),
            'R' => request = Some(options.value()?),
            _ => {
                println!("debugfs (ext4-win) {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
        }
    }
    if file.is_some() && request.is_some() {
        return Err("-f conflicts with -R".into());
    }
    let operands = options.into_operands();
    let filesystem = match operands.as_slice() {
        [] => None,
        [name] => Some(Filesystem::open(name, selection)?),
        _ => return Err("expected at most one device or image".into()),
    };
    let mut session = Session {
        filesystem,
        selection,
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    let success = if let Some(request) = request {
        let result = session.run(&mut out, &request);
        out.flush().map_err(during("output"))?;
        result?;
        true
    } else {
        match file.as_deref() {
            None => serve(&mut session, io::stdin().lock(), &mut out, true)?,
            Some("-") => serve(&mut session, io::stdin().lock(), &mut out, false)?,
            Some(name) => {
                let input = File::open(name).map_err(during(name))?;
                serve(&mut session, io::BufReader::new(input), &mut out, false)?
            }
        }
    };
    Ok(if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
fn main() -> ExitCode {
    ext4ctl::command("debugfs", USAGE, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Quoting must keep names intact, and an open quote must not run a shortened request.
    #[test]
    fn requests_split_at_unquoted_blanks() {
        assert_eq!(
            words("dump  \"a b\"\tc\"d\"\"e\" \"\"").as_deref(),
            Ok(["dump", "a b", "cd\"e", ""].map(String::from).as_slice())
        );
        assert!(words("cat \"a").is_err());
    }

    /// # Panics
    /// Names from the media must not select a device, a stream or another directory.
    #[test]
    fn extracted_names_stay_inside_the_destination() {
        for name in ["a", ".hidden", "console", "com10", "a b", "日本"] {
            assert!(matches!(local_name(name.as_bytes()), Ok(text) if text == name));
        }
        for name in [
            "", ".", "..", "a/b", r"a\b", "C:x", "a:b", "nul", "NUL.txt", "com1", "lpt²", "a.",
            "a ", "a\n", "a?",
        ] {
            assert!(local_name(name.as_bytes()).is_err(), "{name}");
        }
        assert!(local_name(&[0xff]).is_err());
    }
}
