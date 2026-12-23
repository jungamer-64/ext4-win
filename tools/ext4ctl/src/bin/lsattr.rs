//! Show committed ext4 flags without assuming a directory or following the final link.
use ext4ctl::Selection;
use std::{path::Path, process::ExitCode};

/// Attribute output selects the inode itself with -d, otherwise the directory's children.
const USAGE: &str = "Usage: lsattr [-Radlpv] [FILE...]
  -R  descend through directories
  -a  include dot files
  -d  list directory inodes
  -l  print attribute names
  -p  print project IDs
  -v  print inode generations";

/// Positions in the compact Linux flags column. Only persistent ext4 bits are displayed.
const FLAGS: &[(u32, char, &str)] = &[
    (0x1, 's', "Secure_Deletion"),
    (0x2, 'u', "Undelete"),
    (0x8, 'S', "Synchronous_Updates"),
    (0x10000, 'D', "Synchronous_Directory_Updates"),
    (0x10, 'i', "Immutable"),
    (0x20, 'a', "Append_Only"),
    (0x40, 'd', "No_Dump"),
    (0x80, 'A', "No_Atime"),
    (0x4, 'c', "Compression_Requested"),
    (0x800, 'E', "Encrypted"),
    (0x4000, 'j', "Journaled_Data"),
    (0x1000, 'I', "Indexed_directory"),
    (0x8000, 't', "No_Tailmerging"),
    (0x20000, 'T', "Top_of_Directory_Hierarchies"),
    (0x80000, 'e', "Extents"),
    (0x800000, 'C', "No_COW"),
    (0x2000000, 'x', "DAX"),
    (0x40000000, 'F', "Casefold"),
    (0x10000000, 'N', "Inline_Data"),
    (0x20000000, 'P', "Project_Hierarchy"),
    (0x100000, 'V', "Verity"),
    (0x400, 'm', "Dont_Compress"),
];

/// Keeps unrecognized format bits out of the symbolic names.
fn display(flags: u32, long: bool) -> String {
    if long {
        let names = FLAGS
            .iter()
            .filter(|(mask, _, _)| flags & mask != 0)
            .map(|(_, _, n)| *n)
            .collect::<Vec<_>>();
        if names.is_empty() {
            "---".into()
        } else {
            names.join(", ")
        }
    } else {
        FLAGS
            .iter()
            .map(|(mask, c, _)| if flags & mask != 0 { *c } else { '-' })
            .collect()
    }
}

/// # Errors
/// Only an ext4-win handle can provide this record.
fn read(path: &Path) -> Result<ext4_core::InodeAttributes, String> {
    #[cfg(windows)]
    {
        windows_host::inode_attributes(path).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Err(format!("{} requires Windows", path.display()))
    }
}

/// # Errors
/// Invalid options are diagnosed before enumeration.
fn run(args: Vec<String>) -> Result<ExitCode, ext4ctl::CommandExit> {
    let mut paths = Vec::new();
    let (mut recursive, mut directory, mut hidden, mut project, mut generation, mut long) =
        (false, false, false, false, false, false);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        ext4ctl::CommandExit::check_option(&arg)?;
        if arg == "--" {
            paths.extend(args);
            break;
        }
        if let Some(options) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            for option in options.chars() {
                match option {
                    'R' => recursive = true,
                    'd' => directory = true,
                    'a' => hidden = true,
                    'p' => project = true,
                    'v' => generation = true,
                    'l' => long = true,
                    'V' => eprintln!("lsattr (ext4-win) {}", env!("CARGO_PKG_VERSION")),
                    _ => return Err(format!("unknown option -{option}").into()),
                }
            }
        } else {
            paths.push(arg);
        }
    }
    if paths.is_empty() {
        paths.push(".".into());
    }
    let selection = if directory {
        Selection::Named
    } else {
        Selection::Contents { hidden, recursive }
    };
    ext4ctl::visit_paths("lsattr", &paths, selection, false, |path, _| {
        let value = read(path)?;
        let attributes = display(value.flags, long);
        if project {
            print!(
                "{:5} ",
                value.project_id.map_or(0, ext4_core::Ext4ProjectId::as_u32)
            );
        }
        if generation {
            print!("{:<10} ", value.generation.as_u32());
        }
        if long {
            println!("{:28} {attributes}", path.display());
        } else {
            println!("{attributes} {}", path.display());
        }
        Ok(())
    })
    .map_err(Into::into)
}
fn main() -> ExitCode {
    ext4ctl::command("lsattr", USAGE, run)
}

#[cfg(test)]
mod tests {
    /// # Panics
    /// Flags of different provenance must retain distinct columns.
    #[test]
    fn inode_flags() {
        assert_eq!(super::display(0x4008_1000, false), "-----------I--e--F----");
        assert_eq!(
            super::display(0x7010_0400, true),
            "Casefold, Inline_Data, Project_Hierarchy, Verity, Dont_Compress"
        );
    }
}
