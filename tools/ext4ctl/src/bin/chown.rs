//! Assign owner and optional group on ext4 inodes.
use ext4ctl::ownership::{self, Operation};
use std::process::ExitCode;

/// Show explicitly selected Linux name databases separately from Windows accounts.
const USAGE: &str = "Usage: chown [-Rhfv] [OPTIONS] [OWNER][:[GROUP]] FILE...
       chown [-Rhfv] --reference=FILE FILE...
  -R, --recursive         walk real directories
  -h, --no-dereference    change the link itself
  -f, --silent            suppress file errors
  -v, --verbose           show acknowledged operations
      --passwd FILE       resolve owners and login groups from passwd
      --group FILE        resolve group names from a group file
  Names otherwise use the Windows account and mounted SID mapping.";

fn main() -> ExitCode {
    ext4ctl::command("chown", USAGE, |args| {
        ownership::run(Operation::Chown, args)
    })
}
