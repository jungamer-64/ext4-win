//! ext4 on-disk structures and format-specific state machines.

pub(crate) mod acl;
pub(crate) mod dir;
pub(crate) mod directory_hash;
pub(crate) mod extent;
pub(crate) mod group;
pub(crate) mod inode;
pub(crate) mod journal;
pub(crate) mod mmp;
pub(crate) mod name;
pub(crate) mod orphan;
pub(crate) mod quota;
pub(crate) mod superblock;
pub(crate) mod xattr;
