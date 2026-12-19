//! Fscrypt context selection from the transaction's authoritative staged inode and xattr images.

use crate::disk_format::dir::{DirectoryEntry as RawDirectoryEntry, DirectoryEntryKind};
use crate::disk_format::inode::{Inode, InodeId};
use crate::disk_format::name::Ext4Name;
use crate::error::{Error, Result};
use crate::protection::crypto::CryptographicOperation;
use crate::protection::fscrypt::{FscryptContextV2, FscryptInodeKey};
use crate::volume::directory::PreparedDirectoryLookup;

use super::*;

impl MetadataMutation<'_, '_> {
    /// Selects a required context from the latest staged inode and external xattr block images.
    /// # Errors
    /// Returns deleted or malformed inode, storage, allocation, or invalid-context failure.
    pub(super) fn fscrypt_context_for_inode(&mut self, inode: &Inode) -> Result<FscryptContextV2> {
        let raw = if inode.links_count() == crate::Ext4LinkCount::Unlinked {
            self.volume.read_stream_record(inode)?
        } else {
            self.raw_inode_for_policy(inode.id())?
        };
        let xattrs = self.xattr_set_for_raw_inode(&raw)?;
        let value = xattrs
            .encryption_context()
            .ok_or(Error::InvalidEncryptionContext)?;
        FscryptContextV2::parse(value.bytes())
    }

    /// Binds the selected staged context to the operation's observed mount-key snapshot.
    /// # Errors
    /// Returns context-selection, resource-observation, or missing-key failure.
    pub(super) fn fscrypt_key_for_inode(&mut self, inode: &Inode) -> Result<FscryptInodeKey<'_>> {
        let context = self.fscrypt_context_for_inode(inode)?;
        self.volume.fscrypt_key(context)
    }

    /// Prepares a query from this transaction's staged directory context and observed key snapshot.
    /// # Errors
    /// Returns context, encoding, allocation, crypto or missing-key display failure.
    pub(super) fn prepare_directory_lookup<'name>(
        &mut self,
        parent: &Inode,
        name: &'name Ext4Name,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<PreparedDirectoryLookup<'name>> {
        let context = if parent.protection().is_encrypted() && !matches!(name.bytes(), b"." | b"..")
        {
            Some(self.fscrypt_context_for_inode(parent)?)
        } else {
            None
        };
        self.volume
            .prepare_directory_lookup(parent, context, name, crypto)
    }

    /// Encodes a complete record while the plaintext and its directory key are both available.
    /// # Errors
    /// Returns encoding, context, key, allocation or cryptographic failure before staging.
    pub(super) fn encode_directory_entry(
        &mut self,
        parent: &Inode,
        name: &Ext4Name,
        child: InodeId,
        kind: DirectoryEntryKind,
        crypto: &mut dyn CryptographicOperation,
    ) -> Result<RawDirectoryEntry> {
        let names = self.volume.superblock.name_semantics(parent)?;
        let comparison = names.key(name.bytes())?;
        if !parent.protection().is_encrypted() || matches!(name.bytes(), b"." | b"..") {
            return RawDirectoryEntry::new(child, name, kind);
        }
        let key = self.fscrypt_key_for_inode(parent)?;
        let ciphertext = key.encrypt_name(name, crypto)?;
        if parent.flags().has_casefold() {
            let hash = key.directory_hash_key(crypto)?.hash(comparison.bytes());
            RawDirectoryEntry::encrypted_casefold(child, &ciphertext, kind, hash)
        } else {
            RawDirectoryEntry::new(child, &ciphertext, kind)
        }
    }
}
