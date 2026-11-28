use super::*;

/// Known debugfs descriptor residue is canonicalized without relaxing production parsing.
///
/// # Panics
///
/// Panics if UUID placement, unused high-word cleanup, or checksum refresh regresses.
#[test]
fn debugfs_descriptor_normalizer_accepts_only_recognized_residue() {
    let result = (|| -> TaskResult<()> {
        const BLOCK_BYTES: usize = 1024;
        const TAG_OFFSET: usize = 12;
        const TAIL_OFFSET: usize = BLOCK_BYTES - 4;
        let uuid = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
            0xFE, 0x0F,
        ];
        let mut block = vec![0_u8; BLOCK_BYTES];
        write_test_bytes(&mut block, TAG_OFFSET, &41_u32.to_be_bytes())?;
        write_test_bytes(&mut block, TAG_OFFSET + 4, &8_u32.to_be_bytes())?;
        let residue = uuid
            .get(8..12)
            .ok_or_else(|| std::io::Error::other("UUID residue range is absent"))?;
        write_test_bytes(&mut block, TAG_OFFSET + 8, residue)?;
        write_test_bytes(&mut block, TAG_OFFSET + 12, &0x1122_3344_u32.to_be_bytes())?;
        let checksum = jbd2_control_checksum(uuid, &block, TAIL_OFFSET)?;
        write_test_bytes(&mut block, TAIL_OFFSET, &checksum.to_be_bytes())?;

        let (count, changed) = normalize_debugfs_descriptor(&mut block, uuid, 16, true, false)?;
        assert_eq!(count, 1);
        assert!(changed);
        assert_eq!(
            block.get(TAG_OFFSET + 8..TAG_OFFSET + 12),
            Some([0_u8; 4].as_slice())
        );
        assert_eq!(
            block.get(TAG_OFFSET + 16..TAG_OFFSET + 32),
            Some(uuid.as_slice())
        );
        assert_eq!(
            read_be_u32(&block, TAIL_OFFSET)?,
            jbd2_control_checksum(uuid, &block, TAIL_OFFSET)?
        );
        Ok(())
    })();
    assert!(
        result.is_ok(),
        "descriptor normalization failed: {result:?}"
    );
}
/// Fixture commit timestamps are canonicalized only after their source checksum validates.
///
/// # Panics
///
/// Panics if deterministic timestamp encoding or commit checksum refresh regresses.
#[test]
fn debugfs_commit_normalizer_rechecks_and_refreshes_checksum() {
    let result = (|| -> TaskResult<()> {
        const CHECKSUM_OFFSET: usize = 0x10;
        let uuid = [0xA5_u8; 16];
        let mut block = vec![0_u8; 1024];
        write_test_bytes(&mut block, 0x30, &99_u64.to_be_bytes())?;
        write_test_bytes(&mut block, 0x38, &123_u32.to_be_bytes())?;
        let checksum = jbd2_control_checksum(uuid, &block, CHECKSUM_OFFSET)?;
        write_test_bytes(&mut block, CHECKSUM_OFFSET, &checksum.to_be_bytes())?;

        normalize_debugfs_commit_timestamp(&mut block, uuid, 1_700_000_000)?;
        assert_eq!(
            block.get(0x30..0x38),
            Some(1_700_000_000_u64.to_be_bytes().as_slice())
        );
        assert_eq!(block.get(0x38..0x3C), Some([0_u8; 4].as_slice()));
        assert_eq!(
            read_be_u32(&block, CHECKSUM_OFFSET)?,
            jbd2_control_checksum(uuid, &block, CHECKSUM_OFFSET)?
        );

        *block
            .get_mut(0)
            .ok_or_else(|| std::io::Error::other("empty commit block"))? ^= 1;
        assert!(normalize_debugfs_commit_timestamp(&mut block, uuid, 2).is_err());
        Ok(())
    })();
    assert!(result.is_ok(), "commit normalization failed: {result:?}");
}

/// Writes one private test wire field with production-equivalent range and length checks.
///
/// # Errors
///
/// Returns an error for offset overflow, a truncated destination, or a length mismatch.
fn write_test_bytes(block: &mut [u8], offset: usize, bytes: &[u8]) -> TaskResult<()> {
    let end = offset
        .checked_add(bytes.len())
        .ok_or_else(|| std::io::Error::other("test wire offset overflow"))?;
    let destination = block
        .get_mut(offset..end)
        .ok_or_else(|| std::io::Error::other("test wire field is truncated"))?;
    copy_exact_bytes(destination, bytes)
}
