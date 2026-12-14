#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

#[test]
fn directory_file_index_uses_zero_beyond_the_u32_ordinal_domain() {
    assert_eq!(super::directory_file_index(0), 0);
    assert_eq!(super::directory_file_index(u64::from(u32::MAX)), u32::MAX);
    assert_eq!(super::directory_file_index(u64::from(u32::MAX) + 1), 0);
}

#[test]
fn directory_name_selection_preserves_cursor_on_allocation_failure() {
    use super::*;
    let result = (|| -> DriverResult<()> {
        let name = ext4_core::Ext4Name::new(b"caf\xC3\xA9")?;
        let pattern = DirectoryPattern::All;
        let mut cursor = DirectoryCursor::start();
        cursor.seek_ordinal(4);
        let before = cursor;
        let mut next = cursor;
        next.seek_ordinal(5);

        assert_eq!(
            select_directory_name(
                Err(DriverError::InsufficientResources),
                None,
                &pattern,
                &mut cursor,
                &next,
            ),
            Err(DriverError::InsufficientResources)
        );
        assert_eq!(cursor, before);
        let selected = select_directory_name(
            WindowsName::from_ext4(&name),
            None,
            &pattern,
            &mut cursor,
            &next,
        )?;
        let expected = [0x0063, 0x0061, 0x0066, 0x00E9];
        assert_eq!(
            selected.as_ref().map(WindowsName::utf16),
            Some(expected.as_slice())
        );
        assert_eq!(cursor, before);

        for bytes in [b"a:b".as_slice(), b"\xFF".as_slice()] {
            cursor = before;
            let name = ext4_core::Ext4Name::new(bytes)?;
            assert_eq!(
                select_directory_name(
                    WindowsName::from_ext4(&name),
                    None,
                    &pattern,
                    &mut cursor,
                    &next,
                ),
                Ok(None)
            );
            assert_eq!(cursor, next);
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_match_all_keeps_the_long_name_when_an_alias_is_visible() {
    use super::*;
    let result = (|| -> DriverResult<()> {
        let long_name = ext4_core::Ext4Name::new("Long caf\u{e9} document.txt".as_bytes())?;
        let name = WindowsName::from_ext4(&long_name)?;
        let alias_units = "LONGCA~1.TXT"
            .encode_utf16()
            .collect::<alloc::vec::Vec<_>>();
        let alias = crate::short_name::ShortName::from_utf16(alias_units.as_slice())?;
        let mut cursor = DirectoryCursor::start();
        cursor.seek_ordinal(2);
        let before = cursor;
        let mut next = cursor;
        next.seek_ordinal(3);

        let selected = select_directory_name(
            WindowsName::from_ext4(&long_name),
            Some(alias),
            &DirectoryPattern::All,
            &mut cursor,
            &next,
        )?;
        assert_eq!(selected, Some(name));
        assert_eq!(cursor, before);
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_capacity_allows_a_prefix_only_at_the_start_of_the_output() {
    use super::*;
    let result = (|| -> DriverResult<()> {
        let name = WindowsName::from_utf16(&[u16::from(b'x'); 255])?;
        for class in [
            DirectoryInformationClass::Names,
            DirectoryInformationClass::Directory,
            DirectoryInformationClass::IdBoth,
        ] {
            let layout = DirectoryRecordLayout::new(class, &name)?;
            assert_eq!(
                layout.admit(0, layout.name_offset - 1, true),
                Err(DriverError::BufferTooSmall)
            );
            assert_eq!(
                layout.admit(0, layout.name_offset, true)?,
                Some(DirectoryRecordExtent::Prefix(layout.name_offset))
            );
            assert_eq!(
                layout.admit(0, layout.unpadded_size - 1, true)?,
                Some(DirectoryRecordExtent::Prefix(layout.unpadded_size - 1))
            );
            assert_eq!(
                layout.admit(0, layout.unpadded_size, true)?,
                Some(DirectoryRecordExtent::Complete)
            );
            assert_eq!(
                layout.admit(16, 16 + layout.unpadded_size - 1, false)?,
                None
            );
            assert_eq!(
                layout.admit(16, 16 + layout.unpadded_size, false)?,
                Some(DirectoryRecordExtent::Complete)
            );
        }
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_staging_allocates_only_after_a_match() {
    use super::*;
    let result = (|| -> DriverResult<()> {
        let name = WindowsName::from_utf16(&[u16::from(b'f'), u16::from(b'o'), u16::from(b'o')])?;
        let pattern = DirectoryPattern::from_prepared(
            &PreparedDirectoryPattern::Name(DriverVec::try_copied_from_slice(&[u16::from(b'z')])?),
            NameCase::Exact,
        )?;
        let mut cursor = DirectoryCursor::start();
        let mut next = cursor;
        next.seek_ordinal(1);
        let mut packed = DriverVec::new();
        assert_eq!(
            select_directory_name(
                WindowsName::from_utf16(name.utf16()),
                None,
                &pattern,
                &mut cursor,
                &next
            )?,
            None
        );
        assert_eq!(cursor, next);
        assert!(packed.is_empty());

        let layout = DirectoryRecordLayout::new(DirectoryInformationClass::Names, &name)?;
        let mut expected = [0_u8; 18];
        pack_name_record(&mut expected, 0, 7, &name)?;
        let complete = layout
            .admit(0, 4096, true)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        pack_staged_directory_record(
            &mut packed,
            0,
            4096,
            DirectoryEntryEmission::Single,
            complete,
            layout,
            |output, start| pack_name_record(output, start, 7, &name),
        )?;
        assert_eq!(packed.as_slice(), expected);

        let mut packed = DriverVec::new();
        let prefix = layout
            .admit(0, 13, true)?
            .ok_or(DriverError::InternalInvariantViolation)?;
        assert_eq!(prefix, DirectoryRecordExtent::Prefix(13));
        pack_staged_directory_record(
            &mut packed,
            0,
            13,
            DirectoryEntryEmission::Multiple,
            prefix,
            layout,
            |output, start| pack_name_record(output, start, 7, &name),
        )?;
        assert_eq!(packed.as_slice(), expected);
        assert_eq!(packed.as_slice().get(..13), expected.get(..13));

        let mut packed = DriverVec::new();
        pack_staged_directory_record(
            &mut packed,
            0,
            4096,
            DirectoryEntryEmission::Multiple,
            complete,
            layout,
            |output, start| pack_name_record(output, start, 7, &name),
        )?;
        let backing = packed.as_slice().as_ptr();
        pack_staged_directory_record(
            &mut packed,
            layout.padded_size,
            4096,
            DirectoryEntryEmission::Multiple,
            complete,
            layout,
            |output, start| pack_name_record(output, start, 7, &name),
        )?;
        assert_eq!(packed.len(), 4096);
        assert_eq!(packed.as_slice().as_ptr(), backing);
        assert_eq!(packed.as_slice().get(..18), Some(expected.as_slice()));
        assert_eq!(packed.as_slice().get(18..24), Some([0_u8; 6].as_slice()));
        assert_eq!(packed.as_slice().get(24..42), Some(expected.as_slice()));
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn directory_multiple_staging_grows_across_records_and_stops_at_capacity() {
    use super::*;
    let result = (|| -> DriverResult<()> {
        let name = WindowsName::from_utf16(&[u16::from(b'f'), u16::from(b'o'), u16::from(b'o')])?;
        let layout = DirectoryRecordLayout::new(DirectoryInformationClass::Names, &name)?;
        assert_eq!((layout.unpadded_size, layout.padded_size), (18, 24));
        // 410 records need 9834 bytes without the last six bytes of alignment padding.
        for capacity in [64 * 1024, 9834] {
            let mut packed = DriverVec::new();
            let mut previous = None;
            for (index, start) in (0_u32..410).zip((0..capacity).step_by(layout.padded_size)) {
                let extent = layout
                    .admit(start, capacity, previous.is_none())?
                    .ok_or(DriverError::InternalInvariantViolation)?;
                assert_eq!(extent, DirectoryRecordExtent::Complete);
                let old_len = packed.len();
                let backing = packed.as_slice().as_ptr();
                pack_staged_directory_record(
                    &mut packed,
                    start,
                    capacity,
                    DirectoryEntryEmission::Multiple,
                    extent,
                    layout,
                    |output, offset| pack_name_record(output, offset, index, &name),
                )?;
                // The first sparse result uses 4 KiB even for a 64 KiB caller. Records
                // 170 and 341 straddle the old allocation rather than starting beyond it.
                let expected = match index {
                    0..=169 => 4096,
                    170..=340 => 8192,
                    _ => capacity.min(16384),
                };
                assert_eq!(packed.len(), expected);
                if old_len == expected {
                    assert_eq!(packed.as_slice().as_ptr(), backing);
                }
                if let Some(offset) = previous {
                    LittleEndianOutput::new(packed.as_mut_slice()).write_u32(
                        record_field_offset(offset, DIRECTORY_NEXT_ENTRY_OFFSET)?,
                        24,
                    )?;
                }
                previous = Some(start);
            }
            let bytes = packed
                .as_slice()
                .get(..9834)
                .ok_or(DriverError::InternalInvariantViolation)?;
            let (records, last) = bytes.as_chunks::<24>();
            assert_eq!(records.len(), 409);
            for (index, record) in (0_u32..).zip(records) {
                let mut expected = [0_u8; 24];
                pack_name_record(&mut expected, 0, index, &name)?;
                LittleEndianOutput::new(&mut expected).write_u32(wire_offset(0), 24)?;
                assert_eq!(record, &expected);
            }
            let mut expected = [0_u8; 18];
            pack_name_record(&mut expected, 0, 409, &name)?;
            assert_eq!(last, expected);
        }
        assert_eq!(layout.admit(9840, 9834, false)?, None);
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}
