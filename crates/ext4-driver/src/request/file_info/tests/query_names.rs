#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]

use super::*;
use crate::request::file_info::test_support::*;

#[test]
fn file_reference_uses_the_first_projectable_hard_link_path() {
    let result = (|| -> DriverResult<()> {
        let hidden = Ext4Name::new(b"a:b")?;
        let visible = Ext4Name::new(b"ok")?;
        let file = Ext4Name::new(b"file")?;
        let other = Ext4Name::new(b"other")?;
        let project = |parent: &Ext4Name, mut components: DriverVec<WindowsName>| {
            components
                .try_push_owned(WindowsName::from_ext4(parent)?)
                .map_err(|error| error.into_parts().0)?;
            assemble_relative_name(components.as_slice())
        };
        let links = [(&hidden, &file), (&visible, &file), (&visible, &other)];
        let path = first_reachable_link(links, project)?;
        assert!(
            path.as_slice()
                .iter()
                .copied()
                .eq("\\ok\\file".encode_utf16())
        );

        let hidden_leaf = Ext4Name::new(b"other:link")?;
        assert_eq!(
            first_reachable_link([(&hidden, &file), (&visible, &hidden_leaf)], project),
            Err(DriverError::NotSupported)
        );
        let suspended = DriverError::Core(ext4_core::Error::OperationSuspended);
        let pending = first_reachable_link(links, |parent, components| {
            if parent == &hidden {
                return Err(suspended);
            }
            project(parent, components)
        });
        assert_eq!(pending, Err(suspended));
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn relative_names_preserve_namespace_spelling() {
    let empty = super::assemble_relative_name(&[]);
    assert!(empty.is_ok());
    if let Ok(root) = empty {
        assert_eq!(root.as_slice(), &[0x005C]);
    }
    let components = ["表😀", "Parent", "Top"]
        .iter()
        .map(|name| WindowsName::from_ext4(&Ext4Name::new(name.as_bytes()).ok()?).ok())
        .collect::<Option<alloc::vec::Vec<_>>>();
    assert!(components.is_some());
    let Some(components) = components else {
        return;
    };
    let result = super::assemble_relative_name(&components);
    assert!(result.is_ok());
    if let Ok(result) = result {
        let expected = "\\Top\\Parent\\表😀"
            .encode_utf16()
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(result.as_slice(), expected.as_slice());
    }
}

#[test]
fn relative_names_preserve_long_paths_and_surrogate_pairs() {
    let result = (|| -> DriverResult<()> {
        let mut segments = (0..32)
            .map(|index| alloc::format!("Level{index:02}-{}", "x".repeat(200)))
            .collect::<alloc::vec::Vec<_>>();
        segments.push(alloc::string::String::from("File\u{1f642}.txt"));
        let components = segments
            .iter()
            .rev()
            .map(|name| WindowsName::from_ext4(&Ext4Name::new(name.as_bytes())?))
            .collect::<DriverResult<alloc::vec::Vec<_>>>()?;
        let expected = alloc::format!("\\{}", segments.join("\\"))
            .encode_utf16()
            .collect::<alloc::vec::Vec<_>>();
        let name = super::assemble_relative_name(components.as_slice())?;
        assert_eq!(name.as_slice(), expected.as_slice());
        Ok(())
    })();
    assert_eq!(result, Ok(()));
}

#[test]
fn name_information_packs_specification_vectors() {
    let name = [0x005C, 0x8868, 0xD83D, 0xDE00];
    let mut output = [0xA5; 16];
    assert_eq!(
        super::pack_name_information(&mut output, &name).and_then(|packed| packed.completion()),
        IrpCompletion::from_usize(12)
    );
    assert_eq!(
        output,
        [
            8, 0, 0, 0, 0x5C, 0, 0x68, 0x88, 0x3D, 0xD8, 0, 0xDE, 0xA5, 0xA5, 0xA5, 0xA5
        ]
    );

    let mut partial = [0xA5; 9];
    assert_eq!(
        super::pack_name_information(&mut partial, &name).and_then(|packed| packed.completion()),
        IrpCompletion::buffer_overflow(8)
    );
    assert_eq!(partial, [8, 0, 0, 0, 0x5C, 0, 0x68, 0x88, 0xA5]);
    assert_eq!(le_u32(&partial, 0), Some(8));

    let mut split_surrogate = [0xA5; 10];
    assert_eq!(
        super::pack_name_information(&mut split_surrogate, &name)
            .and_then(|packed| packed.completion()),
        IrpCompletion::buffer_overflow(10)
    );
    // The protocol truncates on WCHAR boundaries, including between surrogate code units.
    assert_eq!(
        split_surrogate,
        [8, 0, 0, 0, 0x5C, 0, 0x68, 0x88, 0x3D, 0xD8]
    );
}

#[test]
fn name_information_enforces_minimum_and_root_length() {
    for length in 0..8 {
        let mut output = alloc::vec![0xA5; length];
        assert_eq!(
            super::pack_name_information(&mut output, &[0x005C])
                .and_then(|packed| packed.completion()),
            Err(DriverError::InfoLengthMismatch)
        );
        assert!(output.iter().all(|byte| *byte == 0xA5));
    }
    let mut root = [0xA5; 8];
    assert_eq!(
        super::pack_name_information(&mut root, &[0x005C]).and_then(|packed| packed.completion()),
        IrpCompletion::from_usize(6)
    );
    assert_eq!(root, [2, 0, 0, 0, 0x5C, 0, 0xA5, 0xA5]);
}
