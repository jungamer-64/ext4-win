//! Native inheritance, modification and selection of stored security descriptors.
//!
//! The security runtime alone decides which entries a child receives and how a modification
//! combines with the current descriptor. Every result is copied into a validated owner.

use crate::kernel::status::{DriverError, DriverResult};
use ext4_security::NtDescriptor;

/// Identity and privilege decisions were made elsewhere or do not apply to a default.
const TRUSTED: u32 = wdk_sys::SEF_AVOID_OWNER_CHECK | wdk_sys::SEF_AVOID_PRIVILEGE_CHECK;

/// Selects automatic inheritance per list. As on NTFS, the directory's list must be managed by
/// automatic inheritance and the creator must supply no list, not even a defaulted one.
/// `supplied` holds the creator descriptor's control bits.
fn automatic_inheritance(parent: &NtDescriptor, supplied: u32) -> u32 {
    let control = u32::from(parent.control());
    let select = |inherited, present, flag| {
        if control & inherited == 0 || supplied & present != 0 {
            0
        } else {
            flag
        }
    };
    select(
        wdk_sys::SE_DACL_AUTO_INHERITED,
        wdk_sys::SE_DACL_PRESENT,
        wdk_sys::SEF_DACL_AUTO_INHERIT,
    ) | select(
        wdk_sys::SE_SACL_AUTO_INHERITED,
        wdk_sys::SE_SACL_PRESENT,
        wdk_sys::SEF_SACL_AUTO_INHERIT,
    )
}

/// Computes the descriptor that an existing child without a stored one receives from its
/// containing directory. Owner and group follow the directory, and a directory without
/// inheritable entries leaves a fixed default, so no token takes part.
/// # Errors
/// Preserves the native failure and reports allocation failure.
pub(crate) fn inherit(parent: &NtDescriptor, directory: bool) -> DriverResult<NtDescriptor> {
    native::with_own_subject(|subject| {
        native::assign(
            parent,
            // The runtime only reads a creator's descriptor.
            ext4_security::uninherited_access()
                .as_ptr()
                .cast_mut()
                .cast(),
            directory,
            automatic_inheritance(parent, 0)
                | TRUSTED
                | wdk_sys::SEF_DEFAULT_OWNER_FROM_PARENT
                | wdk_sys::SEF_DEFAULT_GROUP_FROM_PARENT,
            subject,
        )
    })
}

/// Assigns the descriptor of a new child from the directory, the creator's explicit descriptor
/// and the creator's token.
/// # Safety
/// `explicit` is null or a captured descriptor, and `subject` is a captured unlocked subject.
/// Both stay live for the call at PASSIVE_LEVEL.
/// # Errors
/// Preserves the native refusal of an owner or system access list that the creator cannot assign.
#[expect(
    unsafe_code,
    reason = "the create IRP lends its captured subject and optional descriptor to the security runtime"
)]
pub(crate) unsafe fn create(
    parent: &NtDescriptor,
    explicit: wdk_sys::PSECURITY_DESCRIPTOR,
    directory: bool,
    subject: native::Subject,
) -> DriverResult<NtDescriptor> {
    let supplied = if explicit.is_null() {
        0
    } else {
        u32::from(unsafe {
            // SAFETY: Absolute and self-relative descriptors share this initialized header field,
            // and the caller retains the descriptor for the call.
            (*explicit.cast::<wdk_sys::SECURITY_DESCRIPTOR_RELATIVE>()).Control
        })
    };
    let flags = automatic_inheritance(parent, supplied);
    native::assign(parent, explicit, directory, flags, subject)
}

/// Applies the selected components of a captured modification to the current descriptor.
/// Dispatch already checked the requestor's handle rights and its authority over a new owner.
/// # Errors
/// Preserves native composition failure and reports allocation failure.
pub(crate) fn modify(
    current: &NtDescriptor,
    information: wdk_sys::SECURITY_INFORMATION,
    modification: &[u8],
) -> DriverResult<NtDescriptor> {
    native::modify(current, information, modification, TRUSTED)
}

/// Copies the selected components as one self-relative descriptor.
/// # Errors
/// Preserves native selection failure and reports allocation failure.
pub(crate) fn select(
    current: &NtDescriptor,
    information: wdk_sys::SECURITY_INFORMATION,
) -> DriverResult<alloc::vec::Vec<u8>> {
    native::select(current, information)
}

/// Converts a native status into the security-monitor failure domain.
/// # Errors
/// Wraps every failing status unchanged.
fn succeed(status: wdk_sys::NTSTATUS) -> DriverResult<()> {
    if status < 0 {
        Err(DriverError::SecurityCheckFailed(status))
    } else {
        Ok(())
    }
}

/// Kernel security runtime.
#[cfg(not(test))]
#[expect(
    unsafe_code,
    reason = "the Se and Rtl descriptor routines exchange raw descriptors with matching pool release"
)]
mod native {
    use super::succeed;
    use crate::kernel::ffi;
    use crate::kernel::status::{DriverError, DriverResult};
    use ext4_security::NtDescriptor;

    /// Opaque token context accepted by descriptor assignment.
    pub(super) type Subject = *mut wdk_sys::SECURITY_SUBJECT_CONTEXT;

    /// Runs `operation` with the filesystem actor's own token.
    /// # Errors
    /// Propagates the operation's failure after releasing the token.
    pub(super) fn with_own_subject<R>(
        operation: impl FnOnce(Subject) -> DriverResult<R>,
    ) -> DriverResult<R> {
        let mut subject = wdk_sys::SECURITY_SUBJECT_CONTEXT::default();
        unsafe {
            // SAFETY: The actor runs at PASSIVE_LEVEL and owns this uninitialized context.
            ffi::SeCaptureSubjectContext(&raw mut subject);
        }
        let result = operation(&raw mut subject);
        unsafe {
            // SAFETY: Balances the capture above; no lock is held.
            ffi::SeReleaseSubjectContext(&raw mut subject);
        }
        result
    }

    /// Copies a completed native descriptor into its validated owner.
    /// # Errors
    /// Reports allocation failure or an image that RTL itself rejects.
    fn adopt(descriptor: wdk_sys::PSECURITY_DESCRIPTOR) -> DriverResult<NtDescriptor> {
        let length = unsafe {
            // SAFETY: The security runtime returned a complete self-relative descriptor.
            ffi::RtlLengthSecurityDescriptor(descriptor)
        };
        let bytes = unsafe {
            // SAFETY: The reported length covers the initialized allocation, which outlives this
            // borrow.
            core::slice::from_raw_parts(
                descriptor.cast::<u8>(),
                usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?,
            )
        };
        Ok(NtDescriptor::parse(bytes)?)
    }

    /// Rights that the generic bits of a file's entries stand for.
    fn file_mapping() -> wdk_sys::PGENERIC_MAPPING {
        unsafe {
            // SAFETY: The routine only returns the address of immutable kernel storage.
            ffi::IoGetFileObjectGenericMapping()
        }
    }

    /// Assigns a descriptor and releases the native allocation.
    /// # Errors
    /// Preserves the native status and reports copy failure.
    pub(super) fn assign(
        parent: &NtDescriptor,
        explicit: wdk_sys::PSECURITY_DESCRIPTOR,
        directory: bool,
        flags: u32,
        subject: Subject,
    ) -> DriverResult<NtDescriptor> {
        let mut assigned = core::ptr::null_mut();
        succeed(unsafe {
            // SAFETY: The parent owns a validated aligned image. The caller retains the explicit
            // descriptor and subject; the output is a private local.
            ffi::SeAssignSecurityEx(
                parent.bytes().as_ptr().cast_mut().cast(),
                explicit,
                &raw mut assigned,
                core::ptr::null_mut(),
                u8::from(directory),
                flags,
                subject,
                file_mapping(),
                wdk_sys::_POOL_TYPE::PagedPool,
            )
        })?;
        let result = adopt(assigned);
        unsafe {
            // SAFETY: Assignment transferred this pool allocation exactly once.
            let _status = ffi::SeDeassignSecurity(&raw mut assigned);
        }
        result
    }

    /// Composes a modification with the current descriptor.
    /// # Errors
    /// Preserves the native status and reports copy failure.
    pub(super) fn modify(
        current: &NtDescriptor,
        mut information: wdk_sys::SECURITY_INFORMATION,
        modification: &[u8],
        flags: u32,
    ) -> DriverResult<NtDescriptor> {
        // The runtime reads this private copy and returns a separate allocation.
        let original = NtDescriptor::parse(current.bytes())?;
        let source: wdk_sys::PSECURITY_DESCRIPTOR = original.bytes().as_ptr().cast_mut().cast();
        let mut object = source;
        succeed(unsafe {
            // SAFETY: Both descriptors are validated, aligned and retained for the call.
            ffi::SeSetSecurityDescriptorInfoEx(
                core::ptr::null_mut(),
                &raw mut information,
                modification.as_ptr().cast_mut().cast(),
                &raw mut object,
                flags,
                wdk_sys::_POOL_TYPE::PagedPool,
                file_mapping(),
            )
        })?;
        let result = adopt(object);
        if object != source {
            unsafe {
                // SAFETY: A replaced pointer is a new pool allocation owned by this caller.
                let _status = ffi::SeDeassignSecurity(&raw mut object);
            }
        }
        result
    }

    /// Measures and copies the selected components.
    /// # Errors
    /// Preserves the native status and reports allocation failure.
    pub(super) fn select(
        current: &NtDescriptor,
        mut information: wdk_sys::SECURITY_INFORMATION,
    ) -> DriverResult<alloc::vec::Vec<u8>> {
        // Any selection fits in the complete image.
        let mut output = crate::memory::try_zeroed_bytes(current.bytes().len())?;
        let mut length = u32::try_from(output.len()).map_err(|_| DriverError::InvalidBufferSize)?;
        let mut object: wdk_sys::PSECURITY_DESCRIPTOR = current.bytes().as_ptr().cast_mut().cast();
        succeed(unsafe {
            // SAFETY: The descriptor is validated and aligned; the output is writable for its
            // complete declared length.
            ffi::SeQuerySecurityDescriptorInfo(
                &raw mut information,
                output.as_mut_ptr().cast(),
                &raw mut length,
                &raw mut object,
            )
        })?;
        output.truncate(usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?);
        Ok(output)
    }
}

/// User-mode counterpart used by host tests. ntdll implements the same inheritance rules.
#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "ntdll security objects exchange raw descriptors with matching heap release"
)]
mod native {
    use super::succeed;
    use crate::kernel::status::{DriverError, DriverResult};
    use core::ffi::c_void;
    use ext4_security::NtDescriptor;

    /// Handle of the token used for defaults.
    pub(super) type Subject = *mut c_void;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        /// Assigns a heap-owned descriptor.
        fn RtlNewSecurityObjectEx(
            parent: *const c_void,
            creator: *const c_void,
            assigned: *mut *mut c_void,
            object_type: *const c_void,
            directory: u8,
            flags: u32,
            token: *mut c_void,
            mapping: *const wdk_sys::GENERIC_MAPPING,
        ) -> i32;
        /// Replaces selected components of a heap-owned descriptor.
        fn RtlSetSecurityObjectEx(
            information: u32,
            modification: *const c_void,
            object: *mut *mut c_void,
            flags: u32,
            mapping: *const wdk_sys::GENERIC_MAPPING,
            token: *mut c_void,
        ) -> i32;
        /// Copies selected components.
        fn RtlQuerySecurityObject(
            object: *const c_void,
            information: u32,
            result: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        /// Releases a heap-owned descriptor.
        fn RtlDeleteSecurityObject(object: *mut *mut c_void) -> i32;
        /// Measures a complete descriptor.
        fn RtlLengthSecurityDescriptor(descriptor: *const c_void) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// Returns the heap that owns native security objects.
        safe fn GetProcessHeap() -> *mut c_void;
        /// Allocates from a heap.
        fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    }

    /// File object mapping fixed by the Windows file access rights.
    static MAPPING: wdk_sys::GENERIC_MAPPING = wdk_sys::GENERIC_MAPPING {
        GenericRead: wdk_sys::FILE_GENERIC_READ,
        GenericWrite: wdk_sys::FILE_GENERIC_WRITE,
        GenericExecute: wdk_sys::FILE_GENERIC_EXECUTE,
        GenericAll: wdk_sys::FILE_ALL_ACCESS,
    };

    /// Runs `operation` with the pseudo-handle of the test process token.
    /// # Errors
    /// Propagates the operation's failure.
    pub(super) fn with_own_subject<R>(
        operation: impl FnOnce(Subject) -> DriverResult<R>,
    ) -> DriverResult<R> {
        operation(core::ptr::without_provenance_mut(
            usize::MAX.wrapping_sub(3),
        ))
    }

    /// Copies and releases a heap-owned descriptor.
    /// # Errors
    /// Reports allocation failure or a rejected image.
    fn adopt(mut object: *mut c_void) -> DriverResult<NtDescriptor> {
        let length = unsafe {
            // SAFETY: The security runtime returned a complete descriptor.
            RtlLengthSecurityDescriptor(object)
        };
        let bytes = unsafe {
            // SAFETY: The reported length covers the initialized allocation.
            core::slice::from_raw_parts(
                object.cast::<u8>(),
                usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?,
            )
        };
        let result = NtDescriptor::parse(bytes);
        unsafe {
            // SAFETY: This function owns the heap allocation.
            RtlDeleteSecurityObject(&raw mut object);
        }
        Ok(result?)
    }

    /// Assigns a descriptor.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn assign(
        parent: &NtDescriptor,
        explicit: *mut c_void,
        directory: bool,
        flags: u32,
        subject: Subject,
    ) -> DriverResult<NtDescriptor> {
        let mut assigned = core::ptr::null_mut();
        succeed(unsafe {
            // SAFETY: Inputs are validated descriptors and the output is a private local.
            RtlNewSecurityObjectEx(
                parent.bytes().as_ptr().cast(),
                explicit,
                &raw mut assigned,
                core::ptr::null(),
                u8::from(directory),
                flags,
                subject,
                &raw const MAPPING,
            )
        })?;
        adopt(assigned)
    }

    /// Composes a modification with a heap-owned copy of the current descriptor.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn modify(
        current: &NtDescriptor,
        information: u32,
        modification: &[u8],
        flags: u32,
    ) -> DriverResult<NtDescriptor> {
        with_own_subject(|subject| {
            let image = current.bytes();
            let mut object = unsafe {
                // SAFETY: The process heap accepts any size and its handle never closes.
                HeapAlloc(GetProcessHeap(), 0, image.len())
            };
            if object.is_null() {
                return Err(DriverError::InsufficientResources);
            }
            unsafe {
                // SAFETY: The new allocation is writable for the complete image.
                core::ptr::copy_nonoverlapping(image.as_ptr(), object.cast(), image.len());
            }
            let composed = succeed(unsafe {
                // SAFETY: The heap object is owned here and the modification outlives the call.
                RtlSetSecurityObjectEx(
                    information,
                    modification.as_ptr().cast(),
                    &raw mut object,
                    flags,
                    &raw const MAPPING,
                    subject,
                )
            });
            let result = adopt(object);
            composed.and(result)
        })
    }

    /// Copies the selected components.
    /// # Errors
    /// Preserves the native status.
    pub(super) fn select(
        current: &NtDescriptor,
        information: u32,
    ) -> DriverResult<alloc::vec::Vec<u8>> {
        let mut output = crate::memory::try_zeroed_bytes(current.bytes().len())?;
        let mut length = 0;
        succeed(unsafe {
            // SAFETY: The output is writable for its complete declared length.
            RtlQuerySecurityObject(
                current.bytes().as_ptr().cast(),
                information,
                output.as_mut_ptr().cast(),
                u32::try_from(output.len()).map_err(|_| DriverError::InvalidBufferSize)?,
                &raw mut length,
            )
        })?;
        output.truncate(usize::try_from(length).map_err(|_| DriverError::InvalidBufferSize)?);
        Ok(output)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]
#[expect(
    unsafe_code,
    reason = "NTFS is the independent oracle and exchanges raw descriptors through advapi32"
)]
mod tests {
    use super::{create, inherit, modify};
    use alloc::{format, string::String, vec, vec::Vec};
    use core::ffi::c_void;
    use ext4_security::NtDescriptor;
    use std::{io, os::windows::ffi::OsStrExt as _, path::Path};

    /// Owner, group and access list.
    const COMPLETE: u32 = 7;
    /// Access list alone.
    const DACL: u32 = 4;

    /// Security attributes accepted by object creation.
    #[repr(C)]
    struct Attributes {
        /// Size of this structure.
        length: u32,
        /// Explicit descriptor or null.
        descriptor: *const c_void,
        /// Handle inheritance, unused here.
        inherit: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        /// Allocates a self-relative descriptor for terminated SDDL.
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        /// Allocates terminated SDDL for a self-relative descriptor.
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *const c_void,
            revision: u32,
            information: u32,
            text: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
        /// Replaces descriptor components without propagation.
        fn SetFileSecurityW(path: *const u16, information: u32, descriptor: *const c_void) -> i32;
        /// Copies the stored descriptor.
        fn GetFileSecurityW(
            path: *const u16,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// Creates a directory.
        fn CreateDirectoryW(path: *const u16, attributes: *const Attributes) -> i32;
        /// Creates a file.
        fn CreateFileW(
            path: *const u16,
            access: u32,
            share: u32,
            attributes: *const Attributes,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        /// Closes an owned handle.
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// Terminates UTF-16 path text.
    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    /// Converts a failed Win32 call.
    /// # Errors
    /// Returns the thread's last error for a zero result.
    fn succeeded(result: i32) -> io::Result<()> {
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Parses SDDL into an aligned process-lifetime test allocation.
    /// # Errors
    /// Returns the parser failure.
    fn parse(sddl: &str) -> io::Result<(*mut c_void, Vec<u8>)> {
        let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let (mut image, mut size) = (core::ptr::null_mut(), 0);
        succeeded(unsafe {
            // SAFETY: The text is terminated and both outputs are locals.
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &raw mut image,
                &raw mut size,
            )
        })?;
        let bytes = unsafe {
            // SAFETY: The successful conversion initialized `size` bytes of an allocation that
            // the test never frees.
            core::slice::from_raw_parts(
                image.cast::<u8>(),
                usize::try_from(size).map_err(io::Error::other)?,
            )
        };
        Ok((image, bytes.to_vec()))
    }

    /// Prints selected components.
    /// # Errors
    /// Returns the printer failure.
    fn print(descriptor: &NtDescriptor, information: u32) -> io::Result<String> {
        let (mut text, mut length) = (core::ptr::null_mut(), 0);
        succeeded(unsafe {
            // SAFETY: The descriptor owns an aligned validated image and both outputs are locals.
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.bytes().as_ptr().cast(),
                1,
                information,
                &raw mut text,
                &raw mut length,
            )
        })?;
        let units = unsafe {
            // SAFETY: The successful conversion initialized `length` units of an allocation that
            // the test never frees.
            core::slice::from_raw_parts(text, usize::try_from(length).map_err(io::Error::other)?)
        };
        Ok(String::from(
            String::from_utf16_lossy(units).trim_end_matches('\0'),
        ))
    }

    /// Reads the descriptor that NTFS stored.
    /// # Errors
    /// Returns native query or validation failure.
    fn stored(path: &Path) -> io::Result<NtDescriptor> {
        let path = wide(path);
        let mut bytes = vec![0_u8; 4096];
        let mut needed = 0;
        unsafe {
            // SAFETY: The path is terminated and the output is writable for its declared length.
            succeeded(GetFileSecurityW(
                path.as_ptr(),
                COMPLETE,
                bytes.as_mut_ptr().cast(),
                4096,
                &raw mut needed,
            ))?;
        }
        bytes.truncate(usize::try_from(needed).map_err(io::Error::other)?);
        NtDescriptor::parse(&bytes).map_err(|error| io::Error::other(format!("{error:?}")))
    }

    /// Creates one child on NTFS.
    /// # Errors
    /// Returns native creation or close failure.
    fn create_on_ntfs(path: &Path, directory: bool, explicit: *const c_void) -> io::Result<()> {
        let path = wide(path);
        let attributes = Attributes {
            length: u32::try_from(size_of::<Attributes>()).map_err(io::Error::other)?,
            descriptor: explicit,
            inherit: 0,
        };
        if directory {
            return succeeded(unsafe {
                // SAFETY: The path is terminated; the attributes and descriptor outlive the call.
                CreateDirectoryW(path.as_ptr(), &raw const attributes)
            });
        }
        let handle = unsafe {
            // SAFETY: The path is terminated; the attributes and descriptor outlive the call.
            CreateFileW(
                path.as_ptr(),
                0x8000_0000,
                7,
                &raw const attributes,
                1,
                0x80,
                core::ptr::null_mut(),
            )
        };
        if handle.addr() == usize::MAX {
            return Err(io::Error::last_os_error());
        }
        succeeded(unsafe {
            // SAFETY: The successful creation transferred this handle exactly once.
            CloseHandle(handle)
        })
    }

    /// # Errors
    /// Returns fixture and native reference failures.
    #[test]
    fn inheritance_and_modification_match_ntfs() -> io::Result<()> {
        // A refusal is compared like any other result.
        let text = |result: crate::kernel::status::DriverResult<NtDescriptor>, information| {
            result.map_or_else(
                |error| Ok(format!("{error:?}")),
                |descriptor| print(&descriptor, information),
            )
        };
        let root = std::env::temp_dir().join(format!("ext4win-acl-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let result = (|| {
            let mut differences = Vec::new();
            let mut compare = |case: String, ours: String, ntfs: String| {
                if ours != ntfs {
                    differences.push(format!("{case}\n  ours {ours}\n  ntfs {ntfs}"));
                }
            };
            // With and without the automatic inheritance mark and protection.
            let lists = [
                "D:(A;OICI;FA;;;WD)(A;CI;FR;;;BU)",
                "D:P(A;OICI;FA;;;WD)(A;OI;FR;;;BU)",
                "D:AI(A;OICI;FA;;;WD)",
                "D:ARAI(A;OICI;FA;;;WD)(A;OICIIO;GA;;;CO)",
                "D:PARAI(A;OICI;FA;;;WD)(A;OICINP;FR;;;BU)",
                "D:ARAI(A;OICIID;FA;;;WD)(D;OIIO;WP;;;BG)",
                "D:ARAI(A;;FA;;;WD)",
            ];
            let explicits = [
                None,
                Some("D:(A;;FA;;;WD)"),
                Some("D:P(A;;FA;;;WD)"),
                Some("D:ARAI(A;OICI;FR;;;WD)"),
                Some("D:PAI(A;OICI;GA;;;WD)"),
                Some("D:NO_ACCESS_CONTROL"),
                Some("G:WD"),
                Some("default"),
            ];
            // Creators may mark a list as a default, which yields to an inherited one.
            let (defaulted, _) = parse("D:(A;;FR;;;WD)")?;
            unsafe {
                // SAFETY: The aligned parser allocation starts with a complete header.
                (*defaulted.cast::<wdk_sys::SECURITY_DESCRIPTOR_RELATIVE>()).Control |= 0x8;
            }
            for (index, list) in lists.iter().enumerate() {
                let parent = root.join(format!("parent-{index}"));
                std::fs::create_dir(&parent)?;
                let before = stored(&parent)?;
                let (image, bytes) = parse(list)?;
                unsafe {
                    // SAFETY: The path is terminated and the parsed descriptor is never freed.
                    succeeded(SetFileSecurityW(wide(&parent).as_ptr(), DACL, image))?;
                }
                let directory = stored(&parent)?;
                compare(
                    format!("set {list}"),
                    text(modify(&before, DACL, &bytes), COMPLETE)?,
                    print(&directory, COMPLETE)?,
                );
                for container in [false, true] {
                    for (number, explicit) in explicits.iter().enumerate() {
                        let image = match *explicit {
                            None => core::ptr::null_mut(),
                            Some("default") => defaulted,
                            Some(text) => parse(text)?.0,
                        };
                        let child = parent.join(format!("{container}-{number}"));
                        create_on_ntfs(&child, container, image)?;
                        let reference = stored(&child)?;
                        let case = format!("{list} container={container} explicit={explicit:?}");
                        let assigned = super::native::with_own_subject(|subject| unsafe {
                            // SAFETY: The explicit descriptor is null or never freed, and the
                            // subject is the live process token.
                            create(&directory, image, container, subject)
                        });
                        compare(
                            format!("create {case}"),
                            text(assigned, COMPLETE)?,
                            print(&reference, COMPLETE)?,
                        );
                        // Without an inherited entry NTFS applies the creating token's list.
                        if explicit.is_none() && !list.contains("CO)") && !list.contains("(A;;") {
                            compare(
                                format!("inherit {case}"),
                                text(inherit(&directory, container), DACL)?,
                                print(&reference, DACL)?,
                            );
                        }
                    }
                }
            }
            for container in [false, true] {
                let (_, parent) = parse("O:BAG:BAD:ARAI(A;;FA;;;WD)")?;
                let parent = NtDescriptor::parse(&parent)
                    .map_err(|error| io::Error::other(format!("{error:?}")))?;
                compare(
                    format!("uninherited container={container}"),
                    text(inherit(&parent, container), COMPLETE)?,
                    String::from("O:BAG:BAD:AI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
                );
            }
            assert!(differences.is_empty(), "{}", differences.join("\n"));
            Ok(())
        })();
        let removed = std::fs::remove_dir_all(&root);
        result.and(removed)
    }
}
