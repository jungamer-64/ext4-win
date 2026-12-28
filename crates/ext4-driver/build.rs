//! Build script for the native ext4 Windows file system driver.

extern crate alloc;

use alloc::collections::BTreeMap;
use artifact_identity::{ArtifactIdentity, BuildIdentity};
use core::error::Error;
use std::{fs, io, path::PathBuf};

/// File generated into Cargo's build output and embedded verbatim in the driver image.
const ARTIFACT_ID_RECORD_FILE: &str = "artifact-identity.bin";

/// Compile-time environment variable naming the generated identity record for `lib.rs`.
const ARTIFACT_ID_RECORD_ENVIRONMENT: &str = "EXT4WIN_ARTIFACT_RECORD";

/// Repository-owned source for the named control-device lifecycle boundary.
const LIFECYCLE_CONTROL_CONTRACT: &str = "lifecycle-control-v1.txt";

/// Generated Rust constants consumed by the kernel boundary.
const LIFECYCLE_CONTROL_RUST: &str = "lifecycle-control-v1.rs";

/// Repository-owned source for the payload-free operational ETW schema.
const OPERATIONAL_TRACE_CONTRACT: &str = "operational-trace-v1.txt";

/// Generated Rust projection of the operational ETW schema.
const OPERATIONAL_TRACE_RUST: &str = "operational-trace-v1.rs";

/// Generated native projection of the operational ETW schema.
const OPERATIONAL_TRACE_HEADER: &str = "operational-trace-v1.h";

/// Native translation units compiled into the driver and tracked by Cargo.
const NATIVE_SOURCES: &[&str] = &[
    "native/identity.c",
    "native/configuration_registry.c",
    "native/security_capture.c",
    "native/stream_context.c",
    "native/operational_trace.c",
    "native/volume_discovery.c",
    "native/name_expression.c",
    "native/file_object_flags.c",
    "native/device_object_flags.c",
    "native/disk_accounting.c",
    "native/io_priority.c",
    "native/tunnel_cache.c",
    "native/volume_verify.c",
];

/// Repository-owned headers consumed by the native driver sources.
const NATIVE_HEADERS: &[&str] = &[
    "native/requestor_subject.h",
    "native/cluster_control_capture.h",
    "native/requestor_access.h",
    "native/requestor_buffer.h",
    "native/requestor_context.h",
    "native/io_manager_input.h",
    "native/input_validation.h",
    "native/cache_initialization.h",
    "native/fast_io_append.h",
    "native/fast_io_transfer.h",
    "native/fast_io_query.h",
    "native/open_query.h",
    "native/fast_io_lock.h",
    "native/file_lock_completion.h",
    "native/oplock_control.h",
    "native/paging_file.h",
    "native/directory_notification.h",
    "native/notification_access.h",
    "native/stream_metadata.h",
    "native/storage_submission.h",
    "native/cache_close.h",
    "native/fs_filter_callbacks.h",
    "native/operational_trace.h",
    "native/volume_publication.h",
    "native/mount_manager.h",
    "native/volume_event.h",
    "native/discovery_io.h",
    "native/device_object_flags.h",
    "native/volume_verify.h",
    "native/tunnel_cache.h",
    "native/file_object_flags.h",
    "native/disk_accounting.h",
    "native/io_priority.h",
];

fn main() -> Result<(), Box<dyn Error>> {
    for input in NATIVE_SOURCES.iter().chain(NATIVE_HEADERS) {
        println!("cargo:rerun-if-changed={input}");
    }
    println!("cargo:rerun-if-changed={LIFECYCLE_CONTROL_CONTRACT}");
    println!("cargo:rerun-if-changed={OPERATIONAL_TRACE_CONTRACT}");
    println!(
        "cargo:rerun-if-env-changed={}",
        artifact_identity::ENVIRONMENT
    );

    let record = write_artifact_identity_record(production_artifact_identity()?)?;
    println!(
        "cargo:rustc-env={ARTIFACT_ID_RECORD_ENVIRONMENT}={}",
        record.display()
    );
    write_lifecycle_control_contract()?;
    write_operational_trace_contract()?;

    let config = wdk_build::Config::from_env_auto()?;
    config.configure_binary_build()?;

    let is_msvc_target =
        std::env::var_os("CARGO_CFG_TARGET_ENV").is_some_and(|target| target == "msvc");
    let mut native = cc::Build::new();
    let native_include = std::env::var_os("DEP_WDK_NATIVE_INCLUDE")
        .ok_or_else(|| io::Error::other("wdk-sys did not publish its native include directory"))?;
    native.include(native_include);
    let compiler = native.get_compiler();
    let is_msvc_frontend = compiler.is_like_msvc();
    let is_clang_cl = compiler.is_like_clang_cl();
    let wdk_include_paths = config.include_paths()?.collect::<Vec<_>>();

    for (name, value) in config.preprocessor_definitions() {
        // Both cl.exe and clang-cl accept /kernel, which defines this reserved
        // implementation macro itself. Do not provide a duplicate definition.
        if !(is_msvc_frontend && name == "_KERNEL_MODE") {
            native.define(&name, value.as_deref());
        }
    }

    let out_directory =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);

    compile_quota_events(&wdk_include_paths, &out_directory)?;

    // clang-cl currently diagnoses /external:anglebrackets as an unused driver
    // argument, which becomes fatal under /WX. Mark WDK/SDK directories as Clang
    // system include paths instead. Repository-generated headers remain ordinary
    // includes so their diagnostics stay visible and fatal.
    if is_clang_cl {
        for include_path in &wdk_include_paths {
            native.flag(format!("-imsvc{}", include_path.display()));
        }
    } else {
        native.includes(&wdk_include_paths);
    }

    native.include(&out_directory).files(NATIVE_SOURCES);

    if is_msvc_frontend {
        native.flag("/kernel").flag("/W4").flag("/WX");

        if is_clang_cl {
            // Native SEH must catch hardware faults in requestor-memory accesses as well as calls.
            native.flag("/EHa");
        } else {
            // MSVC can suppress diagnostics originating in angle-bracket WDK/system
            // headers while preserving /W4 /WX for repository-owned native sources.
            native
                .flag("/external:anglebrackets")
                .flag("/external:W0")
                .flag("/analyze")
                .flag("/analyze:external-");
        }
    }

    if is_msvc_target {
        let map_path = driver_link_map_path()?;
        let map_parent = map_path
            .parent()
            .ok_or_else(|| io::Error::other("the ext4win link-map path has no parent directory"))?;
        fs::create_dir_all(map_parent)?;
        println!("cargo:rustc-link-arg=/MAP:{}", map_path.display());
        println!(
            "cargo:rustc-link-arg=/INCLUDE:{}",
            artifact_identity::SYMBOL
        );
    }

    native.compile("ext4win_security_capture");
    Ok(())
}

/// Build provider descriptors and matching message resources from the same manifest.
/// # Errors
/// Missing Windows Kit tools or rejected manifest inputs prevent driver publication.
fn compile_quota_events(includes: &[PathBuf], out: &std::path::Path) -> io::Result<()> {
    let version_dir = includes
        .iter()
        .find(|dir| dir.ends_with("km"))
        .and_then(|dir| dir.parent())
        .ok_or_else(|| io::Error::other("missing Windows Kit kernel include path"))?;
    let root = version_dir
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or_else(|| io::Error::other("missing Windows Kit root"))?;
    let version = version_dir
        .file_name()
        .ok_or_else(|| io::Error::other("missing Windows Kit version"))?;
    let host = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => return Err(io::Error::other("unsupported Windows Kit host")),
    };
    let tools = root.join("bin").join(version).join(host);
    let manifest = std::env::current_dir()?.join("quota.man");
    println!("cargo:rerun-if-changed=quota.man");
    for (name, args) in [
        ("mc.exe", &["-km", "-h", ".", "-r", "."][..]),
        ("rc.exe", &["/nologo", "/foquota.res", "quota.rc"][..]),
    ] {
        let path = tools.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let mut cmd = std::process::Command::new(path);
        cmd.current_dir(out).args(args);
        if name == "mc.exe" {
            cmd.arg(&manifest);
        }
        let status = cmd.status()?;
        if !status.success() {
            return Err(io::Error::other(format!("{name} failed with {status}")));
        }
    }
    println!(
        "cargo:rustc-link-arg-cdylib={}",
        out.join("quota.res").display()
    );
    Ok(())
}

/// Generates the one Rust projection of the driver-load control contract.
///
/// # Errors
///
/// Returns an input or I/O error when the checked-in contract is incomplete, malformed, or cannot
/// be written to Cargo's build output.
fn write_lifecycle_control_contract() -> Result<(), io::Error> {
    let records = read_contract_records(LIFECYCLE_CONTROL_CONTRACT)?;
    if required_record(&records, "contract_version")? != "1" {
        return Err(invalid_contract(
            "unsupported lifecycle control contract version",
        ));
    }
    let native_name = required_record(&records, "nt_device_name")?;
    // Keep the control device in the device-object directory, separate from the filesystem
    // driver object that the I/O manager names from the service before entering DriverEntry.
    if !native_name
        .strip_prefix(r"\Device\")
        .is_some_and(|name| !name.is_empty() && !name.contains('\\'))
    {
        return Err(invalid_contract(
            "lifecycle control device must be a direct child of the Device object directory",
        ));
    }
    let nt_device_name = unicode_constant("CONTROL_DEVICE_NT_NAME", native_name)?;
    let dos_device_name = unicode_constant(
        "CONTROL_DEVICE_DOS_NAME",
        required_record(&records, "dos_device_name")?,
    )?;
    let device_sddl = unicode_constant(
        "CONTROL_DEVICE_SDDL",
        required_record(&records, "device_sddl")?,
    )?;
    let guid = parse_guid(required_record(&records, "device_class_guid")?)?;
    let ioctl = parse_hex_u32(required_record(&records, "prepare_unload_ioctl")?)?;
    let quiesce = parse_hex_u32(required_record(&records, "quiesce_mounts_ioctl")?)?;

    let generated = format!(
        "{nt_device_name}\n{dos_device_name}\n{device_sddl}\n\
         /// Custom device-setup class used only for the secured ext4win control device.\n\
         pub(crate) static CONTROL_DEVICE_CLASS_GUID: wdk_sys::GUID = wdk_sys::GUID {{\n\
             Data1: 0x{data1:08X},\n\
             Data2: 0x{data2:04X},\n\
             Data3: 0x{data3:04X},\n\
             Data4: [{data4}],\n\
         }};\n\
         /// Write-authorized, payload-free request that consumes filesystem registration.\n\
         pub(crate) const PREPARE_UNLOAD_IOCTL: wdk_sys::ULONG = 0x{ioctl:08X};\n\
         /// Write-authorized, payload-free request that closes mount admission and observes its drain.\n\
         pub(crate) const QUIESCE_MOUNTS_IOCTL: wdk_sys::ULONG = 0x{quiesce:08X};\n",
        data1 = guid.0,
        data2 = guid.1,
        data3 = guid.2,
        data4 = render_u8_array(&guid.3),
    );
    let out_directory =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);
    fs::write(out_directory.join(LIFECYCLE_CONTROL_RUST), generated)
}

/// Generates the Rust and native projections of the operational ETW contract.
///
/// # Errors
///
/// Returns an input or I/O error when the checked-in schema is incomplete, duplicated, malformed,
/// or cannot be written to Cargo's output directory.
fn write_operational_trace_contract() -> Result<(), io::Error> {
    const EVENT_RECORDS: [(&str, &str); 47] = [
        ("event_cached_read", "CACHED_READ"),
        ("event_cached_write", "CACHED_WRITE"),
        ("event_cache_flush", "CACHE_FLUSH"),
        ("event_cache_coherency", "CACHE_COHERENCY"),
        ("event_paging_read", "PAGING_READ"),
        ("event_paging_write", "PAGING_WRITE"),
        ("event_mapped_section", "MAPPED_SECTION"),
        ("event_mapped_write", "MAPPED_WRITE"),
        ("event_oplock_control", "OPLOCK_CONTROL"),
        ("event_fast_io_read", "FAST_IO_READ"),
        ("event_fast_io_write", "FAST_IO_WRITE"),
        ("event_fast_io_mdl_read", "FAST_IO_MDL_READ"),
        ("event_fast_io_mdl_write", "FAST_IO_MDL_WRITE"),
        ("event_raw_read", "RAW_READ"),
        ("event_raw_write", "RAW_WRITE"),
        ("event_raw_flush", "RAW_FLUSH"),
        ("event_oplock_check", "OPLOCK_CHECK"),
        ("event_driver_initialization", "DRIVER_INITIALIZATION"),
        ("event_control_device_creation", "CONTROL_DEVICE_CREATION"),
        ("event_reactor_initialization", "REACTOR_INITIALIZATION"),
        ("event_discovery_subscription", "DISCOVERY_SUBSCRIPTION"),
        ("event_discovery_worker", "DISCOVERY_WORKER"),
        ("event_filesystem_registration", "FILESYSTEM_REGISTRATION"),
        ("event_discovery_scan", "DISCOVERY_SCAN"),
        ("event_discovery_open", "DISCOVERY_OPEN"),
        ("event_discovery_partition", "DISCOVERY_PARTITION"),
        ("event_discovery_geometry", "DISCOVERY_GEOMETRY"),
        ("event_discovery_read", "DISCOVERY_READ"),
        ("event_discovery_announcement", "DISCOVERY_ANNOUNCEMENT"),
        ("event_reactor_retirement", "REACTOR_RETIREMENT"),
        ("event_volume_handles_drain", "VOLUME_HANDLES_DRAIN"),
        ("event_volume_streams_drain", "VOLUME_STREAMS_DRAIN"),
        ("event_volume_retirement", "VOLUME_RETIREMENT"),
        ("event_vpb_retirement", "VPB_RETIREMENT"),
        ("event_driver_unload", "DRIVER_UNLOAD"),
        ("sample_vpb_references", "VPB_REFERENCES"),
        ("event_volume_close", "VOLUME_CLOSE"),
        ("event_cache_close_writeback", "CACHE_CLOSE_WRITEBACK"),
        ("event_volume_close_durability", "VOLUME_CLOSE_DURABILITY"),
        ("event_volume_query", "VOLUME_QUERY"),
        ("event_volume_sector_query", "VOLUME_SECTOR_QUERY"),
        ("event_mount_request", "MOUNT_REQUEST"),
        ("event_mount_publication", "MOUNT_PUBLICATION"),
        ("event_mount_completion", "MOUNT_COMPLETION"),
        ("event_mount_notification", "MOUNT_NOTIFICATION"),
        ("event_mount_queued", "MOUNT_QUEUED"),
        ("event_mount_probe", "MOUNT_PROBE"),
    ];
    const OUTCOME_RECORDS: [(&str, &str); 5] = [
        ("outcome_selected", "SELECTED"),
        ("outcome_completed", "COMPLETED"),
        ("outcome_fallback", "FALLBACK"),
        ("outcome_failed", "FAILED"),
        ("outcome_pending", "PENDING"),
    ];

    let records = read_contract_records(OPERATIONAL_TRACE_CONTRACT)?;
    if required_record(&records, "contract_version")? != "1" {
        return Err(invalid_contract(
            "unsupported operational trace contract version",
        ));
    }
    let guid = parse_guid(required_record(&records, "provider_guid")?)?;
    let operation_keyword = parse_decimal_u32(required_record(&records, "keyword_operation")?)?;
    let mount_keyword = parse_decimal_u32(required_record(&records, "keyword_mount")?)?;
    // A consumer selects mount events by their own bit, so the two must not overlap.
    if operation_keyword == 0 || mount_keyword == 0 || operation_keyword & mount_keyword != 0 {
        return Err(invalid_contract(
            "operational trace keywords must be nonzero and disjoint",
        ));
    }
    let mut event_values = Vec::new();
    let mut outcome_values = Vec::new();
    let mut rust_projection = String::new();
    let mut native_projection = String::from("#pragma once\n\n");
    native_projection.push_str(&format!(
        "static const GUID EXT4WIN_OPERATIONAL_TRACE_PROVIDER = {{\n\
             0x{data1:08X}, 0x{data2:04X}, 0x{data3:04X},\n\
             {{{data4}}}\n\
         }};\n\
         #define EXT4WIN_OPERATIONAL_TRACE_KEYWORD ((ULONGLONG){operation_keyword}ULL)\n\
         #define EXT4WIN_OPERATIONAL_TRACE_MOUNT_KEYWORDS \
         ((ULONGLONG){mount_keywords}ULL)\n\
         #define EXT4WIN_OPERATIONAL_TRACE_LEVEL ((UCHAR)4)\n",
        data1 = guid.0,
        data2 = guid.1,
        data3 = guid.2,
        data4 = render_u8_array(&guid.3),
        mount_keywords = operation_keyword | mount_keyword,
    ));
    for (record, symbol) in EVENT_RECORDS {
        let value = parse_decimal_u16(required_record(&records, record)?)?;
        if value == 0 || event_values.contains(&value) {
            return Err(invalid_contract(
                "operational trace event identifiers must be unique and nonzero",
            ));
        }
        event_values.push(value);
        if record.starts_with("event_discovery_")
            || record.starts_with("event_mount_")
            || matches!(
                symbol,
                "CACHED_READ"
                    | "CACHED_WRITE"
                    | "CACHE_FLUSH"
                    | "CACHE_COHERENCY"
                    | "CACHE_CLOSE_WRITEBACK"
                    | "MAPPED_SECTION"
                    | "PAGING_READ"
                    | "PAGING_WRITE"
                    | "RAW_READ"
                    | "RAW_WRITE"
                    | "RAW_FLUSH"
                    | "DRIVER_INITIALIZATION"
                    | "CONTROL_DEVICE_CREATION"
                    | "REACTOR_INITIALIZATION"
                    | "FILESYSTEM_REGISTRATION"
                    | "REACTOR_RETIREMENT"
                    | "VOLUME_HANDLES_DRAIN"
                    | "VOLUME_STREAMS_DRAIN"
                    | "VOLUME_RETIREMENT"
                    | "VPB_RETIREMENT"
                    | "DRIVER_UNLOAD"
                    | "VOLUME_CLOSE"
                    | "VOLUME_CLOSE_DURABILITY"
                    | "VOLUME_QUERY"
                    | "VOLUME_SECTOR_QUERY"
            )
        {
            rust_projection.push_str(&format!(
                "/// Stable event identifier generated from the operational trace contract.\n\
                 pub(crate) const TRACE_EVENT_{symbol}: u16 = {value};\n"
            ));
        }
        native_projection.push_str(&format!(
            "#define EXT4WIN_TRACE_EVENT_{symbol} ((USHORT){value})\n"
        ));
    }
    for (record, symbol) in OUTCOME_RECORDS {
        let value = parse_decimal_u32(required_record(&records, record)?)?;
        if value == 0 || outcome_values.contains(&value) {
            return Err(invalid_contract(
                "operational trace outcomes must be unique and nonzero",
            ));
        }
        outcome_values.push(value);
        if symbol != "FALLBACK" {
            rust_projection.push_str(&format!(
                "/// Stable outcome value generated from the operational trace contract.\n\
                 pub(crate) const TRACE_OUTCOME_{symbol}: u32 = {value};\n"
            ));
        }
        native_projection.push_str(&format!(
            "#define EXT4WIN_TRACE_OUTCOME_{symbol} ((ULONG){value}UL)\n"
        ));
    }

    let out_directory =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);
    fs::write(out_directory.join(OPERATIONAL_TRACE_RUST), rust_projection)?;
    fs::write(
        out_directory.join(OPERATIONAL_TRACE_HEADER),
        native_projection,
    )
}

/// Reads one unique, nonempty key-value record set.
/// # Errors
///
/// Returns an I/O error when the file cannot be read or an input error for malformed or duplicate
/// records.
fn read_contract_records(path: &str) -> Result<BTreeMap<String, String>, io::Error> {
    let mut records = BTreeMap::new();
    for line in fs::read_to_string(path)?.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(invalid_contract("lifecycle control record lacks '='"));
        };
        if key.is_empty()
            || value.is_empty()
            || records.insert(key.to_owned(), value.to_owned()).is_some()
        {
            return Err(invalid_contract(
                "lifecycle control record is empty or duplicated",
            ));
        }
    }
    Ok(records)
}

/// Selects one required lifecycle-control value.
/// # Errors
///
/// Returns an input error when `key` is absent.
fn required_record<'records>(
    records: &'records BTreeMap<String, String>,
    key: &str,
) -> Result<&'records str, io::Error> {
    records
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| invalid_contract("lifecycle control contract is missing a required record"))
}

/// Generates a terminated UTF-16 array plus its checked `UNICODE_STRING` byte length.
/// # Errors
///
/// Returns an input error when the value contains NUL or exceeds `UNICODE_STRING` lengths.
fn unicode_constant(name: &str, value: &str) -> Result<String, io::Error> {
    if value.chars().any(|character| character == '\0') {
        return Err(invalid_contract(
            "lifecycle control Unicode value contains NUL",
        ));
    }
    let mut units = value.encode_utf16().collect::<Vec<_>>();
    let byte_length = units
        .len()
        .checked_mul(core::mem::size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| invalid_contract("lifecycle control Unicode value is too long"))?;
    units.push(0);
    let maximum_byte_length = units
        .len()
        .checked_mul(core::mem::size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| invalid_contract("lifecycle control Unicode value is too long"))?;
    Ok(format!(
        "/// Generated, NUL-terminated lifecycle-control string.\n\
         pub(crate) static {name}: [u16; {length}] = [{units}];\n\
         /// Byte length excluding the generated terminator.\n\
         pub(crate) const {name}_BYTE_LENGTH: wdk_sys::USHORT = {byte_length};\n\
         /// Buffer capacity including the generated terminator.\n\
         pub(crate) const {name}_MAXIMUM_BYTE_LENGTH: wdk_sys::USHORT = {maximum_byte_length};",
        length = units.len(),
        units = render_u16_array(&units),
    ))
}

/// Parses one canonical hexadecimal `u32` record.
/// # Errors
///
/// Returns an input error when the prefix or hexadecimal payload is malformed.
fn parse_hex_u32(value: &str) -> Result<u32, io::Error> {
    let Some(digits) = value.strip_prefix("0x") else {
        return Err(invalid_contract(
            "lifecycle control integer lacks 0x prefix",
        ));
    };
    u32::from_str_radix(digits, 16)
        .map_err(|_| invalid_contract("lifecycle control integer is malformed"))
}

/// Parses one canonical nonnegative decimal `u16` contract value.
/// # Errors
///
/// Returns an input error when the text is empty, noncanonical, or outside the target domain.
fn parse_decimal_u16(value: &str) -> Result<u16, io::Error> {
    let value = parse_decimal_u32(value)?;
    u16::try_from(value).map_err(|_| invalid_contract("decimal contract value exceeds u16"))
}

/// Parses one canonical nonnegative decimal `u32` contract value.
/// # Errors
///
/// Returns an input error when the text is empty, noncanonical, or outside the target domain.
fn parse_decimal_u32(value: &str) -> Result<u32, io::Error> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid_contract("decimal contract value is malformed"));
    }
    value
        .parse()
        .map_err(|_| invalid_contract("decimal contract value exceeds u32"))
}

/// Parses the canonical GUID spelling into native fields.
/// # Errors
///
/// Returns an input error when the GUID shape, field widths, or digits are malformed.
fn parse_guid(value: &str) -> Result<(u32, u16, u16, [u8; 8]), io::Error> {
    let mut fields = value.split('-');
    let data1 = parse_fixed_hex(fields.next(), 8)?;
    let data2 = u16::try_from(parse_fixed_hex(fields.next(), 4)?)
        .map_err(|_| invalid_contract("lifecycle control GUID field is out of range"))?;
    let data3 = u16::try_from(parse_fixed_hex(fields.next(), 4)?)
        .map_err(|_| invalid_contract("lifecycle control GUID field is out of range"))?;
    let Some(data4_high) = fields.next() else {
        return Err(invalid_contract("lifecycle control GUID is incomplete"));
    };
    let Some(data4_low) = fields.next() else {
        return Err(invalid_contract("lifecycle control GUID is incomplete"));
    };
    if fields.next().is_some() || data4_high.len() != 4 || data4_low.len() != 12 {
        return Err(invalid_contract("lifecycle control GUID shape is invalid"));
    }
    let high = u16::try_from(parse_fixed_hex(Some(data4_high), 4)?)
        .map_err(|_| invalid_contract("lifecycle control GUID field is out of range"))?;
    let low = parse_fixed_hex_u64(data4_low, 12)?;
    let mut data4 = [0_u8; 8];
    let bytes = high
        .to_be_bytes()
        .into_iter()
        .chain(low.to_be_bytes().into_iter().skip(2));
    for (destination, byte) in data4.iter_mut().zip(bytes) {
        *destination = byte;
    }
    Ok((data1, data2, data3, data4))
}

/// Parses one exact-width hexadecimal GUID field.
/// # Errors
///
/// Returns an input error when the field width or digits are malformed.
fn parse_fixed_hex(value: Option<&str>, width: usize) -> Result<u32, io::Error> {
    let Some(value) = value.filter(|value| value.len() == width) else {
        return Err(invalid_contract(
            "lifecycle control GUID field has invalid width",
        ));
    };
    u32::from_str_radix(value, 16)
        .map_err(|_| invalid_contract("lifecycle control GUID contains non-hex digits"))
}

/// Parses one exact-width hexadecimal GUID tail field.
/// # Errors
///
/// Returns an input error when the field width or digits are malformed.
fn parse_fixed_hex_u64(value: &str, width: usize) -> Result<u64, io::Error> {
    if value.len() != width {
        return Err(invalid_contract(
            "lifecycle control GUID field has invalid width",
        ));
    }
    u64::from_str_radix(value, 16)
        .map_err(|_| invalid_contract("lifecycle control GUID contains non-hex digits"))
}

/// Renders generated `u16` array elements without a second semantic parser.
fn render_u16_array(values: &[u16]) -> String {
    values
        .iter()
        .map(|value| format!("0x{value:04X}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders generated `u8` array elements without a second semantic parser.
fn render_u8_array(values: &[u8]) -> String {
    values
        .iter()
        .map(|value| format!("0x{value:02X}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Builds one stable invalid-data error for the checked-in lifecycle contract.
fn invalid_contract(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Writes the identity record and returns its output path. `lib.rs` embeds the file
/// contents, not the path, at the linker-visible symbol.
///
/// # Errors
///
/// Returns an I/O error when Cargo omits `OUT_DIR` or the record cannot be written.
fn write_artifact_identity_record(identity: BuildIdentity) -> Result<PathBuf, io::Error> {
    let out_directory =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);
    let path = out_directory.join(ARTIFACT_ID_RECORD_FILE);
    fs::write(&path, identity.record())?;
    Ok(path)
}

/// Validates the externally supplied artifact identity or selects the fail-closed sentinel.
///
/// # Errors
///
/// Returns an input error when a supplied identity is not a production identity.
fn production_artifact_identity() -> Result<BuildIdentity, io::Error> {
    let Some(value) = std::env::var_os(artifact_identity::ENVIRONMENT) else {
        return Ok(BuildIdentity::Unverified);
    };
    let identity = ArtifactIdentity::parse(value.as_encoded_bytes()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: {error}", artifact_identity::ENVIRONMENT),
        )
    })?;
    Ok(BuildIdentity::Production(identity))
}

/// Resolves the fixed linker output consumed by the production artifact gate.
///
/// # Errors
///
/// Returns an environment or layout error when Cargo's profile directory cannot be identified.
fn driver_link_map_path() -> Result<PathBuf, io::Error> {
    let out_directory =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);
    let build_directory = out_directory
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "build"))
        .ok_or_else(|| io::Error::other("OUT_DIR is not below Cargo's build directory"))?;
    let profile_directory = build_directory
        .parent()
        .ok_or_else(|| io::Error::other("Cargo's build directory has no profile parent"))?;
    Ok(profile_directory.join("deps").join("ext4win.map"))
}
