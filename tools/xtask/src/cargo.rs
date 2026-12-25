use crate::{TaskResult, process::run_checked_output};
use alloc::collections::BTreeSet;
use std::{
    env, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Environment variables through which a caller replaces compiler flags or the compiler itself.
const COMPILER_OVERRIDE_VARIABLES: &[&str] = &[
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
];

/// Cargo configuration environment prefixes whose keys select build output, target or host
/// compilation, profiles, or unstable Cargo behavior.
const BUILD_CONFIGURATION_PREFIXES: &[&str] = &[
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "CARGO_HOST_",
    "CARGO_PROFILE_",
    "CARGO_UNSTABLE_",
];

/// Cargo configuration tables that change compiled code, compiler invocation, the compilation
/// environment, or dependency sources.
const BUILD_CONFIGURATION_TABLES: &[&str] = &[
    "build", "target", "host", "profile", "unstable", "env", "patch", "source", "paths",
];

/// `build` keys that change only scheduling or incremental-cache reuse, not compiled output.
const BUILD_SCHEDULING_KEYS: &[&str] = &["build.jobs", "build.incremental"];

/// Cargo invocation authority whose effective build configuration belongs to this repository.
///
/// Admission observes every Cargo configuration file discovered from the repository root,
/// including ancestor directories and `CARGO_HOME`. Build-selecting keys must originate inside
/// the repository, which the production source snapshot covers. Commands built from this value
/// drop environment overrides for the same settings, so the canonical gates and the production
/// manifest describe repository-owned configuration rather than the caller's shell or profile.
#[derive(Debug)]
pub(crate) struct RepositoryCargo {
    /// Workspace root used for configuration discovery and as the default working directory.
    root: PathBuf,
}

impl RepositoryCargo {
    /// Admits Cargo invocations only when no external configuration selects build behavior.
    ///
    /// # Errors
    ///
    /// Returns query failures, an unrecognized configuration report, or the external keys that
    /// would change compiled output, dependency sources, or the compiler invocation.
    pub(crate) fn admit(root: &Path) -> TaskResult<Self> {
        let cargo = Self {
            root: root.to_path_buf(),
        };
        let output = run_checked_output(
            cargo.command(&["-Zunstable-options", "config", "get", "--show-origin"]),
            "effective Cargo configuration query",
        )?;
        let report = String::from_utf8(output.stdout)?;
        let repository = root.canonicalize()?;
        let external = external_build_configuration(&report, |origin| {
            Path::new(origin)
                .canonicalize()
                .is_ok_and(|origin| origin.starts_with(&repository))
        })?;
        if !external.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Cargo configuration outside the repository selects build behavior: {}",
                    external.into_iter().collect::<Vec<_>>().join(", ")
                ),
            )
            .into());
        }
        Ok(cargo)
    }

    /// Builds one Cargo command rooted at the workspace.
    pub(crate) fn command(&self, arguments: &[&str]) -> Command {
        self.command_in(&self.root, arguments)
    }

    /// Builds one Cargo command for a package directory below the admitted workspace.
    ///
    /// Configuration below the workspace root belongs to the repository source snapshot.
    pub(crate) fn package_command(&self, package: &Path, arguments: &[&str]) -> Command {
        self.command_in(&self.root.join(package), arguments)
    }

    /// Applies the admitted environment to one Cargo child.
    fn command_in(&self, directory: &Path, arguments: &[&str]) -> Command {
        let mut command = Command::new("cargo");
        command.current_dir(directory).args(arguments);
        for (name, _value) in env::vars_os() {
            if name.to_str().is_some_and(overrides_build) {
                command.env_remove(name);
            }
        }
        command
    }
}

/// Classifies environment variables that replace repository-owned build configuration.
///
/// Windows environment names are case-insensitive, so the comparison is too; removing a
/// differently cased variable on another host affects no Cargo input.
fn overrides_build(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    COMPILER_OVERRIDE_VARIABLES.contains(&name.as_str())
        || BUILD_CONFIGURATION_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Returns build-selecting keys from `cargo config get --show-origin` whose values do not all
/// originate in a repository-owned file.
///
/// Each scalar line and each array element carries its own origin because Cargo merges arrays
/// across files; one external element makes the whole key external.
///
/// # Errors
///
/// Rejects a non-comment record outside an array without a ` = ` separator, or an array
/// that remains open at the end of the report.
fn external_build_configuration(
    report: &str,
    is_repository_origin: impl Fn(&str) -> bool,
) -> TaskResult<BTreeSet<String>> {
    let mut external = BTreeSet::new();
    let mut open_array = None;
    for line in report.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = if let Some(key) = open_array {
            if line == "]" {
                open_array = None;
                continue;
            }
            key
        } else {
            let (key, value) = split_record(line).ok_or_else(|| {
                io::Error::other(format!("unrecognized Cargo configuration record: {line}"))
            })?;
            if value == "[" {
                open_array = Some(key);
                continue;
            }
            key
        };
        let repository_owned = line
            .rsplit_once(" # ")
            .is_some_and(|(_value, origin)| is_repository_origin(origin));
        if selects_build(key) && !repository_owned {
            external.insert(key.to_owned());
        }
    }
    if let Some(key) = open_array {
        return Err(
            io::Error::other(format!("unterminated Cargo configuration array: {key}")).into(),
        );
    }
    Ok(external)
}

/// Splits a record at its first ` = ` outside a quoted key segment, since a `cfg` expression
/// used as a target name can contain the same text.
fn split_record(line: &str) -> Option<(&str, &str)> {
    line.match_indices(" = ")
        .filter_map(|(end, separator)| {
            let (key, rest) = line.split_at_checked(end)?;
            Some((key, rest.strip_prefix(separator)?))
        })
        .find(|(key, _)| {
            let mut open = None;
            let mut escaped = false;
            for character in key.chars() {
                match open {
                    None if matches!(character, '\'' | '"') => open = Some(character),
                    Some('"') if escaped => escaped = false,
                    Some('"') if character == '\\' => escaped = true,
                    Some(quote) if character == quote => open = None,
                    _ => {}
                }
            }
            open.is_none()
        })
}

/// Reports whether one dotted Cargo configuration key selects build behavior.
fn selects_build(key: &str) -> bool {
    let table = key.split_once('.').map_or(key, |(table, _rest)| table);
    BUILD_CONFIGURATION_TABLES.contains(&table) && !BUILD_SCHEDULING_KEYS.contains(&key)
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while report classification failures propagate through `?`"
)]
mod tests {
    use super::{TaskResult, external_build_configuration, overrides_build};

    /// Repository origin used by the report fixtures.
    const REPOSITORY: &str = "/work/ext4-win/.cargo/config.toml";

    /// Lists distinct external build keys relative to the repository origin used in these tests.
    /// Missing origins count as external rather than making the report unparseable.
    ///
    /// # Errors
    /// Propagates malformed records and unterminated arrays from the report parser.
    fn external(report: &str) -> TaskResult<Vec<String>> {
        Ok(
            external_build_configuration(report, |origin| origin == REPOSITORY)?
                .into_iter()
                .collect(),
        )
    }

    /// Repository-owned build keys and external non-build keys are both admitted.
    #[test]
    fn repository_build_configuration_is_admitted() -> TaskResult<()> {
        let report = format!(
            "alias.xtask = \"run --package xtask --\" # {REPOSITORY}\n\
             net.retry = 5 # /home/user/.cargo/config.toml\n\
             build.jobs = 4 # /home/user/.cargo/config.toml\n\
             target.x86_64-pc-windows-msvc.rustflags = [\n    \
             \"-C\", # {REPOSITORY}\n    \
             \"target-feature=+crt-static\", # {REPOSITORY}\n\
             ]\n\
             # The following environment variables may affect the loaded values.\n\
             # CARGO_HOME='/home/user/.cargo'\n"
        );
        assert!(external(&report)?.is_empty());
        Ok(())
    }

    /// External scalars, merged array elements, and dependency-source tables are rejected.
    #[test]
    fn external_build_configuration_is_reported() -> TaskResult<()> {
        let report = format!(
            "profile.release.lto = false # /home/user/.cargo/config.toml\n\
             build.rustc-wrapper = \"sccache\" # /home/.cargo/config.toml\n\
             patch.crates-io.sha2.path = \"/tmp/sha2\" # /home/.cargo/config.toml\n\
             target.\"cfg(windows)\".rustflags = [\n    \
             \"-C\", # {REPOSITORY}\n    \
             \"--cap-lints=allow\", # /home/.cargo/config.toml\n\
             ]\n"
        );
        assert_eq!(
            external(&report)?,
            [
                "build.rustc-wrapper",
                "patch.crates-io.sha2.path",
                "profile.release.lto",
                "target.\"cfg(windows)\".rustflags",
            ]
        );
        Ok(())
    }

    /// Target names that contain ` = ` remain one key in either quoting style.
    #[test]
    fn quoted_target_expressions_keep_their_key() -> TaskResult<()> {
        for key in [
            r#"target.'cfg(all(target_os = "windows", target_env = "msvc"))'.rustflags"#,
            r#"target."cfg(target_os = \"windows\")".rustflags"#,
        ] {
            for origin in [REPOSITORY, "/home/.cargo/config.toml"] {
                let report = format!("{key} = [\n    \"-C\", # {origin}\n]\n");
                let expected = (origin != REPOSITORY).then_some(key);
                assert_eq!(external(&report)?, Vec::from_iter(expected));
            }
        }
        Ok(())
    }

    /// A value without a recognizable origin cannot be attributed to the repository.
    #[test]
    fn unattributed_build_configuration_is_rejected() -> TaskResult<()> {
        assert_eq!(external("env.FOO = \"bar\"\n")?, ["env.FOO"]);
        assert!(external("target.x.rustflags = [\n").is_err());
        assert!(external("not a record\n").is_err());
        Ok(())
    }

    /// Compiler and Cargo build overrides are removed regardless of Windows name case.
    #[test]
    fn build_overrides_are_classified() {
        for name in [
            "RUSTFLAGS",
            "rustflags",
            "RUSTC_WRAPPER",
            "CARGO_TARGET_DIR",
            "CARGO_PROFILE_RELEASE_LTO",
            "CARGO_BUILD_RUSTFLAGS",
        ] {
            assert!(overrides_build(name), "{name}");
        }
        for name in [
            "CARGO_HOME",
            "CARGO_NET_OFFLINE",
            "RUSTUP_TOOLCHAIN",
            "PATH",
        ] {
            assert!(!overrides_build(name), "{name}");
        }
    }
}
