# Development

The workspace separates the portable ext4 domain from the Windows kernel
boundary. Default Cargo commands select the host-independent members recorded
in `Cargo.toml`. Use the repository tasks below instead of substituting generic
Cargo commands for a canonical gate.

## Verification commands

| Command | Host requirements | What it establishes |
| --- | --- | --- |
| `cargo xtask verify-portable` | Windows, Linux, or macOS; network access to fetch every locked dependency source (WDK not required) | Checks formatting and all portable targets, and runs the portable tests, Clippy, and rustdoc gates. |
| `cargo xtask verify-windows-host` | Elevated Windows host | Exercises native Windows ETW and token/privilege contracts without installing a driver. |
| `cargo xtask verify-driver` | Windows with MSVC, WDK, and Clang configured | Checks, tests, lints, and documents the kernel-driver crate and its native boundaries. |
| `cargo xtask verify-fuzz-replay` | Pinned cargo-fuzz; Windows also requires the MSVC AddressSanitizer component of the linking toolset | Checks the locked fuzz dependencies and independent seed acceptance, then replays every target's tracked and generated corpus under the bounded harness. |
| `cargo xtask fuzz` | Same requirements as fuzz replay | Runs each discovered target for a bounded mutation campaign and retains discoveries under `target/fuzz-corpus`. |
| `cargo xtask verify-journal-interop` | Native Linux or Windows with WSL; e2fsprogs | Exercises ext4 mutation and recovery against independently generated `debugfs` and `e2fsck` evidence. |
| `cargo xtask verify-ro-interop` | Native Linux or Windows with WSL; e2fsprogs and Linux root loop-mount authority | Compares RO acceptance, recovery state, orphan cleanup and file observations with native Linux mounts of disposable image copies. |
| `cargo xtask verify-htree-interop` | Native Linux or Windows with WSL; e2fsprogs and root loop-mount authority | Exercises bounded HTree lookup, paging, and local mutation against independently generated ext4 images. |
| `cargo xtask verify-journal-fixture-provenance` | Native Linux or Windows with WSL; root loop-device authority and the manifest-pinned e2fsprogs release | Regenerates the tracked external-journal fixtures and requires byte-for-byte and digest equality. |
| `cargo xtask verify-production-driver` | Windows with MSVC, WDK, `cargo-wdk`, WSL/e2fsprogs, and WSL root loop-mount authority | Runs portable, driver and interoperability checks, builds and signs one package, and verifies release reachability. |
| `cargo xtask check-hosted-driver-host` | Elevated Windows host with `TESTSIGNING`, PnPUtil, SCM, and no existing ext4win package/service | Performs the read-only preflight for a kernel-load smoke session. |
| `cargo xtask prepare-hosted-driver-load <session-id>` | A host that passes the hosted preflight and trusts the production signer in LocalMachine Root and Trusted Publishers; a fresh 32-digit lowercase hexadecimal session ID | Builds one signed production bundle without running the source gates and binds its installed service in the stopped state. |
| `cargo xtask verify-hosted-driver-load <session-id>` | The same host with a prepared session and unchanged source inputs | Completes demand-start driver initialization and requires service/package cleanup. |
| `cargo xtask cleanup-driver-load-session <session-id>` | Elevated Windows host | Reconciles an interrupted service/package session only after its durable bundle, signer, and package identities match. |
| `cargo xtask check-live-driver-host` | Dedicated host that passes the hosted preflight and also provides Hyper-V PowerShell, WSL/e2fsprogs, and Driver Verifier | Performs the read-only preflight for disposable live VHDX validation. |
| `cargo xtask prepare-live-vhdx <session-id>` | A host that passes the live preflight; a fresh 32-digit lowercase hexadecimal session ID | Builds one signed production bundle without running the source gates, creates disposable ext4 storage and binds its installed service in the stopped state. |
| `cargo xtask verify-live-vhdx <session-id>` | The same host with a prepared session, unchanged source inputs, an idle Driver Verifier, and English Windows runtime output | Exercises live I/O and remount with session-owned runtime verification. |
| `cargo xtask verify-live-vhdx-boot-verifier <session-id>` | A dedicated guest booted with the required I/O and Deadlock Detection rules for the test driver, with the same preparation and evidence requirements | Exercises the same workload with all required rules active from driver initialization. |
| `cargo xtask benchmark-mount <fixture-dir>` | A host that passes the live preflight | Measures kernel mount phases and synchronous file open on a sparsely populated volume, retained-handle remount, and a volume requiring journal replay. |
| `cargo xtask benchmark-build <project>` | An NTFS checkout on a host that passes the live preflight with automount and a free drive letter, with write access to the checkout's parent directory, and one [project](tools/xtask/src/live/project.rs)'s build tools on Windows and in WSL | Compares clean and unchanged builds on host NTFS, a fixed NTFS VHDX and a disposable ext4 volume opened through ext4win, through the WSL file share and inside WSL. |
| `cargo xtask benchmark-multi-file <case>` | A host that passes the live preflight | Measures one [case](tools/xtask/src/live/benchmark.rs) of native file I/O on independently populated disposable storage, retaining artifact-bound latency and flush evidence. |
| `cargo xtask cleanup-live-vhdx-session <session-id>` | Dedicated elevated Windows host | Reconciles an interrupted session and removes only resources whose recorded identities still match. |

Repository tasks run Cargo only under repository-owned build configuration. They
remove compiler, target, and profile overrides from the child environment and reject
Cargo configuration outside the repository that selects build, target, profile,
environment, or dependency-source settings; the
[Cargo invocation boundary](tools/xtask/src/cargo.rs) defines the classification.

The [development tasks](tools/xtask/src/development.rs) define the format, lint,
test, and rustdoc gates. CI hosts and triggers are defined in the
[verification workflow](.github/workflows/verify.yml),
[fuzz workflow](.github/workflows/fuzz.yml) and
[benchmark workflow](.github/workflows/benchmark.yml). The
[Windows driver host action](.github/actions/windows-driver-host/action.yml) is the
single definition of the runner provisioning shared by the driver jobs.

Protect `main` with a pull-request rule and require the `Required verification`
check from GitHub Actions. It requires the portable matrix, Linux
interoperability, Linux and Windows fuzz replay, and the Windows live-driver
job. The live-driver job runs the driver development gates and builds its bundle
without repeating the portable and interoperability gates, which the other jobs
establish for the same commit. The verified production artifact is published from
a successful live run on `main` after all four jobs pass. The preparation artifact
is available before driver activation for failure investigation.

The core's [build script](crates/ext4-core/build.rs) generates its Unicode runtime
table and the verbatim Unicode data notice in Cargo's `OUT_DIR` using the
[generator](tools/unicode-gen/src/lib.rs), which owns the fixed encoding version and
authenticated upstream inputs. Neither UCD inputs nor generated output belong in the
source tree. A cache miss requires an HTTPS-capable `curl` executable on `PATH`.
Inputs are cached in `ext4-win-ucd-<version>` under the host temporary directory;
`EXT4_UCD_CACHE` selects an absolute external cache path. Cargo's `--offline` controls
only dependency resolution, so offline generation and packaging need every UCD input
and the notice in that cache. A hash mismatch fails the build; remove the named cache
file to permit a fresh download.

## Benchmark conditions

Every benchmark that loads the driver requires Driver Verifier to be inactive and
retains the observed state, because its checks add latency. Live verification keeps it
active. A mount comparison rejects a baseline that measured under Driver Verifier.

## Build benchmark

The [benchmark workflow](.github/workflows/benchmark.yml) builds every project in
its own job, independently of required verification:

- ext4win: the driver, which only Windows tools can build, and the task runner for
  Linux, which has the same target on both systems.
- ripgrep and Nushell: a small and a large Cargo workspace.
- Godot: a debug export template, which SCons builds from C and C++ sources.

The [project definitions](tools/xtask/src/live/project.rs) pin the upstream
releases and their build options. Upstream builds inside WSL produce the native
Linux program, so their difference from the Windows runs includes other code.

| Run | Tools | Sources and target outputs | Host tools |
| --- | --- | --- | --- |
| Host NTFS | Windows | The checkout's volume | NTFS |
| NTFS VHDX | Windows | A fixed disk matching the ext4 disk geometry | Host NTFS |
| ext4win | Windows | Session ext4 volume through the driver | NTFS |
| WSL share | Windows | The same partition, reformatted and mounted by Linux, through `\\wsl.localhost` | NTFS |
| Inside WSL | Linux | The same Linux mount | The same Linux mount |

All runs of a project share a runner and use verified copies of the same files.
The self-build input is pinned independently of the signed driver. By default both
NTFS controls follow driver unload and Linux readback. Setting
`EXT4_BENCHMARK_BUILD_ORDER=controls-first` measures them before installation. The WSL runs come last, so
the virtual machine does not compete with the others for memory. Windows runs
keep build scripts and procedural macros on NTFS, so each filesystem under test
receives the same kind of work. Downloaded dependencies stay in Cargo's home
directory. SCons reaches the WSL share through a drive letter because it starts
compilers with `cmd.exe`, which cannot work in a network directory.

Each run starts without outputs and times a development build and an unchanged
rebuild. Every run of a project uses the same release of its build tool.
Incremental compilation is off because `rustc` rejects an incremental directory
without file locking, which the WSL share cannot promise. Windows images built by
Cargo use the Rust toolchain's COFF linker, so its PDB writer is fixed by the
toolchain. These selections are local to the benchmark.

Builds inside WSL are timed there, without the cost of starting `wsl.exe`. An
untimed build first loads the compiler where that would be a visible part of a
short build. The difference from the other runs includes the operating system and
the Linux compiler, not only file access.

Setup, signing, downloads, source staging and validation are outside the clock,
and system caches stay in place. Linux checks ext4 integrity after driver unload
and the digest of every image linked on ext4. The job summary and
`ext4-win-live-build-<project>` artifact report the comparison only after
successful readback and cleanup.

## Mount latency

The [benchmark workflow](.github/workflows/benchmark.yml) measures every pull
request and push to `main` independently of verification and never gates it.
Dispatching it with an empty `mount_baseline` measures the selected revision. A
full SHA for a revision containing the benchmark runs both drivers sequentially
on the same runner and reuses the same ext4 fixture images. The
`ext4-win-live-mount-benchmark` artifact contains ETL files, signed-image
identities, fixture digests, and QPC-based latency distributions. The clean
case measures a fresh attachment without requiring eviction of Windows or
storage-device caches. The recovery case restores the committed journal before
each attachment.

## File I/O

The [benchmark workflow](.github/workflows/benchmark.yml) runs every `benchmark-multi-file`
case in its own job without gating a revision. The `development` case measures
namespace operations and a small offline Cargo build. The `layout` case checks the
physical runs of two fully initialized files before timing unbuffered 4 KiB and
64 KiB reads. The remaining cases measure
random transfers on one file set, through the cache or with unbuffered I/O. Single-file and 1,024-file
traces separate unbuffered transfers from write-through completion. Each case runs
on ext4win, host NTFS and a fixed NTFS VHDX. The single-inode control interleaves
disjoint blocks. The overlap traces intentionally share blocks and use a single
payload per block so the readback is independent of writer order. Set
`EXT4_BENCHMARK_JOURNAL=fast` to enable fast commits on the disposable ext4 image.
The default is full journaling of metadata. The measured session records the
features observed on the partition before mounting it. The synchronization latency excludes
open and close, while the flush window covers the entire file set including both. When revisions arrive faster
than a case completes, only the newest waiting revision is measured. The
`ext4-win-live-file-io-<case>` artifacts hold the individual runs; an interrupted run
keeps its completed repetitions but publishes no summary. Ratios pair the same
repetition at each location and report the median and range.

## Random-read measurement

The ignored [random-read test](crates/ext4-core/tests/random_read.rs) mounts a
clean image read-only through the production completion protocol and reads a
root-directory file at fixed pseudo-random offsets. It reports lower request
count, bytes, resolve passes and host wall time, and compares every read with
`EXT4_RANDOM_READ_ORACLE` when that names a copy of the file. The
[fixture script](.github/scripts/create-random-read-fixture.sh) creates a fragmented
file and its host copy with e2fsprogs. The benchmark workflow uses it to measure 4 KiB
and 64 KiB reads.

```console
sh .github/scripts/create-random-read-fixture.sh /abs/random-read
EXT4_RANDOM_READ_IMAGE=/abs/random-read/frag.img EXT4_RANDOM_READ_FILE=big \
EXT4_RANDOM_READ_ORACLE=/abs/random-read/big.bin EXT4_RANDOM_READ_BYTES=65536 \
cargo test -p ext4-core --release --test random_read -- --ignored --nocapture
```

`EXT4_RANDOM_READ_COUNT` and `EXT4_RANDOM_READ_ALIGN` select the sample count
and offset alignment. Lower requests are served from host memory, so the
timing isolates core CPU cost; request and pass counts are the device-facing
result.

## Developer diagnostics

`cargo diagnose` runs the Rust diagnostic executable. Inputs are explicit;
results are JSON on stdout and failures return a nonzero exit status.

```console
cargo diagnose host
cargo diagnose service --name ext4win
cargo diagnose volume C:/
cargo diagnose stack target/verified-production/<artifact-id> --limit 20 --rva 0x1234
cargo diagnose completion target/verified-production/<artifact-id>
cargo diagnose extent --superblock superblock.bin --block extent.bin --inode 8 --generation 0
cargo diagnose waits kernel.log --match ext4win! --encoding utf-8
```

Artifact diagnostics validate the requested bundle's manifest hashes and analyze
that snapshot. They do not establish that the bundle matches the current checkout,
is trusted, or is loaded; rebuild with `verify-production-driver` when current-source
evidence is required. Stack and completion inspection are bounded static analyses,
not live stack bounds or runtime behavior.

`service` and `volume` require Windows and change neither driver lifecycle nor
storage. Volume queries can block inside the filesystem driver; the tool does not
cancel a pending kernel operation.

## Volume control operations

With Windows automount enabled, discovery requests a drive letter for each
eligible Linux data partition with an ext filesystem signature. Mount Manager
retains existing letters. If it returns no letter, the driver requests a free
one explicitly, skipping persistent reservations. Removing a letter alone
does not prevent reassignment on discovery. Explicit GPT restrictions still
exclude the partition. A failed assignment leaves the volume interface enabled.

Run `cargo run -p ext4ctl -- --help` for Windows administration. Build independent
commands with `cargo build -p ext4ctl --bins` and invoke the `.exe` names explicitly
where shell aliases or other installations would take precedence. Use `volumes`
to find a mounted filesystem's UUID and `whoami` to inspect the effective user
and primary group.

Identity and mount policy changes use the secured control device. Run them
as SYSTEM or an elevated administrator. Copies with the same filesystem UUID
share these [settings](crates/ext4-driver/native/configuration_registry.c).
Each replacement must match the generation observed by the CLI. After an
interrupted or unacknowledged change, run `identity show` or `policy show`
to reconcile the outcome before retrying.
Resolve `Unknown` before replacing the value or mounting with that policy.
The CLI never retries a mutation automatically.

### Access model

`policy set --security` selects who decides access from the next mount on.
Switching converts and deletes nothing.

With `nt`, the default, [Windows descriptors](crates/ext4-security/src/nt.rs)
alone decide. Owner, mode, POSIX ACLs and the sticky bit neither grant nor
withhold access, and editing a descriptor does not change them. The read-only
attribute is separate from the mode. Linux does not evaluate these descriptors
and keeps applying its own permissions.

Every object created or given a descriptor through Windows stores it in the
private attribute `security.ext4win.descriptor`. Other objects follow the
directory that leads to them, and store that policy when they move or are linked
to another directory. A directory that passes no entries on leaves them to
administrators and the system. A root without a descriptor
admits administrators and the system fully, lets authenticated users change
files and lets other users read and execute. An open by file ID that finds no
directory admits only administrators and the system. Through such an open, an
object without a descriptor accepts an owner, group or label only together with
an access list.

A root with `/etc/passwd` holds a Linux installation. Ordinary users may then add
directories to the root, but receive at most read and execute access to existing
content, and none where Linux does not let every user read it. Entries naming an
account or an administrator-created group still apply there, because their SIDs
do not tell the two apart.

With `linux`, owner, mode and POSIX ACLs decide as described below. Stored
descriptors are kept but ignored.

Inode flags, quotas, read-only mounts, encryption and fs-verity bind both models.

### Identity mapping

`identity replace` replaces the entire table. Repeat `--user` and `--group` for
additional mappings. `identity clear` saves an empty table. Within each domain,
SIDs and numeric IDs must be unique. Synthetic UNIX SIDs for unmapped inode
owners cannot alias a different configured ID. UID 0 has no bypass.

New files use mode 0644 and directories 0755. Under the `nt` model, a creator
without both mappings leaves the inode to the owner of its directory. Existing
handles retain their granted rights.

Under the `linux` model, creation requires mappings for both effective principals.
[Windows access checks](crates/ext4-security/src/rights.rs) project POSIX
ownership, mode and ACLs. A named open can obtain `DELETE` from write and search
permission on its parent. A sticky directory also requires ownership of the
directory or the entry's inode. This grant does not transfer to another hard
link or to an open by file ID. Backup and
restore privileges apply only to backup-intent opens. Arbitrary DACL edits
are unsupported.

Invalid saved mappings prevent driver initialization. Compare the saved and
applied generations in `identity show`. `NotSaved` means no change was accepted.
`SavedNotApplied` means the durable table still awaits publication.

### File and directory permissions

`stat.exe -c %a <path>` reads permissions including special bits. Use `-L` to
follow the final symbolic link. `chmod.exe <mode> <path>...`
applies an octal mode such as `755` or symbolic edits such as `u+x` and
`u=rw,go=r`. Omitted classes mean all users. `X` selects directories and
files with an execute bit set. Quote comma-separated modes in PowerShell.

`chmod.exe` follows a named link and skips links found during `-R` traversal.
It requires `WRITE_DAC` and applies the mode and access ACL mask together.
The driver checks the observed UID, GID and starting permissions again
during journal preparation. Adding setid bits or enabling execution with
setid requires `SeManageVolumePrivilege`, which the command enables for
that change if the account holds it. Short numeric modes retain
directory setid bits. Use a five-digit mode such as `00755` to clear them.
After an uncertain outcome, check `stat.exe -L -c %a` before retrying.

`chown.exe`, `chgrp.exe`, `setfacl.exe` and the quota commands accept Linux IDs and
Windows accounts. An account takes its number from the identity mapping of the
filesystem holding the target. `--passwd` and the matching group option replace
that lookup with Linux account files. Listings print numeric IDs.

### Mounted-session policy

`policy set` affects subsequent mounts. Omitting `--access` retains the observed
access mode. **Specifying `--access read-only` alone selects `replay`**, even
if the saved policy used `memory`. Read-write access rejects recovery options.

| Read-only recovery | Media effects and requirements |
| --- | --- |
| `replay` | Required recovery writes must reach writable media before mount. A damaged primary checksum requires a valid committed replacement in the journal. |
| `noload` | Requires a valid primary checksum and skips journal discovery and replay. Without internal quotas, orphan cleanup can still write to writable media if no filesystem error is recorded. |
| `memory` | Replays into a private view without writing or flushing the device, even at close. A nonzero byte budget bounds recovery independently of allocation failure. |

Neither `replay` nor `noload` checks or claims MMP ownership. Use
`--recovery-memory` only when selecting or retaining `memory`. A budget alone
does not select the mode. After a [mount failure](crates/ext4-core/src/volume/mount.rs),
check for partial or uncertain writes before retrying.

For read-only access to named objects, use `FILE_OPEN` with explicit read or
execute rights. `MAXIMUM_ALLOWED` grants no modifying rights.
Paging setup, delete-on-close, writable-exclusive opens and parent-directory
requests are unavailable.

### Directory comparison

Changing either setting requires an empty directory and attribute-write access.
The two settings are mutually exclusive.

- `chattr.exe +F <directory>` enables casefold using the filesystem's declared
  encoding and forces case-insensitive lookup. Use `-F` to disable it. Check the
  `F` flag with `lsattr.exe -d <directory>` before retrying an uncertain change.
- `ext4ctl case-sensitive` requires exact spelling on Windows. Directories created through
  Windows inherit the marker. Linux ignores it. Without the marker or casefold,
  ordinary Windows lookup tries exact spelling before case-insensitive or short-name matches.

An ongoing [directory search](crates/ext4-driver/src/state/directory_search.rs)
retains the comparison selected with its expression.

### Declared filesystem features

`features` reports the UUID, all three feature masks and media access admitted
before recovery. Feature declarations cannot establish current write permission.
Memory recovery reports the committed private view. `noload` reports home metadata.

### Quota controls

With an internal user quota file, `NtQueryQuotaInformationFile` permits explicit
queries for the effective user's SID. Other SIDs and enumeration require enabled
`SeManageVolumePrivilege`. Resume a scan on the same file object in UID order.
Pending recovery on a `noload` mount makes quota queries report a dirty volume.

Writable mounts enforce group and project limits. User quotas default to
enforcement. Tracking records usage and grace deadlines without enforcing
user limits. Accounting cannot be disabled. In enforcement mode,
available space reflects the caller's hard limit and expired soft limit.
Physical capacity fields remain volume-wide.

- Set `FileFsControlInformation` with a writable direct-volume handle and enabled
  `SeManageVolumePrivilege`. Mode, notifications and defaults take effect across
  mounts of the UUID after registry flush. Only new records created by charging
  inherit defaults. If a failed save cannot be reconciled, use a direct-volume
  handle to replace the settings. Namespace opens and quota-dependent mutations
  remain blocked until recovery succeeds.
- `NtSetQuotaInformationFile` requires the same privilege and a writable mount.
  The whole SID batch is validated before journaling. Use positive multiples
  of 1 KiB or `-1` for unlimited. Updates preserve usage and inode limits.
  Reapplying an exceeded soft limit preserves its grace deadline.

`quota.exe` shows the caller's own user and group records without a privilege.
Other accounts, projects, `repquota.exe` and `setquota.exe` require
`SeManageVolumePrivilege`, which the commands enable for their own requests.
`setquota.exe` replaces all four limits of an account. An unchanged soft limit
keeps its running grace deadline.

`chattr.exe -p <project>` moves an inode and its charge to another project, and
`+P` lets a directory pass its project to new children. Both require `WRITE_DAC`.
Existing children keep their project unless `-R` is given.

Paging files are unsupported on quota volumes. Cached and mapped writes require
[initialized storage through EOF](crates/ext4-core/src/volume/node.rs) and no
file capability that would require retirement on write.

To enable Application log notifications, register the `ext4win-Quota` provider
from an elevated shell with the installed driver's absolute path.

```powershell
wevtutil im crates\ext4-driver\quota.man /rf:"$DriverPath" /mf:"$DriverPath"
```

Before removing the image, run `wevtutil um crates\ext4-driver\quota.man`.
Threshold and limit events identify the UUID and UID for committed soft and
hard limit crossings. The limit flag also reports rejected user charges.
Delivery is best effort and cannot change the I/O outcome.

### Free-space discard

`fstrim <mount-point>` and `fstrim --uuid <ext4-uuid>` require a writable mount and enabled `SeManageVolumePrivilege`.
A UUID must resolve to exactly one mounted volume. Cancellation, unsupported
discard or a lower error ends the scan. The reply separates acknowledged
bytes from bytes with an uncertain outcome. The scan never retries a batch.

For periodic TRIM, build with `cargo build --release --package ext4ctl --bin fstrim` and
install the executable in a stable directory writable only by administrators
and SYSTEM. From elevated PowerShell, use the
[Task Scheduler script](tools/ext4ctl/trim-schedule.ps1).

```powershell
.\tools\ext4ctl\trim-schedule.ps1 -Action Register -FilesystemUuid <ext4-uuid> -Executable <installed-fstrim.exe>
```

To update a registered task, inspect its definition with `-Action Show`. In Task
Scheduler edit only the executable action to use the absolute path of `fstrim.exe`,
its installation directory and arguments `--uuid <ext4-uuid>`. Preserve the
principal, trigger and task settings. Recheck the saved definition before the next run.

Registration creates a weekly task without replacing an existing task or
starting a scan. Each run resolves the UUID and starts a fresh scan as SYSTEM.
Use `-Action Show` to inspect the task or `-Action Remove` to prevent future runs
without interrupting a running scan. `-Action Export` emits the XML without registration.

### Offline inspection

`dumpe2fs.exe` and `debugfs.exe` read an image or a raw volume through a read-only
handle without the mounted filesystem, so they also open media that a mount refuses. A raw
volume requires elevation. Reports on a mounted volume can mix old and new metadata,
and neither command replays the journal first.

Both commands continue past a damaged structure where the remaining output stays
meaningful, report it on standard error and exit with status 1. `debugfs.exe` also
exits with status 1 when a request fails or is not implemented.
`rdump` never replaces a local file and rejects names that Windows would redirect.

## Ext4 durability and interoperability

A change succeeds once it has joined the running journal transaction and later
requests observe it. A buffered write can succeed earlier, once the cache holds its
bytes: a size within storage that is already allocated then joins the journal
with writeback, the next change of that file or its last close. Success does not
promise durability: a crash can lose recent successful changes. Recovery restores
the metadata of whole transactions only. Data overwritten in place is not atomic
across a crash.

A crash never exposes the previous contents of allocated storage. Storage that
becomes readable is either written before the metadata that makes it reachable is
committed, or committed as unwritten until its data arrives. Buffered writes that
extend a file take the second way, so after a crash the file can have its new size
while the range that was not written back reads as zeroes.

The [journal schedule](crates/ext4-driver/src/state/volume_runtime/journal.rs)
bounds how long a change stays uncommitted when no caller waits for it. Success
does promise durability for `FlushFileBuffers`, which covers its file and every
change that had joined the journal before it, for write-through handles, and for
volume lock, dismount and shutdown. Clusters freed by a change are reused only
after a checkpoint, so replay cannot overwrite their new contents.

If a commit fails after its changes were reported as successful, the volume
rejects waiting flushes and later changes until a new mount recovers the last
durable transaction.

Interoperability uses e2fsprogs as an independent oracle on newly formatted or
freshly copied images. Linux-local fixture mutations run an executable built
from current source, including when invoked through WSL. Tested profiles and
operations are defined by the [interoperability scenarios](tools/xtask/src/interop/scenarios.rs)
and [orphan recovery cases](tools/xtask/src/interop/scenarios/orphan.rs).

External-journal crash recovery is accepted only when `e2fsck -f` is clean and
the observable namespace, content, links, xattrs, and allocation state are
wholly before or wholly after the interrupted transaction. After the commit's
journal flush succeeds, recovery must retain the complete new state, including
when the flush acknowledgement is lost. Interrupted orphan recovery must checkpoint tracker
cleanup before remount publication; clean close must leave an `e2fsck`-clean
allocation and namespace endpoint.

The crash model assumes atomic 512-byte sectors. Writes may be absent, may
persist at a sector-aligned prefix, or may persist completely. Unflushed write
completion does not impose persistence order. The bounded matrix tests each
write prefix both in isolation and with the other pending writes retained;
it does not enumerate all pending-write subsets. Successful flushes make all
earlier writes durable only on the target device. Pending writes on the other
device remain independently selectable after that flush.

The journal and HTree gates retain a failed cut's disk images and a
`failure.txt` with its cut label and diagnostic under the task's
`fault-evidence` directory. The Linux interoperability job uploads these files
as `ext4-interop-failure-evidence`.

Volume feature, geometry, and journal acceptance are determined by
[core mount validation](crates/ext4-core/src/volume/mount.rs).

## Production release evidence

The [local release checks](tools/xtask/src/production.rs) bind one signed
bundle to the same source snapshot throughout verification and signing.
Session preparation verifies the artifact independently. Release evidence
requires passing source checks for the snapshot recorded in the bundle.
The [reachability audit](tools/production-reachability/src/main.rs) checks
allocation-free publication of accepted and committed changes, and required native
entry points. Live behavior requires separate execution.

Successful bundles are atomically published below
`target/verified-production/<artifact-id>/`, with a manifest binding the produced
artifacts to the exact source snapshot and toolchain. The production command neither
reuses portable artifacts nor accepts stale release output.

Each bundle carries verbatim license and copyright documents for the driver's
target-resolved normal dependency closure and the Rust standard library, bound by
SHA-256 in the manifest; missing source notices prevent publication. `LICENSE-MIT` and
`LICENSE-APACHE` at the repository root are the authoritative project texts carried by
production bundles. The core and driver crates are internal workspace components and
are not published separately.

## Live-driver validation and recovery

Both preparation commands install the service stopped for evidence collection
before the first SCM start. Only `prepare-live-vhdx` also creates and retains
attached storage. Once installation intent is committed, the caller must verify
the session or run its cleanup command. `verify-hosted-driver-load` covers package
and configured-image identity, demand-start initialization and cleanup.

Activation revalidates artifact bytes, signer trust, service configuration,
storage scope and source identity. It consumes the session's permission before
SCM start. Reconcile an interrupted start before doing any further work.
Cleanup remains possible after source changes.

`verify-live-vhdx` starts from a pending committed internal-journal transaction.
The first Windows read must observe the replayed data. The workload also requires
persisted Windows readback after flush, dismount, and reattachment. After the
session driver unloads, WSL exposes the same GPT partition for read-only
`e2fsck` and `debugfs` inspection. The image must have clean ext4 metadata with
no pending recovery. The replayed data and the Windows-created probe must match
their expected contents, including the created probe's inode metadata.

The runtime workflow enables DIF rule classes on each loaded image. It requires
a successful native command status and independently observes the active classes
before filesystem I/O, before the attached-storage unload, and around hot
attachment. Cleanup stops the session's runtime rules after confirmed image
departure and checks that the Verifier is idle. A boot-scoped selection that
requires a reboot can be reconciled by running the session cleanup command after
a new boot. Unknown report formats fail validation.

To verify the live workload with Deadlock Detection active from initialization,
configure the dedicated guest before reboot:

```powershell
verifier.exe /dif 1 2 4 5 6 9 12 18 /driver ext4win.sys
verifier.exe /bootmode oneboot
```

After reboot, prepare the VHDX and run `verify-live-vhdx-boot-verifier` in that
boot. The boot configuration belongs to the guest operator. The workload
requires both the I/O and Deadlock Detection rules on each load and reads their runtime status
without reconfiguring them. See the [Driver Verifier command syntax](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line).

Live VHDX verification requires Windows automount and a free drive letter.
It checks the drive root against the discovered volume GUID before creating
the test directory mount at startup and on hot attachment. Disk offline/online
cycles must preserve the volume GUID and drive letters.
Live results apply to the generated volume and exercised scenarios. The
[live-session owner](tools/xtask/src/live/owner.rs) defines execution and evidence
collection.

Live evaluation creates its own VHDX below `target/live-vhdx-sessions/<session-id>/` and
accepts no disk path or disk number. WSL access is confined to that VHDX and WSL is shut
down before driver startup, so its own ext4 disk cannot become a discovery target. Load
preflight rejects existing Linux data GUID volumes; immediately before driver startup,
any such partition must match the session's generated VHDX, disk identity and exact
partition identity/range. The dedicated host must remain free of unrelated storage
arrivals throughout the run. [Partition admission](crates/ext4-driver/src/kernel/volume_discovery.rs)
and [volume publication](crates/ext4-driver/src/kernel/device_interface.rs) own the
recognition contracts.

Lifecycle effects are preceded by durably flushed session intent records; an intent does
not establish completion. After interruption, use the matching cleanup command from the
command table. The [driver-load owner](tools/xtask/src/driver_load/owner.rs) and
[session records](tools/xtask/src/session.rs) define recovery and persistence.
A start timeout leaves the service and package in place while SCM reports `StartPending`.
Prepare-unload can return busy while lower I/O remains outstanding. Host-side unload
verification requires a token with `SeDebugPrivilege` to observe kernel image residency.
Cleanup confirms image departure before removing the package, then confirms that the
service registry subtree and DriverStore package are absent.

Operational ETW carries no file names, offsets, lengths, pointers, or file data; its
[provider owner](crates/ext4-driver/src/kernel/operational_trace.rs) defines the payload.
Delivery is buffered, so missing final events do not establish that an operation never
started.

Live validation requires filesystem validation, driver unload, and service,
package, and VHDX cleanup. Cleanup preserves a failed I/O outcome. The hosted
workflow uploads preparation evidence before activation and guest reports when
the runner survives. A run without a completed live result supplies no
acceptance evidence.

For kernel failure capture, prepare the test in a dedicated Hyper-V guest with
[serial kernel debugging on COM1](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/attaching-to-a-virtual-machine--kernel-mode-)
mapped to a local host pipe. On the Hyper-V host, run
[capture-live-kernel.ps1](tools/xtask/capture-live-kernel.ps1) with the VM's ID,
the prepared session ID and an evidence directory on the host. In KD, confirm
the guest connection and continue execution with `g` before activating the
prepared session inside the guest. Keep KD attached until the live run finishes.
On a bugcheck or guest hang, collect debugger output and, while the debugger
can read guest memory, a [small kernel dump](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-dump--create-dump-file-)
with `.dump /m` into the session's host directory. These files remain on the
host even if the guest runner stops communicating.

Use `chown.exe OWNER[:GROUP] FILE...` or `chgrp.exe GROUP FILE...` with
`WRITE_OWNER`. Under the `nt` model, which grants that right to every creator,
they also require `SeManageVolumePrivilege` and enable it if the account holds
it. A numeric ID is local to ext4. Windows names resolve to SIDs
that the mounted driver interprets using the target volume's active mapping.
Use `--passwd FILE` and `--group FILE` to select Linux name databases for
each component. An unknown name in a selected file fails without falling
back to Windows. A trailing colon after a user selects the primary GID from `--passwd`.
An operand of just `:` leaves both IDs intact. It still needs `WRITE_OWNER` and,
updates ctime and retires execution privileges on non-directories. With group
execute clear, the Windows projection retains the setgid bit. It does not
reproduce Linux's caller-group and `CAP_FSETID` decision for that case.
None of these lookups changes the caller's access token.

`chmod -R` descends through a directory symlink named on the command line,
but not through symlinks found inside a directory. An empty symbolic addition
or removal such as `u+` keeps the mode bits; it does not bypass the normal chmod operation.

`stat -c %N` quotes the Unicode operand and, on an undereferenced native ext4
symlink, its stored target. Unlike the Windows reparse buffer, this preserves
slashes and does not replace invalid UTF-8 bytes. The CLI uses default shell
escaping, not the locale or GNU `QUOTING_STYLE` environment. Reading the target
requires the matching driver and read-attributes access on the link, not access
to its referent. `%W` is zero for an inode without a stored birth time; this is
separate from the creation-time fallback in Windows file-information records.
Without a format option the File line writes the name and link target literally.
For a non-UTF-8 target, redirect stdout to preserve its bytes or use `-c %N`
for text suitable for the Windows console.
