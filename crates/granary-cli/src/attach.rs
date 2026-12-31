// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! mount lifecycle errors can strand a FUSE attachment, detach an unrelated
//! filesystem, or misreport whether shutdown completed.
//!
//! Inbound names: `MOUNT_HELP`, `invoked_as_mount_gran`, `parse_mount`,
//! `parse_umount`, `parse_mount_gran`, `parse_construction_workspace`,
//! `cmd_mount`, `cmd_umount`, `MOUNT_ATTACHED_VALUE_REFUSED`,
//! `MOUNT_BY_NAME_REFUSED`,
//! `PREFETCH_OPT_OUT_READ_ONLY`, `PREFETCH_OPT_OUT_TAKES_NO_VALUE`,
//! `writable_flag_given`, `writable_argument_rule`,
//! `unlisted_option_lacks_value`, and the inferred `MountArgs` return type.
//! The `boot` child has `HELP` and `invoke` for `gran prepare-mount`.
//! Dispatch tests also read `MountOutcome` and `mount_exit_code`. On feature
//! builds they also read `MountRefusal` and `mount_attempt_with_credentials`.
//! The refusal payload also exposes the `MountPreflightError` type.
//!
//! Reach into the residue: `ProcessCredentials`, `process_credentials`,
//! `set_id_refusal`, `NoPinsRemedy`, `pins_from`, `cache_origin`,
//! `WireSnapshotArgs`, `wire_snapshot_args`, `write_wire_snapshot_if_requested`,
//! `parse_cat_seq` and `WallClock`. Direct
//! credential field reads are `euid` and `egid`; the pin parser selects
//! `NoPinsRemedy::MountHasNoSecondRoute`.
//! In the crate root, `cmd_mount_gran` forwards to `cmd_mount_gran_with_support`.
//! That dispatch writes the `mount.gran` usage diagnostic on parse failure.
// @file-disposition-lines: 6630
// @file-disposition: SPLIT — The kernel's mount table is a second subject and lives in attach/mount_table.rs, whose one production reach back into this file is MountPreflightError. WHAT REMAINS THE SUBJECT HERE is the attachment LIFECYCLE — parsing, preflight, attachment, shutdown and detachment, whose ORDERING decides whether an attachment is stranded, an unrelated filesystem is detached, or shutdown is misreported. The mount_table child holds the OBSERVATION and this file holds the POLICY: TargetRows reports what the kernel's rows say, and umount_preflight_verdict and umount_postcheck_verdict decide what that permits, deliberately disagreeing about AllGran. The stop_signals child owns SIGHUP, SIGINT and SIGTERM from the start of the command, says which coordinator gets them, and lets a SIGINT or SIGTERM end a wait for a mount helper that hangs. The control child owns endpoint custody, the saved record of every mount, authenticated wire exchange and bounded result delivery. The dead_mount child owns the evidence on which gran umount removes a mount by name whose serving process has ended. The boot child owns the directories of a mount that a service starts from its card, and the command that makes them. The status child owns what gran status can find out about the mounts of this machine without touching a mountpoint. The startup child owns the decision to retry a card-backed read-only open, the pauses and the outage notices. This file owns control startup, coordinator ordering, outcome classification and command policy. The evidence functions live in the children and their callers, which fix the ordering, stay in this file. check-file-dispositions.sh reads this directive at EVERY size, and the line-count assertion above is the half it can check; the subject sentences here are maintained by hand, because whether they are true is not a machine question.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
#[cfg(any(test, all(target_os = "linux", feature = "conformance-breakage")))]
use std::io::Write;
#[cfg(any(test, target_os = "linux"))]
use std::mem::ManuallyDrop;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use granary_client::WireByteHandle;
use granary_client::writer_settings::{self, CONSTRUCTION_WORKSPACE_MIB, SizeLimitError};
use granary_client::{
    AmbientNetwork, Cache, HttpStore, MIN_OVERLAY_CAP_BYTES, MountError, MountOpenOptions,
    MountOptions, MountSession,
};
use granary_core::clock::Clock;
use granary_core::hash::GrainId;
use granary_core::root::VolumeName;
use granary_core::support::{BundleCache, BundleConfiguration, BundleRefusal};
#[cfg(any(test, target_os = "linux"))]
use granary_core::support_trigger::SourceLayout;
#[cfg(target_os = "linux")]
use granary_core::support_trigger::{MountState as SupportMountState, RootRole, SourceRoot};
use granary_fuse::UnmountAction;
use granary_net::config::{ENV_TLS_PINS, SIGNING_KEY_LEN, parse_signing_key, render_tls_pin};
use granary_net::pin::SpkiPin;
use granary_vfs::{Snapshot, SnapshotError};

use crate::admission::{ProcessCredentials, process_credentials, set_id_refusal};
use crate::cache_size::{CACHE_SIZE_REQUIRES_DIR, CacheSize};
use crate::terminal::shell_word;
#[cfg(target_os = "linux")]
use crate::write_wire_snapshot_if_requested;
use crate::{
    NoPinsRemedy, WallClock, WireSnapshotArgs, cache_origin, parse_cat_seq, pins_from,
    wire_snapshot_args,
};

pub(crate) mod boot;
#[cfg(any(test, target_os = "linux"))]
mod control;
#[cfg(target_os = "linux")]
mod dead_mount;
mod metrics_export;
mod mount_table;
mod startup;
pub(crate) mod status;
#[cfg(target_os = "linux")]
pub(crate) mod stop_signals;
#[cfg(target_os = "linux")]
use mount_table::still_mounted_via_findmnt;
use mount_table::{TargetRows, refuse_if_already_mounted};

#[cfg(any(test, target_os = "linux"))]
fn support_mount_matches(
    mount: granary_core::support_trigger::MountState,
    observed: &[mount_table::ControlMount],
    admitted: u32,
) -> bool {
    match (mount, observed) {
        (granary_core::support_trigger::MountState::Mounted { key, .. }, [observed]) => {
            observed.owner == admitted && observed.key == key
        }
        (granary_core::support_trigger::MountState::Absent, []) => true,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn request_support_bundle(
    target: &Path,
    admitted: u32,
) -> Result<
    (PathBuf, SourceLayout, granary_core::support::BundleArchive),
    control::SupportRequestFailure,
> {
    request_support_bundle_with(
        target,
        admitted,
        |resolved| {
            let namespace = mount_table::mount_namespace()
                .map_err(|_| control::SupportRequestFailure::Unavailable)?;
            control::request_live(resolved, namespace, admitted)
        },
        mount_table::control_mounts,
    )
}

#[cfg(any(test, target_os = "linux"))]
fn request_support_bundle_with(
    target: &Path,
    admitted: u32,
    request: impl FnOnce(
        &Path,
    ) -> Result<
        (SourceLayout, granary_core::support::BundleArchive),
        control::SupportRequestFailure,
    >,
    observe: impl FnOnce(&Path) -> std::io::Result<Vec<mount_table::ControlMount>>,
) -> Result<
    (PathBuf, SourceLayout, granary_core::support::BundleArchive),
    control::SupportRequestFailure,
> {
    let resolved = resolve_for_verification(target)
        .map_err(|_| control::SupportRequestFailure::Unavailable)?;
    let (layout, archive) = request(&resolved)?;
    let observed = observe(&resolved).map_err(|_| control::SupportRequestFailure::Unavailable)?;
    if !support_mount_matches(layout.mount, &observed, admitted) {
        return Err(control::SupportRequestFailure::Malformed);
    }
    Ok((resolved, layout, archive))
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) use control::SupportRequestFailure;

#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use tests::mount_answer;
#[cfg(test)]
pub(crate) use tests::{MountScratchDir, mount_argv};

/// Mount admission, operator controls, and exit codes.
pub(crate) const MOUNT_HELP: &str = "gran mount <organization>/<volume> [mountpoint] \
     [--cache-dir <path>] [--cache-size <size>] [--allow-other] [--seq N] [--wait-for-server]\n\
     \x20        Read-only mount by name. Install a card from a trusted source at\n\
     \x20        /etc/granary/volumes/<organization>/<volume>.card. Cards are unsigned.\n\
     \x20        Non-root users also use granary/volumes and granary/writers under\n\
     \x20        absolute XDG_CONFIG_HOME, or HOME/.config. A card or writer settings\n\
     \x20        file for the same name in both locations is refused.\n\
     \x20        Use a domain your organization controls, with at least two lowercase DNS\n\
     \x20        labels, no final dot, and a last label starting with a letter. Labels\n\
     \x20        have 1–63 letters, digits or hyphens and start and end with a letter\n\
     \x20        or digit. Use xn-- spelling for international names. The domain may\n\
     \x20        use up to 253 bytes. The pair may use up to 226 bytes after systemd\n\
     \x20        escaping, where / counts as one byte and each hyphen as four.\n\
     \x20        Keep each publisher key in one organization. To mount by name, you must\n\
     \x20        be able to list each volumes and writers directory that exists. You must\n\
     \x20        also be able to search (enter) the selected organization's directories\n\
     \x20        and read its card and any writer settings file.\n\
     \x20        Unreadable files and directories of other organizations give a warning\n\
     \x20        and do not stop a mount by name.\n\
     \x20        Root defaults to /gran/<organization>/<volume> and /var/cache/granary/<organization>/<volume>.\n\
     \x20        On Linux, /gran must exist for the default mountpoint. When root omits\n\
     \x20        the mountpoint for a manual read-only mount by name, GranaryFS creates\n\
     \x20        missing directories below /gran before contacting the server. They stay after\n\
     \x20        an error or unmount. An explicit mountpoint must already exist.\n\
     \x20        Other users name a mountpoint and default to granary/<organization>/<volume>\n\
     \x20        under absolute XDG_CACHE_HOME, or under HOME/.cache. Use findmnt to\n\
     \x20        distinguish mounts by path and user_id= in OPTIONS.\n\
     \x20        After a crash, gran umount removes the mount if its process has ended, the\n\
     \x20        record that gran mount saved belongs to it, and nothing uses it. If it\n\
     \x20        refuses, an administrator checks that the process has ended, confirms the\n\
     \x20        mount with\n\
     \x20        findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint /gran/example.com/tools\n\
     \x20        and removes it with umount -- /gran/example.com/tools.\n\
     \x20        A read-only mount keeps its startup publication. --seq N selects N and\n\
     \x20        skips comparison with the saved minimum. Use N from a trusted release record\n\
     \x20        to serve the same publication on several machines. If the address, pins or\n\
     \x20        key change, use a new cache with --seq N from that record on the first start.\n\
     \x20        A new or emptied cache has no saved minimum.\n\
     \x20        --wait-for-server keeps trying through temporary server outages before mounting.\n\
     \x20        Pauses are at most 300 seconds, in addition to request time.\n\
     gran mount --systemd-instance [--cache-size <size>] [--allow-other] [--seq N] [--wait-for-server] [--] <instance>\n\
     \x20        The same mount, as the service gran-boot@ starts it. The instance is what\n\
     \x20        systemd-escape prints for <organization>/<volume>. The directories in\n\
     \x20        /gran and /var/cache/granary must be there. gran prepare-mount makes them.\n\
     gran mount <volume> <mountpoint> --endpoint <url> --pin \
     sha256/... \
     (--root-key ed25519:<64 hex> | --manifest-root <algo>:<hex> | --trust-server) \
     --cache-dir <path> [--cache-size <size>] [--foreground] \
     [--seq N] [--uid N] [--gid N] [--allow-other] [--support-bundle] \
     [--reset-floor] [--force] [--no-manifest-prefetch]\n\
     \x20        Read-only mounts prefetch manifest nodes at startup by default.\n\
     \x20        --wait-for-server skips manifest prefetch.\n\
     \x20        For other read-only mounts, use these temporary opt-outs (#246):\n\
     \x20        --no-manifest-prefetch, mount.gran -o foreground,no_manifest_prefetch,\n\
     \x20        or GRANARY_NO_MANIFEST_PREFETCH=1.\n\
     \x20        The opt-out expires when the warm-cache issue (#247) closes or at the first tagged release, whichever comes first.\n\
     \x20        Metrics opt-in (all four required): --metrics-listen <127.0.0.1:port|[::1]:port>\n\
     \x20        --metrics-token-file <private-file> --metrics-tls-cert <file> --metrics-tls-key <private-file>.\n\
     \x20        Writable opt-in: --writable [--commit-on-sync] [--view strict] [--contention-rate <rate>] [--construction-workspace-mib N] [--overlay-cap-bytes N] [--shutdown-bound <seconds>] --key-seed <existing-private-file> --store-dir <path>\n\
     \x20        --client-cert <file> --client-key <private-file> --credential-context <context> [--acknowledge-missing-commit <publication-id>].\n\
     \x20        --acknowledge-missing-commit <publication-id> keeps only the remaining journal work.\n\
     \x20        Requires --root-key, Owner ACL, discovered base (no --seq), ready durable intent.\n\
     \x20        --commit-on-sync: fsync, fdatasync, fsyncdir and O_SYNC/O_DSYNC writes return only\n\
     \x20        once their own publication has landed; without it they return once registered.\n\
     \x20        --view strict: a file or directory open, a lookup of a missing name and a rewound\n\
     \x20        listing fail with ETIMEDOUT rather than being served while the authority's head cannot be confirmed.\n\
     \x20        RW attachment serves writes into the local overlay; a sync registers or publishes them.\n\
     \x20        --shutdown-bound <seconds> (1 to 3600, default 30): on SIGTERM, SIGINT, SIGHUP or the owner's gran\n\
     \x20        umount, the mount tries to sync, commit and release within this budget, then unmounts. A further SIGTERM or SIGINT\n\
     \x20        requests an early stop. Local I/O can delay exit.\n\
     \x20        With a plain volume, exactly one of --root-key, --manifest-root or --trust-server is \
     REQUIRED:\n\
     \x20        a mount is long-lived and ambient — many programs traverse it, \
     unaware\n\
     \x20        where the bytes came from — so it must not pick a trust posture \
     silently.\n\
     \x20        --root-key trusts one public key. The last occurrence wins.\n\
     \x20        --cache-dir <path> is REQUIRED with a plain volume. The mount's whole\n\
     \x20        read path serves through it for the life of the session.\n\
     \x20        --cache-size limits indexed objects (default 10GiB). Give whole bytes,\n\
     \x20        MiB or GiB, for example 20GiB. In mount.gran use -o cache_size=20GiB.\n\
     \x20        gran mount runs in the foreground by default. --foreground is optional.\n\
     \x20        mount.gran requires -o foreground. mount -t gran blocks until unmount,\n\
     \x20        including when it reads an fstab entry.\n\
     \x20        --reset-floor is DISCOURAGED. It clears the mount-private \
     freshness\n\
     \x20        floor at anchors/<volume>.mount and nothing else. Clearing it \
     while a\n\
     \x20        planted root that raised the floor is still in the store lets the \
     mount\n\
     \x20        succeed and then re-poison the floor the instant the plant is \
     removed.\n\
     \x20        Delete the plant FIRST; pass this flag second, never the other \
     order.\n\
     \x20        --allow-other lets every local user who can reach the mountpoint \
     read\n\
     \x20        the whole snapshot and execute entries carrying the signed exec \
     bit,\n\
     \x20        under their own credentials — root included. It is refused unless \
     the\n\
     \x20        mount uses a publisher key from a card or --root-key: a mount readable by every local user \
     is a\n\
     \x20        machine-wide entry point, and delegating content authority for a \
     whole\n\
     \x20        machine is a decision only a publisher signature can \
     carry.\n\
     \x20        After a manual, owner-only, read-only mount by name at the default mountpoint, \
     root sees a reminder to add --allow-other after unmounting. GranaryFS shows files as readable \
     for everybody who may use the mount, whatever modes they had when published.\n\
     \x20        Use an empty directory as the mountpoint. --force skips only \
     the\n\
     \x20        empty-directory check. Even with --force, gran mount refuses \
     a\n\
     \x20        non-directory or a path that is already mounted. It checks \
     the\n\
     \x20        mountpoint before opening /dev/fuse.\n\
     \x20        Even with --force, gran mount refuses a cache or writable store\n\
     \x20        that is the mountpoint, is inside it or contains it. This includes the default cache.\n\
     \x20        Exit codes: 0 clean / 1 runtime failure / 2 usage error (this \
     text) /\n\
     \x20        3 unmounted, but the cache could not be closed cleanly /\n\
     \x20        4 shutdown stopped, everything kept / 5 fenced.";

// ============================================================
// `gran mount`'s parsing, argv[0] dispatch, the mountpoint
// pre-flight, the option-set call site, and the exit-code mapping
// — everything testable without a kernel. Nothing in THIS section
// constructs a `fuser::Session`, calls `MountSession::open`, or
// wires "mount"/"umount" into `main`'s dispatch; the daemon, the
// shutdown coordinator and `gran umount`'s own implementation are
// a separate section further down, and that is where the wiring
// lives.
// ============================================================

/// Parsed volume selection. A configured volume cannot carry explicit connection options.
#[derive(Debug)]
enum MountTarget {
    Explicit(MountConnection),
    Configured {
        name: OsString,
        mountpoint: Option<PathBuf>,
        /// Use the directories that `gran prepare-mount` checks, and no others.
        at_boot: bool,
    },
}

impl MountTarget {
    /// Whether this is a manual mount by configured name with an omitted mountpoint.
    #[cfg(any(test, target_os = "linux"))]
    fn uses_default_mountpoint(&self) -> bool {
        matches!(
            self,
            Self::Configured {
                mountpoint: None,
                at_boot: false,
                ..
            }
        )
    }

    /// The name of the volume for a mount at boot.
    fn at_boot(&self) -> Option<&str> {
        match self {
            Self::Configured {
                name,
                at_boot: true,
                ..
            } => name.to_str(),
            Self::Configured { .. } | Self::Explicit(_) => None,
        }
    }
}

/// The connection and mountpoint used by the serving process.
#[derive(Debug)]
struct MountConnection {
    volume: VolumeName,
    mountpoint: PathBuf,
    endpoint: String,
    tls_pins: Vec<SpkiPin>,
    root_key: Option<[u8; SIGNING_KEY_LEN]>,
    manifest_root: Option<GrainId>,
    trust_server: bool,
    writable: bool,
    /// The file of the card that supplied the connection.
    card: Option<PathBuf>,
}

/// Parsed mount options shared by the two volume forms.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool corresponds to an independent valueless flag accepted by parse_mount"
)]
pub(crate) struct MountArgs {
    pub(crate) logging: crate::logging::Flags,
    target: MountTarget,
    cache_dir: Option<PathBuf>,
    cache_size: CacheSize,
    seq: Option<u64>,
    uid: Option<u32>,
    gid: Option<u32>,
    allow_other: bool,
    reset_floor: bool,
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "the support producer starts only inside the Linux daemon; parsing remains portable"
        )
    )]
    support_bundle: bool,
    support_context: Option<SupportContext>,
    /// The pre-flight refuses a non-empty mount point unless `--force`
    /// is given (see `mount_preflight`). Valueless.
    force: bool,
    /// Temporary read-only opt-out (`#246`).
    no_manifest_prefetch: bool,
    wait_for_server: bool,
    /// Whether the mount helper received bare `rw` and should report its read-only mode.
    pub(super) mount_gran_rw: bool,
    /// Whether the helper omitted its required bare `foreground` option.
    mount_gran_missing_foreground: bool,
    /// Each sync answers on its own publication rather than on its
    /// durable registration. Valueless, and only with `--writable`.
    commit_on_sync: bool,
    /// The writable shutdown's bound, in seconds: `--shutdown-bound`, or
    /// [`DEFAULT_SHUTDOWN_BOUND_SECS`].
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "read in production only where the writable daemon starts its engine, \
                      which is target_os = \"linux\"-gated; parsed on every platform so \
                      parse_mount needs no cfg split"
        )
    )]
    shutdown_bound: u32,
    key_seed: Option<PathBuf>,
    store_dir: Option<PathBuf>,
    acknowledge_missing_commit: Option<[u8; 16]>,
    contention_threshold: granary_client::ContentionThreshold,
    construction_workspace_bytes: u64,
    overlay_cap_bytes: u64,
    view: granary_client::ViewMode,
    credential: crate::publish_config::PublishConfiguration,
    /// `Some` iff `--breakage <name>` parsed. `parse_mount`
    /// itself does NOT refuse on `None` —
    /// `mount_attempt_with_credentials` does, as its first check, on
    /// every platform this crate compiles for, which is
    /// what keeps this field genuinely read everywhere the feature is
    /// on and makes no dead-code exemption necessary here.
    #[cfg(feature = "conformance-breakage")]
    breakage: Option<granary_fuse::Breakage>,
    /// The wire-byte snapshot trio, or `None` in ordinary use. Read
    /// in production only inside `run_fuse_daemon`, itself
    /// `target_os = "linux"` gated (the daemon body — see that
    /// function's own doc) — parsed and carried on every platform so
    /// `parse_mount` needs no platform split of its own, and read
    /// directly by this module's own `parse_mount` tests on every
    /// platform too, but otherwise genuinely unread on a non-Linux,
    /// non-test build, where `mount_attempt_with_credentials` never
    /// reaches the daemon at all.
    wire: Option<WireSnapshotArgs>,
    metrics: metrics_export::Options,
    // Explicit mount flags used to render command suggestions. Safety
    // overrides and the selected sequence are tracked separately.
    // The endpoint and positionals come from their effective parsed values.
    retry_flags: Vec<(String, Option<OsString>)>,
}

fn attached_mount_flag(arg: &OsStr) -> Option<&str> {
    crate::command::split_attached_long_option(arg)
        .map(|(flag, _)| flag)
        .or_else(|| arg.as_encoded_bytes().starts_with(b"--=").then_some("--"))
}

#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field records whether an independent mount switch is present"
)]
struct MountSwitches {
    writable: bool,
    commit_on_sync: bool,
    trust_server: bool,
    allow_other: bool,
    reset_floor: bool,
    support_bundle: bool,
    force: bool,
    no_manifest_prefetch: bool,
    wait_for_server: bool,
    systemd_instance: bool,
}

impl MountSwitches {
    /// Consumes a valueless mount flag, recording it if startup needs it.
    fn consume(&mut self, flag: &str) -> bool {
        let toggle = match flag {
            "--writable" => &mut self.writable,
            "--commit-on-sync" => &mut self.commit_on_sync,
            "--trust-server" => &mut self.trust_server,
            "--allow-other" => &mut self.allow_other,
            "--foreground" => return true,
            "--reset-floor" => &mut self.reset_floor,
            "--support-bundle" => &mut self.support_bundle,
            "--force" => &mut self.force,
            "--no-manifest-prefetch" => &mut self.no_manifest_prefetch,
            "--wait-for-server" => &mut self.wait_for_server,
            boot::SYSTEMD_INSTANCE => &mut self.systemd_instance,
            _ => return false,
        };
        *toggle = true;
        true
    }
}

pub(crate) fn writable_flag_given(args: &[OsString]) -> bool {
    let mut switches = MountSwitches::default();
    let mut value = false;
    for arg in args {
        if value {
            value = false;
            continue;
        }
        if attached_mount_flag(arg).is_some() {
            continue;
        }
        let flag = arg.to_str().unwrap_or_default();
        if flag == "--" {
            break;
        }
        value = flag.starts_with("--") && !switches.consume(flag);
        if switches.writable {
            return true;
        }
    }
    false
}

fn parse_mount_u32_flag(flag: &str, value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .map_err(|_| format!("{flag}: {value:?} is not a u32"))
}

/// Parse the workspace limit with the command line's diagnostic wording.
pub(crate) fn parse_construction_workspace(value: &str) -> Result<u64, String> {
    writer_settings::parse_construction_workspace(value).map_err(|error| match error {
        SizeLimitError::Number => format!("--construction-workspace-mib: {value:?} is not a u32"),
        SizeLimitError::Range => format!(
            "--construction-workspace-mib must be between {} and {} MiB",
            CONSTRUCTION_WORKSPACE_MIB.start(),
            CONSTRUCTION_WORKSPACE_MIB.end()
        ),
    })
}

/// Says that a construction workspace of `bytes` was too small, and gives the
/// size in MiB to try next: twice as much, up to the largest accepted one.
/// `None` when `bytes` is already that size. How much the work needs is not
/// known, because it stops at the limit.
pub(crate) fn construction_workspace_diagnostic(bytes: u64) -> (String, Option<u64>) {
    let mib = bytes / 1_048_576;
    let largest = u64::from(*CONSTRUCTION_WORKSPACE_MIB.end());
    let next = (mib < largest).then(|| mib.saturating_mul(2).min(largest));
    let mut sentence = format!(
        "The work on this volume needs more than the {mib} MiB of --construction-workspace-mib. Unpublished \
         work stays in the store."
    );
    if next.is_none() {
        sentence.push_str(" This is the largest value.");
    }
    (sentence, next)
}

/// Gives the workspace retry size when a command input cannot be shown safely.
pub(crate) fn construction_workspace_input_remedy(command: &str, input: &str, mib: u64) -> String {
    let remedy = crate::terminal::command_input_remedy(command, input);
    format!("Try {mib} MiB with --construction-workspace-mib. {remedy}")
}

/// The overlay cap in bytes (128 MiB) of a writable mount or a recovery when
/// `--overlay-cap-bytes` is not given.
pub(crate) const DEFAULT_OVERLAY_CAP_BYTES: u64 = 134_217_728;

/// Parse the overlay limit with the command line's diagnostic wording.
pub(crate) fn parse_overlay_cap(value: &str) -> Result<u64, String> {
    writer_settings::parse_overlay_cap(value).map_err(|error| match error {
        SizeLimitError::Number => format!("--overlay-cap-bytes: {value:?} is not a decimal u64"),
        SizeLimitError::Range => {
            format!("--overlay-cap-bytes must be at least {MIN_OVERLAY_CAP_BYTES} bytes")
        }
    })
}

/// A writable shutdown's bound when `--shutdown-bound` is not given: inside
/// systemd's default 90-second stop timeout with the cache close after it.
const DEFAULT_SHUTDOWN_BOUND_SECS: u32 = 30;

/// The bounds `--shutdown-bound` accepts, in seconds.
const SHUTDOWN_BOUND_SECS: std::ops::RangeInclusive<u32> = 1..=3600;

/// Whether a [`parse_mount`] refusal says that an option `gran mount` does not
/// list needs a value. That text repeats what the user typed.
pub(crate) fn unlisted_option_lacks_value(error: &str) -> bool {
    error
        .strip_suffix(" needs a value")
        .is_some_and(|option| !crate::command::mount_has_option(option))
}

/// States the rule behind a [`parse_mount`] refusal without repeating the
/// operand, which can be a secret given to the wrong option.
///
/// Every returned text is fixed vocabulary and bounds. A refusal that starts
/// with an option without a rule here gets a general sentence. `None` means
/// that it starts with no option and is neither a volume name refusal nor
/// that of an unknown flag.
pub(crate) fn writable_argument_rule(error: &str) -> Option<String> {
    const UNKNOWN_OR_WRONG: &str = "an option is unknown, or its value is missing or wrong";
    /// How each `VolumeNameError` text starts.
    const VOLUME_NAME_REFUSALS: [&str; 5] = [
        "empty volume name",
        "volume name is ",
        "volume name byte ",
        "volume name starts with ",
        "volume name ends with ",
    ];
    if VOLUME_NAME_REFUSALS
        .iter()
        .any(|start| error.starts_with(start))
    {
        return Some(format!(
            "the volume name must be 1 to {} lowercase letters, digits or '-', and must not \
             start or end with '-'",
            granary_core::root::VOLUME_NAME_MAX
        ));
    }
    if error.starts_with("unknown flag ") {
        return Some("an option is unknown".to_owned());
    }
    if unlisted_option_lacks_value(error) {
        return Some(UNKNOWN_OR_WRONG.to_owned());
    }
    let subject = error.split([':', ' ', '/']).next()?;
    let rule = match subject {
        "--pin" => {
            "--pin must be sha256/ followed by the 44 base64 characters of the server's key digest"
        }
        "--root-key" => "--root-key must be ed25519: followed by 64 lowercase hex digits",
        "--manifest-root" => {
            "--manifest-root must be a hash algorithm name, a colon and 64 lowercase hex digits"
        }
        "--contention-rate" => "--contention-rate must be a number greater than 0 and at most 1",
        "--construction-workspace-mib" => {
            return Some(format!(
                "--construction-workspace-mib must be a whole number from {} to {}",
                CONSTRUCTION_WORKSPACE_MIB.start(),
                CONSTRUCTION_WORKSPACE_MIB.end()
            ));
        }
        "--overlay-cap-bytes" => {
            return Some(format!(
                "--overlay-cap-bytes must be a whole number of bytes, at least {MIN_OVERLAY_CAP_BYTES}"
            ));
        }
        "--view" => "--view accepts only the value strict",
        "--cache-size" => error,
        // This refusal is the rule itself, a fixed text.
        "--credential-context" if error.starts_with("--credential-context must contain ") => error,
        "--shutdown-bound" => {
            return Some(format!(
                "--shutdown-bound must be a whole number of seconds from {} to {}",
                SHUTDOWN_BOUND_SECS.start(),
                SHUTDOWN_BOUND_SECS.end()
            ));
        }
        "--uid" | "--gid" => {
            return Some(format!(
                "{subject} must be a whole number from 0 to {}",
                u32::MAX
            ));
        }
        "--wire-snapshot" | "--wire-run-id" | "--wire-role" => {
            "--wire-snapshot, --wire-run-id and --wire-role must be given together and not be \
             empty, and --wire-role must be a known role"
        }
        option if option.starts_with("--") => UNKNOWN_OR_WRONG,
        _ => return None,
    };
    Some(rule.to_owned())
}

/// The exact stderr line an armed binary prints. Every
/// breakage round greps FOR this string with `<name>` the same token
/// [`granary_fuse::Breakage::parse`] accepts; the baseline round greps
/// for its ABSENCE. A pure function so the byte string is pinned by a
/// unit test rather than only ever read inside the `target_os =
/// "linux"` daemon body nothing on this machine can drive.
#[cfg(any(test, feature = "conformance-breakage"))]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own test calls it directly, so the byte string is pinned with no \
                  daemon or kernel mount anywhere near it"
    )
)]
fn breakage_banner(name: &str) -> String {
    format!("BREAKAGE ACTIVE: {name}")
}

/// Emit the executable banner contract through the caller's protected writer.
/// Its reserved admission is independent of the tracing filter.
#[cfg(any(test, all(target_os = "linux", feature = "conformance-breakage")))]
fn emit_breakage_banner(name: &str, log: &mut dyn Write) {
    let _ = writeln!(log, "{}", breakage_banner(name));
}

/// Opens the refusal of an option that a mount by name cannot take.
pub(crate) const MOUNT_BY_NAME_REFUSED: &str =
    "a mount by name takes its connection from the card and is read-only";
pub(crate) const PREFETCH_OPT_OUT_READ_ONLY: &str =
    "--no-manifest-prefetch is only for read-only mounts";
pub(crate) const PREFETCH_OPT_OUT_TAKES_NO_VALUE: &str = "--no-manifest-prefetch takes no value";
pub(crate) const MOUNT_ATTACHED_VALUE_REFUSED: &str = "mount flags do not accept attached values";

pub(super) const WAIT_FOR_SERVER_CARD_ONLY: &str =
    "--wait-for-server is only for read-only card mounts";

/// Parse `gran mount`'s operands.
///
/// Valueless flags are handled before the value-taking branch so they
/// cannot consume the next argument. The [`writable_flag_given`] pre-scan
/// uses the same switches and skips no operand after an attached
/// value, so it can classify a refusal before the parser rejects the token.
///
/// Read-only `--seq` uses [`parse_cat_seq`], which refuses both reserved
/// sequences by name. Writable `--seq` parses a `u64` and leaves reserved
/// selector refusal to writable admission.
#[expect(
    clippy::too_many_lines,
    reason = "one flag-by-flag parse table (endpoint, pin, three trust-mode flags, cache-dir, \
              seq, uid, gid, other valueless flags, positionals) plus its cross-flag \
              refusals is one linear surface, on `crate::parse_publish_checked`'s own \
              too_many_lines precedent — splitting the table across helpers hides which \
              flags are mutually exclusive, the property the refusals check"
)]
pub(crate) fn parse_mount(args: &[OsString]) -> Result<MountArgs, String> {
    let mut positional: Vec<&OsString> = Vec::new();
    let mut endpoint: Option<String> = None;
    let mut pins: Vec<SpkiPin> = Vec::new();
    let mut root_key: Option<[u8; SIGNING_KEY_LEN]> = None;
    let mut manifest_root: Option<GrainId> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut cache_size = None;
    let mut seq: Option<u64> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut switches = MountSwitches {
        writable: writable_flag_given(args),
        ..MountSwitches::default()
    };
    let mut shutdown_bound = None;
    let mut key_seed = None;
    let mut store_dir = None;
    let mut contention_threshold = None;
    let mut construction_workspace_bytes = None;
    let mut overlay_cap_bytes = None;
    let mut acknowledge_missing_commit = None;
    let mut view = None;
    let mut credential = crate::publish_config::PublishConfiguration::default();
    #[cfg(feature = "conformance-breakage")]
    let mut breakage: Option<granary_fuse::Breakage> = None;
    let mut wire_snapshot: Option<PathBuf> = None;
    let mut wire_run_id: Option<String> = None;
    let mut wire_role: Option<String> = None;
    let mut metrics = metrics_export::Options::default();
    let mut retry_flags = Vec::new();
    let mut explicit_only = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        // Native mountpoints can contain `=` in a non-UTF-8 operand. Only
        // UTF-8 operands enter the flag parser.
        let text = arg.to_str().unwrap_or_default();
        if text == "--" {
            positional.extend(it);
            break;
        }
        if matches!(
            text,
            "--endpoint"
                | "--pin"
                | "--root-key"
                | "--manifest-root"
                | "--trust-server"
                | "--writable"
                | "--commit-on-sync"
                | "--shutdown-bound"
                | "--key-seed"
                | "--store-dir"
                | "--acknowledge-missing-commit"
                | "--contention-rate"
                | "--construction-workspace-mib"
                | "--overlay-cap-bytes"
                | "--view"
                | "--client-cert"
                | "--client-key"
                | "--credential-context"
        ) {
            explicit_only.get_or_insert(text);
        }
        let keep_retry_flag = text.starts_with("--")
            && !matches!(
                text,
                "--endpoint"
                    | "--reset-floor"
                    | "--force"
                    | "--wait-for-server"
                    | boot::SYSTEMD_INSTANCE
                    | "--acknowledge-missing-commit"
            )
            && text != "--seq";
        // A valueless flag never consumes the next operand.
        if switches.consume(text) {
            if keep_retry_flag {
                retry_flags.push((text.to_owned(), None));
            }
            continue;
        }
        if text.starts_with("--") {
            if let Some(flag) = attached_mount_flag(arg) {
                let error = if flag == "--no-manifest-prefetch" {
                    PREFETCH_OPT_OUT_TAKES_NO_VALUE
                } else if flag == "--wait-for-server" {
                    "--wait-for-server takes no value"
                } else if flag == "--cache-size" {
                    "--cache-size takes its value as a separate argument"
                } else {
                    MOUNT_ATTACHED_VALUE_REFUSED
                };
                return Err(error.to_owned());
            }
            let value = it
                .next()
                .ok_or_else(|| format!("{text} needs a value"))?
                .clone();
            let as_string = || {
                value
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{text}: value is not valid UTF-8"))
            };
            if text == "--pin" {
                let named = pins_from("--pin", &as_string()?, NoPinsRemedy::MountHasNoSecondRoute)?;
                // The parsed spelling: a retry can print it whatever was typed.
                retry_flags.extend(
                    named
                        .iter()
                        .map(|pin| (text.to_owned(), Some(render_tls_pin(pin).into()))),
                );
                pins.extend(named);
                continue;
            }
            if keep_retry_flag {
                retry_flags.retain(|(flag, _)| flag != text);
                retry_flags.push((text.to_owned(), Some(value.clone())));
            }
            match text {
                "--endpoint" => endpoint = Some(as_string()?),
                "--root-key" => {
                    root_key = Some(
                        parse_signing_key(&as_string()?).map_err(|e| format!("--root-key: {e}"))?,
                    );
                }
                "--manifest-root" => {
                    manifest_root = Some(
                        as_string()?
                            .parse::<GrainId>()
                            .map_err(|e| format!("--manifest-root: {e}"))?,
                    );
                }
                "--key-seed" => key_seed = Some(PathBuf::from(value)),
                "--store-dir" => store_dir = Some(PathBuf::from(value)),
                "--acknowledge-missing-commit" => {
                    acknowledge_missing_commit = Some(
                        crate::publication::parse_id(&as_string()?)
                            .map_err(|error| format!("{text}: {error}"))?,
                    );
                }
                "--contention-rate" => {
                    contention_threshold = Some(
                        granary_client::ContentionThreshold::parse(&as_string()?)
                            .map_err(|error| error.to_string())?,
                    );
                }
                "--construction-workspace-mib" => {
                    construction_workspace_bytes =
                        Some(parse_construction_workspace(&as_string()?)?);
                }
                "--overlay-cap-bytes" => {
                    overlay_cap_bytes = Some(parse_overlay_cap(&as_string()?)?);
                }
                "--view" => {
                    let value = as_string()?;
                    if value != "strict" {
                        return Err(format!("--view: {value:?} is not \"strict\""));
                    }
                    view = Some(granary_client::ViewMode::Strict);
                }
                "--client-cert" | "--client-key" | "--credential-context" => {
                    credential.option(text, Some(&value))?;
                }
                "--metrics-listen"
                | "--metrics-token-file"
                | "--metrics-tls-cert"
                | "--metrics-tls-key" => {
                    metrics.option(text, value)?;
                }
                "--cache-dir" => cache_dir = Some(PathBuf::from(value)),
                "--cache-size" => cache_size = Some(CacheSize::parse(&value)?),
                "--seq" => {
                    let value = as_string()?;
                    seq = Some(if switches.writable {
                        value
                            .parse::<u64>()
                            .map_err(|_| "--seq needs an unsigned integer".to_owned())?
                    } else {
                        parse_cat_seq(&value)?
                    });
                }
                "--shutdown-bound" => {
                    let seconds = parse_mount_u32_flag("--shutdown-bound", &as_string()?)?;
                    if !SHUTDOWN_BOUND_SECS.contains(&seconds) {
                        return Err(format!(
                            "--shutdown-bound: {seconds} is not between {} and {} seconds",
                            SHUTDOWN_BOUND_SECS.start(),
                            SHUTDOWN_BOUND_SECS.end()
                        ));
                    }
                    shutdown_bound = Some(seconds);
                }
                "--uid" => uid = Some(parse_mount_u32_flag("--uid", &as_string()?)?),
                "--gid" => gid = Some(parse_mount_u32_flag("--gid", &as_string()?)?),
                // The wire-byte snapshot trio's flags — see
                // `wire_snapshot_args` for the all-or-nothing check.
                "--wire-snapshot" => wire_snapshot = Some(PathBuf::from(value)),
                "--wire-run-id" => wire_run_id = Some(as_string()?),
                "--wire-role" => wire_role = Some(as_string()?),
                // `--breakage` TAKES a value, so it belongs here — not
                // in the valueless block above (this function's own
                // doc's TRAP). The name->variant parse itself lives
                // in granary-fuse
                // so it stays unit-testable with no `target_os =
                // "linux"` daemon anywhere near it.
                #[cfg(feature = "conformance-breakage")]
                "--breakage" => {
                    let name = as_string()?;
                    breakage = Some(granary_fuse::Breakage::parse(&name).ok_or_else(|| {
                        format!(
                            "--breakage: {name:?} is not a recognised variant (accepted: {})",
                            granary_fuse::Breakage::ALL
                                .iter()
                                .map(|b| b.name())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    })?);
                }
                other => return Err(format!("unknown flag {other}")),
            }
        } else {
            positional.push(arg);
        }
    }
    let MountSwitches {
        writable,
        commit_on_sync,
        trust_server,
        allow_other,
        reset_floor,
        support_bundle,
        force,
        no_manifest_prefetch,
        wait_for_server,
        systemd_instance,
    } = switches;
    if wait_for_server && writable {
        return Err(format!(
            "{WAIT_FOR_SERVER_CARD_ONLY}, so run gran help mount"
        ));
    }
    let instance = if systemd_instance {
        let [instance] = positional.as_slice() else {
            return Err(format!(
                "{} takes the instance name and no mountpoint",
                boot::SYSTEMD_INSTANCE
            ));
        };
        if cache_dir.is_some() {
            return Err(format!(
                "{} takes no --cache-dir, because gran prepare-mount makes the cache",
                boot::SYSTEMD_INSTANCE
            ));
        }
        let name =
            granary_client::ConfiguredVolume::from_systemd_instance(instance.as_encoded_bytes())
                .map_err(|error| format!("{}: {error}", boot::SYSTEMD_INSTANCE))?;
        Some(OsString::from(name.to_string()))
    } else {
        None
    };
    if let Some(name) = &instance {
        positional = vec![name];
    }
    let (target, wire) = match positional.as_slice() {
        [name] | [name, _] if name.as_encoded_bytes().contains(&b'/') => {
            if let Some(flag) = explicit_only {
                return Err(format!(
                    "{MOUNT_BY_NAME_REFUSED}: leave out {flag}, or use the plain volume name with \
                     --endpoint, --pin and --root-key"
                ));
            }
            let wire = wire_snapshot_args(wire_snapshot, wire_run_id, wire_role)?;
            (
                MountTarget::Configured {
                    name: (*name).clone(),
                    mountpoint: positional.get(1).map(|path| PathBuf::from(*path)),
                    at_boot: systemd_instance,
                },
                wire,
            )
        }
        [volume, mountpoint] => {
            if cache_size.is_some() && cache_dir.is_none() {
                return Err(CACHE_SIZE_REQUIRES_DIR.into());
            }
            let volume = volume
                .to_str()
                .ok_or_else(|| "volume name is not valid UTF-8".to_owned())?;
            let wire = wire_snapshot_args(wire_snapshot, wire_run_id, wire_role)?;
            if pins.is_empty() {
                return Err(format!(
                    "--pin sha256/... is required: gran mount reads through a GranaryFS server over \
             pinned TLS, and there is no unpinned route. {ENV_TLS_PINS} is NOT read on this \
             path — an exported value does not supply this, deliberately (see `parse_cat`, \
             the same reasoning)"
                ));
            }
            let given_count = [root_key.is_some(), manifest_root.is_some(), trust_server]
                .into_iter()
                .filter(|given| *given)
                .count();
            if writable && no_manifest_prefetch {
                return Err(PREFETCH_OPT_OUT_READ_ONLY.to_owned());
            }
            if !writable
                && (commit_on_sync
                    || shutdown_bound.is_some()
                    || key_seed.is_some()
                    || store_dir.is_some()
                    || acknowledge_missing_commit.is_some()
                    || contention_threshold.is_some()
                    || construction_workspace_bytes.is_some()
                    || overlay_cap_bytes.is_some()
                    || view.is_some()
                    || credential.certificate.is_some()
                    || credential.key.is_some()
                    || credential.context.is_some())
            {
                return Err("writable operands require --writable".to_owned());
            }
            if !writable && given_count == 0 {
                return Err(
                    "no trust mode given: exactly one of --root-key, --manifest-root or \
             --trust-server is required — a mount is long-lived and ambient, so it must not \
             pick a trust posture silently"
                        .to_owned(),
                );
            }
            if !writable && given_count > 1 {
                return Err(
                    "more than one of --root-key, --manifest-root and --trust-server was given; \
             exactly one is required"
                        .to_owned(),
                );
            }
            (
                MountTarget::Explicit(MountConnection {
                    volume: VolumeName::new(volume.to_owned()).map_err(|e| e.to_string())?,
                    mountpoint: PathBuf::from(mountpoint),
                    endpoint: endpoint.ok_or_else(|| "--endpoint is required".to_owned())?,
                    tls_pins: pins,
                    root_key,
                    manifest_root,
                    trust_server,
                    writable,
                    card: None,
                }),
                wire,
            )
        }
        _ => {
            return Err(format!(
                "expected 2 positional arguments (volume, mountpoint), got {}",
                positional.len()
            ));
        }
    };
    // A conformance-breakage build requires --breakage at the start of
    // mount_attempt, where both mount entry points enforce the same rule.
    metrics.check()?;
    if wait_for_server {
        if matches!(target, MountTarget::Explicit(_)) {
            return Err(format!(
                "{WAIT_FOR_SERVER_CARD_ONLY}, so run gran help mount"
            ));
        }
        retry_flags.push(("--wait-for-server".to_owned(), None));
    }
    Ok(MountArgs {
        logging: crate::logging::Flags::default(),
        target,
        cache_dir,
        cache_size: cache_size.unwrap_or_default(),
        seq,
        uid,
        gid,
        allow_other,
        reset_floor,
        support_bundle,
        support_context: None,
        force,
        no_manifest_prefetch,
        wait_for_server,
        mount_gran_rw: false,
        mount_gran_missing_foreground: false,
        commit_on_sync,
        shutdown_bound: shutdown_bound.unwrap_or(DEFAULT_SHUTDOWN_BOUND_SECS),
        key_seed,
        store_dir,
        acknowledge_missing_commit,
        contention_threshold: contention_threshold.unwrap_or_default(),
        construction_workspace_bytes: construction_workspace_bytes
            .unwrap_or(granary_client::SyncOptions::default().workspace_bytes),
        overlay_cap_bytes: overlay_cap_bytes.unwrap_or(DEFAULT_OVERLAY_CAP_BYTES),
        view: view.unwrap_or_default(),
        credential,
        #[cfg(feature = "conformance-breakage")]
        breakage,
        wire,
        metrics,
        retry_flags,
    })
}

impl MountArgs {
    /// Select presence, counts and closed settings without retaining input strings.
    fn bundle_configuration(
        &self,
        logging: &crate::logging::Settings,
    ) -> Result<BundleConfiguration, BundleRefusal> {
        let explicit = match &self.target {
            MountTarget::Explicit(connection) => Some(connection),
            MountTarget::Configured { .. } => None,
        };
        let tls_pin_count =
            u16::try_from(explicit.map_or(0, |connection| connection.tls_pins.len()))
                .map_err(|_| BundleRefusal::Unencodable)?;
        let publisher_key_count = u16::try_from(self.credential.publishers.configured_count())
            .map_err(|_| BundleRefusal::Unencodable)?;
        Ok(BundleConfiguration {
            mount_mode: if explicit.is_some_and(|connection| connection.writable) {
                2
            } else {
                1
            },
            root_key_configured: explicit.is_some_and(|connection| connection.root_key.is_some()),
            manifest_root_pinned: explicit
                .is_some_and(|connection| connection.manifest_root.is_some()),
            trust_server: explicit.is_some_and(|connection| connection.trust_server),
            tls_pin_count,
            cache_configured: self.cache_dir.is_some(),
            seq_pinned: self.seq.is_some(),
            uid_override: self.uid.is_some(),
            gid_override: self.gid.is_some(),
            allow_other: self.allow_other,
            foreground: true,
            reset_floor: self.reset_floor,
            force: self.force,
            key_seed_configured: self.key_seed.is_some(),
            store_dir_configured: self.store_dir.is_some(),
            contention_threshold_bits: self.contention_threshold.to_bits(),
            certificate_configured: self.credential.certificate.is_some(),
            key_configured: self.credential.key.is_some(),
            credential_context_configured: self.credential.context.is_some(),
            publisher_key_count,
            wire_snapshot_configured: self.wire.is_some(),
            log_format: match logging.format {
                granary_client::LogFormat::Text => 1,
                granary_client::LogFormat::Json => 2,
            },
            log_destination: if logging.file.is_some() { 2 } else { 1 },
            log_paths: match logging.paths {
                granary_client::LogPaths::Redacted => 1,
                granary_client::LogPaths::Full => 2,
            },
            log_filter_source: logging.filter_source,
        })
    }

    pub(crate) fn arm_support(
        &mut self,
        logging: &crate::logging::Settings,
        history: granary_client::BundleHistory,
    ) {
        self.support_context = Some(SupportContext {
            configuration: self.bundle_configuration(logging),
            history,
        });
    }

    /// The armed support context of a read-only mount, with the trust and
    /// cache settings of the connection it uses, also of one from a card.
    #[cfg(any(test, target_os = "linux"))]
    fn read_only_support(&self, connection: &MountConnection) -> Option<SupportContext> {
        let mut context = self.support_context.clone()?;
        context.configuration = context.configuration.and_then(|mut configuration| {
            configuration.root_key_configured = connection.root_key.is_some();
            configuration.tls_pin_count =
                u16::try_from(connection.tls_pins.len()).map_err(|_| BundleRefusal::Unencodable)?;
            configuration.cache_configured = true;
            Ok(configuration)
        });
        Some(context)
    }
}

#[derive(Debug, Clone)]
struct SupportContext {
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(dead_code, reason = "the live producer is Linux-only")
    )]
    configuration: Result<BundleConfiguration, BundleRefusal>,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "the live producer is Linux-only")
    )]
    history: granary_client::BundleHistory,
}

#[cfg(target_os = "linux")]
struct SupportOwners {
    context: SupportContext,
    metrics: Option<granary_client::ClientMetrics>,
    overlay: Option<granary_client::SharedWritableStore>,
    roots: Vec<(RootRole, PathBuf)>,
}

#[cfg(any(test, target_os = "linux"))]
trait SupportBackend {
    fn bundle_cache(&self) -> Result<BundleCache, BundleRefusal>;
}

#[cfg(any(test, target_os = "linux"))]
fn support_cache_refusal(busy: granary_fuse::SlotBusy) -> BundleRefusal {
    if busy == granary_fuse::SlotBusy::Taken {
        BundleRefusal::TimedOut
    } else {
        BundleRefusal::Unavailable
    }
}

#[cfg(target_os = "linux")]
impl<R> SupportBackend for MountSession<R> {
    fn bundle_cache(&self) -> Result<BundleCache, BundleRefusal> {
        MountSession::bundle_cache(self)
    }
}

/// A read-only session behind its own lock: the bundle reads its
/// cache only when no read holds the session, as it does the adapter.
#[cfg(any(test, target_os = "linux"))]
impl<B: SupportBackend> SupportBackend for granary_fuse::SharedBackend<B> {
    fn bundle_cache(&self) -> Result<BundleCache, BundleRefusal> {
        self.try_observe(B::bundle_cache)
            .unwrap_or_else(|busy| Err(support_cache_refusal(busy)))
    }
}

#[cfg(target_os = "linux")]
impl<R, P: granary_client::OverlayIo> SupportBackend for granary_client::WritableMount<R, P> {
    fn bundle_cache(&self) -> Result<BundleCache, BundleRefusal> {
        granary_client::WritableMount::bundle_cache(self)
    }
}

#[cfg(target_os = "linux")]
fn prove_support_roots(roots: &[(RootRole, PathBuf)]) -> std::io::Result<Vec<SourceRoot>> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut sources = Vec::with_capacity(roots.len());
    for (role, root) in roots {
        let (identity, _) = granary_client::prove_mountpoint(root)
            .map_err(|_| std::io::Error::other("support source identity unavailable"))?;
        sources.push(SourceRoot {
            role: *role,
            path: root.as_os_str().as_bytes().to_vec(),
            dev: identity.0,
            ino: identity.1,
        });
    }
    Ok(sources)
}

#[cfg(target_os = "linux")]
fn support_layout(
    mountpoint: (u64, u64),
    key: granary_core::mount_control::MountKey,
    roots: Vec<SourceRoot>,
) -> SourceLayout {
    SourceLayout {
        mount: SupportMountState::Mounted { mountpoint, key },
        roots,
    }
}

#[cfg(target_os = "linux")]
fn resolve_support_roots(
    roots: impl IntoIterator<Item = (RootRole, PathBuf)>,
) -> Result<Vec<(RootRole, PathBuf)>, granary_client::WritableStartError> {
    roots
        .into_iter()
        .map(|(role, root)| granary_client::managed_path(&root).map(|root| (role, root)))
        .collect()
}

#[cfg(any(test, target_os = "linux"))]
fn collect_support<B: granary_fuse::MountBackend + SupportBackend>(
    view: &granary_fuse::ViewHandle<DaemonBackend<B>>,
    owners: &crate::support_bundle::LiveOwners,
    bundled_at: granary_core::sheaf::Timestamp,
) -> Result<granary_core::support::BundleArchive, &'static str> {
    let cache = view
        .try_observe(|daemon| daemon.session.bundle_cache())
        .map_err(|(busy, _)| busy)
        .unwrap_or_else(|busy| Err(support_cache_refusal(busy)));
    owners.collect(bundled_at, cache)
}

#[cfg(any(test, target_os = "linux"))]
fn support_absence_after<E>(
    producer: Option<&control::SupportProducer>,
    operation: impl FnOnce() -> Result<(), E>,
    listed: impl FnOnce() -> std::io::Result<bool>,
) -> Result<(), E> {
    let result = operation();
    if result.is_ok()
        && matches!(listed(), Ok(false))
        && let Some(producer) = producer
    {
        producer.mark_absent();
    }
    result
}

/// `gran umount <mountpoint>` — PARSING ONLY. Modeled on [`crate::parse_verify`]:
/// one positional, no flags at all. The daemon section implements the verb
/// itself (`granary_fuse::detach_unmount`); this
/// crate constructs nothing from the returned path today.
pub(crate) fn parse_umount(args: &[OsString]) -> Result<PathBuf, String> {
    let mut positional: Vec<&OsString> = Vec::new();
    for arg in args {
        let text = arg.to_str().unwrap_or_default();
        if text.starts_with("--") {
            return Err(format!("unknown flag {text}"));
        }
        positional.push(arg);
    }
    let [mountpoint] = positional.as_slice() else {
        return Err(format!(
            "expected 1 positional argument (mountpoint), got {}",
            positional.len()
        ));
    };
    Ok(PathBuf::from(*mountpoint))
}

// ---------------------------------------------- Step 2: argv[0] dispatch

/// Whether this process was invoked as `mount.gran`. `/sbin/mount.gran`
/// is a SYMLINK to `gran` (`JuiceFS`'s model), not a separate binary, so
/// the only signal available is argv\[0\]'s FILE NAME — never the whole
/// path, since the symlink can live anywhere an administrator put it
/// and `mount(8)` itself invokes the helper by whatever path it found.
pub(crate) fn invoked_as_mount_gran(argv0: &OsStr) -> bool {
    Path::new(argv0).file_name() == Some(OsStr::new("mount.gran"))
}

/// One `mount(8)`-convention invocation, parsed but not yet translated:
/// `device dir [-o opt1,opt2,...]`. Repeated `-o` occurrences ACCUMULATE
/// (mount(8) itself allows this), and each comma-separated option is
/// either a bare `key` (a valueless flag) or `key=value`.
#[derive(Debug)]
struct MountGranInvocation {
    device: OsString,
    dir: OsString,
    options: Vec<(String, Option<String>)>,
}

/// Parse the `mount(8)` helper calling convention itself — positionals
/// and `-o` — without yet deciding what any option MEANS. Kept separate
/// from the translation below so the two can be tested independently:
/// a malformed invocation (wrong arity, a dangling `-o`) is a different
/// failure from a well-formed one naming an option `gran mount` does
/// not recognise.
fn parse_mount_gran_argv(args: &[OsString]) -> Result<MountGranInvocation, String> {
    let mut positional: Vec<&OsString> = Vec::new();
    let mut options: Vec<(String, Option<String>)> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "-o" {
            let value = it.next().ok_or_else(|| "-o needs a value".to_owned())?;
            let value = value
                .to_str()
                .ok_or_else(|| "-o: value is not valid UTF-8".to_owned())?;
            for opt in value.split(',') {
                if opt.is_empty() {
                    // `-o allow_other,,foreground` and a trailing comma
                    // are both mount(8)-legal; an empty slot names
                    // nothing and is silently skipped, matching how the
                    // real `mount` command's own `-o` parser treats it.
                    continue;
                }
                match opt.split_once('=') {
                    Some((k, v)) => options.push((k.to_owned(), Some(v.to_owned()))),
                    None => options.push((opt.to_owned(), None)),
                }
            }
            continue;
        }
        positional.push(arg);
    }
    let [device, dir] = positional.as_slice() else {
        return Err(format!(
            "mount.gran: expected 2 positional arguments (device, dir), got {}",
            positional.len()
        ));
    };
    if [device, dir]
        .into_iter()
        .any(|operand| operand.as_encoded_bytes().starts_with(b"-"))
    {
        return Err("mount.gran: the device and directory must not start with a dash".to_owned());
    }
    Ok(MountGranInvocation {
        device: (*device).clone(),
        dir: (*dir).clone(),
        options,
    })
}

/// Translate a `mount.gran` invocation into `gran mount`'s own native
/// flag grammar, then parse THAT through [`parse_mount`] — the SAME
/// validation every native invocation gets, not a second copy of it.
///
/// A machine-wide mount uses a publisher key from a card or `--root-key`.
/// `mount.gran` therefore refuses `trust_server` and `manifest_root`
/// even though [`parse_mount`] would otherwise accept either — checked
/// HERE, after translation, because only this layer knows the process
/// arrived as `mount.gran` rather than a native `gran mount`
/// invocation; `parse_mount` itself has no argv\[0\] to consult.
///
/// Records whether `rw` was supplied and whether the required `foreground`
/// option is missing. Startup checks the latter after set-ID admission, since
/// `mount(8)` waits for the helper to exit.
///
/// # Errors
/// Whatever [`parse_mount_gran_argv`] or [`parse_mount`] reports, an
/// unrecognised or malformed `-o` option, or a trust mode without a publisher key.
pub(crate) fn parse_mount_gran(args: &[OsString]) -> Result<MountArgs, String> {
    // Granary `-o` keys use the native long flag with its leading `--`
    // removed and every `-` replaced by `_`.
    // `--trust-server` is `trust_server`, `--root-key` is `root_key`,
    // `--cache-dir` is `cache_dir`, and `--cache-size` is `cache_size`. `allow_other` matches
    // libfuse's own spelling, which is what an operator coming from any
    // other FUSE filesystem will already type.
    let invocation = parse_mount_gran_argv(args)?;
    if Path::new(&invocation.device).is_absolute() {
        return Err(
            "mount.gran: mount may have changed the source to an absolute path because a \
             file or directory with that name exists in the current directory. Run mount from \
             another directory or use gran mount"
                .to_owned(),
        );
    }
    let mut native: Vec<OsString> = vec![invocation.device, invocation.dir];
    let mut mount_gran_rw = false;
    let mut mount_gran_missing_foreground = true;
    for (key, value) in invocation.options {
        match (key.as_str(), value) {
            // mount(8) can supply rw by default. Record it for the notice.
            ("rw", None) => mount_gran_rw = true,
            // The FUSE session already sets ro, nosuid and nodev.
            // defaults, _netdev and nofail require no action by the helper.
            ("ro" | "defaults" | "_netdev" | "nofail" | "nosuid" | "nodev", None) => {}
            ("trust_server", None) => native.push(OsString::from("--trust-server")),
            ("allow_other", None) => native.push(OsString::from("--allow-other")),
            ("foreground", None) => mount_gran_missing_foreground = false,
            ("reset_floor", None) => native.push(OsString::from("--reset-floor")),
            ("force", None) => native.push(OsString::from("--force")),
            // Temporary read-only helper opt-out, tracked for removal in #246.
            ("no_manifest_prefetch", None) => native.push(OsString::from("--no-manifest-prefetch")),
            ("endpoint", Some(v)) => {
                native.push(OsString::from("--endpoint"));
                native.push(OsString::from(v));
            }
            ("pin", Some(v)) => {
                native.push(OsString::from("--pin"));
                native.push(OsString::from(v));
            }
            ("root_key", Some(v)) => {
                native.push(OsString::from("--root-key"));
                native.push(OsString::from(v));
            }
            ("manifest_root", Some(v)) => {
                native.push(OsString::from("--manifest-root"));
                native.push(OsString::from(v));
            }
            ("cache_dir", Some(v)) => {
                native.push(OsString::from("--cache-dir"));
                native.push(OsString::from(v));
            }
            ("cache_size", Some(v)) => {
                native.push(OsString::from("--cache-size"));
                native.push(OsString::from(v));
            }
            ("seq", Some(v)) => {
                native.push(OsString::from("--seq"));
                native.push(OsString::from(v));
            }
            ("uid", Some(v)) => {
                native.push(OsString::from("--uid"));
                native.push(OsString::from(v));
            }
            ("gid", Some(v)) => {
                native.push(OsString::from("--gid"));
                native.push(OsString::from(v));
            }
            (
                "ro"
                | "rw"
                | "defaults"
                | "_netdev"
                | "nofail"
                | "nosuid"
                | "nodev"
                | "trust_server"
                | "allow_other"
                | "foreground"
                | "reset_floor"
                | "force"
                | "no_manifest_prefetch",
                Some(_),
            ) => {
                return Err(format!("mount.gran: -o {key} takes no value"));
            }
            (
                "endpoint" | "pin" | "root_key" | "manifest_root" | "cache_dir" | "cache_size"
                | "seq" | "uid" | "gid",
                None,
            ) => {
                return Err(format!("mount.gran: -o {key} needs a value ({key}=...)"));
            }
            (other, _) => return Err(format!("mount.gran: unknown -o option {other}")),
        }
    }
    let mut parsed = parse_mount(&native)?;
    if matches!(&parsed.target, MountTarget::Explicit(connection)
        if connection.trust_server || connection.manifest_root.is_some())
    {
        return Err(
            "mount.gran: --trust-server and --manifest-root are refused for this entry point \
             — a machine-wide mount requires a publisher key from a configured volume card or --root-key"
                .to_owned(),
        );
    }
    parsed.mount_gran_rw = mount_gran_rw;
    parsed.mount_gran_missing_foreground = mount_gran_missing_foreground;
    Ok(parsed)
}

// -------------------------------------------------- Step 3: pre-flight

/// Why [`mount_preflight`] refused, or could not finish. **Each variant
/// names the condition it found** rather than collapsing into
/// one generic "refused" — an operator acting on
/// this needs to know whether to `mkdir`, `umount` something else
/// first, or pass `--force`.
#[derive(Debug)]
pub(crate) enum MountPreflightError {
    NotFound(PathBuf),
    NotADirectory(PathBuf),
    /// The final component is a symlink. Never followed — same
    /// discipline as every other fsguard-routed open in this crate.
    Symlink(PathBuf),
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "constructed by mount_table::refuse_if_mounted_in, reached in production \
                      only by the Linux mount preflight"
        )
    )]
    AlreadyMounted(PathBuf),
    NotEmpty(PathBuf),
    RootNestsWithMountpoint {
        flag: &'static str,
        root: PathBuf,
        mountpoint: PathBuf,
    },
    RootResolutionFailed {
        flag: &'static str,
        root: PathBuf,
        mountpoint: PathBuf,
        source: std::io::Error,
    },
    /// The already-mounted check has no implementation on this OS, so
    /// the pre-flight refuses by name here rather than silently skipping
    /// it. `os` is [`std::env::consts::OS`], not a filesystem read.
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(
            dead_code,
            reason = "the EXACT MIRROR of `AlreadyMounted` above. \
                      Constructed only by \
                      `mount_table::refuse_if_already_mounted`'s NON-Linux arm, so on Linux \
                      nothing outside this module's own tests ever builds it. \
                      a plain build on a non-Linux host does not compile `granary-cli`'s \
                      Linux-gated code, and `CARGO_BUILD_WARNINGS=deny` turns this warning into \
                      failures in lint (clippy and the musl build) and test"
        )
    )]
    MountCheckUnsupported {
        os: &'static str,
    },
    Io {
        path: PathBuf,
        detail: String,
    },
    /// A directory of a mount at boot is missing or unsafe.
    #[cfg(target_os = "linux")]
    BootFolder(granary_client::BootFolderError),
}

impl std::fmt::Display for MountPreflightError {
    /// Name the failed mount precondition for the operator.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "{}: no such directory", p.display()),
            Self::NotADirectory(p) => write!(f, "{}: not a directory", p.display()),
            Self::Symlink(p) => write!(
                f,
                "{}: a symlink, not a real mountpoint (symlinks are never followed)",
                p.display()
            ),
            Self::AlreadyMounted(p) => write!(f, "{}: already a mount point", p.display()),
            Self::NotEmpty(p) => write!(
                f,
                "{}: not empty (pass --force to mount over its contents)",
                p.display()
            ),
            Self::RootNestsWithMountpoint {
                flag,
                root,
                mountpoint,
            }
            | Self::RootResolutionFailed {
                flag,
                root,
                mountpoint,
                ..
            } => {
                let (directory, cost) = if *flag == "--cache-dir" {
                    (
                        "cache directory (--cache-dir or -o cache_dir=...)",
                        "a new cache starts without saved minimum versions",
                    )
                } else {
                    (
                        "store directory (--store-dir)",
                        "a new store leaves unpublished changes in the old store",
                    )
                };
                let message = if let Self::RootResolutionFailed { source, .. } = self {
                    format!(
                        "cannot resolve {directory} '{}' ({source}). Correct the path. \
                         If you use another directory, {cost}",
                        root.display()
                    )
                } else {
                    format!(
                        "{directory} '{}' resolves to a path that overlaps mountpoint '{}'. \
                         Use another mountpoint to keep using this directory. \
                         Or choose a directory that does not overlap the mountpoint ({cost})",
                        root.display(),
                        mountpoint.display()
                    )
                };
                f.write_str(&crate::terminal::one_line(&message))
            }
            Self::MountCheckUnsupported { os } => write!(
                f,
                "cannot check whether the mountpoint is already a mount point on {os} — gran \
                 mount's already-mounted pre-flight check reads /proc/self/mountinfo and only \
                 runs on Linux"
            ),
            Self::Io { path, detail } => write!(f, "{}: {detail}", path.display()),
            #[cfg(target_os = "linux")]
            Self::BootFolder(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MountPreflightError {}

#[derive(Clone, Copy)]
enum MountpointPreflight {
    Resolve,
    Resolved,
    #[cfg(target_os = "linux")]
    Missing,
}

/// Check the mountpoint, cache and store before opening `/dev/fuse`.
/// An existing mountpoint must be an unmounted directory, empty unless `force`.
/// `Missing` uses the prospective path of a guarded default mountpoint.
/// Once the target is known, checks both roots for overlap and returns the selected
/// cache path when the mountpoint was already resolved or is about to be created.
///
/// # Errors
/// The first [`MountPreflightError`] to fire, in that order.
fn mount_preflight<'a>(
    mountpoint: &Path,
    force: bool,
    cache: impl FnOnce() -> Option<Cow<'a, Path>>,
    store: Option<&Path>,
    preflight: MountpointPreflight,
) -> Result<Option<PathBuf>, MountPreflightError> {
    let (resolved, exists) = match preflight {
        MountpointPreflight::Resolved if cfg!(target_os = "linux") => {
            check_startup_mountpoint(mountpoint, true)?;
            (Cow::Borrowed(mountpoint), true)
        }
        MountpointPreflight::Resolve | MountpointPreflight::Resolved => {
            check_mountpoint_directory(mountpoint)?;
            let mount_table_check = refuse_if_already_mounted(mountpoint);
            #[cfg(all(test, not(target_os = "linux")))]
            let mount_table_check = tests::fixture_mount_table(mountpoint, mount_table_check);
            (Cow::Owned(mount_table_check?), true)
        }
        #[cfg(target_os = "linux")]
        MountpointPreflight::Missing => (Cow::Borrowed(mountpoint), false),
    };
    // Only suggest --force once we know it could help.
    let cache = cache();
    let mut selected_cache = None;
    for (flag, root) in [("--cache-dir", cache.as_deref()), ("--store-dir", store)] {
        let Some(root) = root else { continue };
        match crate::path_separation::root_nests_with_mountpoint(root, &resolved) {
            Ok((false, path)) => {
                if !matches!(preflight, MountpointPreflight::Resolve) && flag == "--cache-dir" {
                    selected_cache = Some(path);
                }
            }
            Ok((true, _)) => {
                return Err(MountPreflightError::RootNestsWithMountpoint {
                    flag,
                    root: root.to_owned(),
                    mountpoint: resolved.into_owned(),
                });
            }
            Err(source) => {
                return Err(MountPreflightError::RootResolutionFailed {
                    flag,
                    root: root.to_owned(),
                    mountpoint: resolved.into_owned(),
                    source,
                });
            }
        }
    }
    if exists && !force {
        refuse_if_nonempty(mountpoint)?;
    }
    Ok(selected_cache)
}

/// Checks that the final component of the mountpoint is a directory.
///
/// `symlink_metadata` identifies a final symlink directly. On macOS, opening
/// a directory symlink with `O_DIRECTORY | O_NOFOLLOW` can return `ENOTDIR`,
/// which would make the symlink look like a non-directory.
/// `components().as_path()` removes terminal `/` and `/.` before this lstat.
fn check_mountpoint_directory(mountpoint: &Path) -> Result<(), MountPreflightError> {
    let meta = std::fs::symlink_metadata(mountpoint.components().as_path()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MountPreflightError::NotFound(mountpoint.to_owned())
        } else {
            MountPreflightError::Io {
                path: mountpoint.to_owned(),
                detail: e.to_string(),
            }
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(MountPreflightError::Symlink(mountpoint.to_owned()));
    }
    if !meta.is_dir() {
        return Err(MountPreflightError::NotADirectory(mountpoint.to_owned()));
    }
    Ok(())
}

/// Refuses a mountpoint whose directory has entries or cannot be enumerated.
///
/// Replacing a path component after the directory check can change which
/// directory is enumerated or mounted.
#[expect(
    clippy::disallowed_methods,
    reason = "no fsguard primitive lists directory entries; read_dir resolves the mountpoint \
              again after mount_preflight checked its final component"
)]
fn refuse_if_nonempty(mountpoint: &Path) -> Result<(), MountPreflightError> {
    let mut entries = std::fs::read_dir(mountpoint).map_err(|e| MountPreflightError::Io {
        path: mountpoint.to_owned(),
        detail: e.to_string(),
    })?;
    // `ReadDir::next()` yields `Option<io::Result<DirEntry>>`, and an
    // `is_some()` here would count a FAILED enumeration as proof the
    // directory is non-empty. The
    // shape is fail-SAFE — it refuses rather than mounting — but the
    // refusal it produces is `NotEmpty`, whose message tells the operator
    // to pass `--force`. Following that advice would bypass an emptiness
    // check that never actually ran, on a directory whose real problem was
    // an I/O error the operator was never shown. A refusal that names the
    // wrong condition sends the operator at the wrong remedy.
    first_entry_verdict(entries.next(), mountpoint)
}

/// The three-way decision `refuse_if_nonempty` makes about the first
/// directory entry, extracted so it can be TESTED.
///
/// `ReadDir::next()`'s error arm is not constructible in process — it
/// needs an enumeration that fails midway, which no portable fixture can
/// force — so a version of this living inline would have its most
/// interesting branch reachable only on a filesystem misbehaving in CI.
/// Generic over the item because `DirEntry` has no public constructor
/// either; the decision never looks at the entry, only at whether there
/// was one.
fn first_entry_verdict<T>(
    first: Option<std::io::Result<T>>,
    mountpoint: &Path,
) -> Result<(), MountPreflightError> {
    match first {
        None => Ok(()),
        Some(Ok(_)) => Err(MountPreflightError::NotEmpty(mountpoint.to_owned())),
        Some(Err(e)) => Err(MountPreflightError::Io {
            path: mountpoint.to_owned(),
            detail: e.to_string(),
        }),
    }
}

// ------------------------------------------ Step 8: the exit-code mapping

/// `gran mount`'s and `gran umount`'s exit-code classification
/// — the numbers stated in [`MOUNT_HELP`]. A PURE function so
/// the daemon and shutdown coordinator can classify their own
/// outcome and get back the number this help text promises,
/// without re-deriving the mapping at each call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountOutcome {
    /// The mount served, then unmounted cleanly (or `gran umount`
    /// detached it), with nothing left to report.
    Clean,
    /// Any failure that is neither a usage error nor the cache-close
    /// case below: `Session::run` failing, a pre-flight refusal, a
    /// resolve/anchor failure, ...
    RuntimeFailure,
    /// A usage error — matches [`crate::usage`]'s own code. **Never
    /// constructed outside this module's own tests today**: every
    /// `cmd_mount`/`cmd_umount` early return that fires before
    /// `parse_mount`/`parse_umount` themselves would have already
    /// failed goes through `RuntimeFailure` instead, so this split adds no
    /// production call that builds this specific variant — it exists so
    /// a caller COULD reuse `usage()`'s own code through this
    /// classification (`mount_exit_code_usage_matches_usage_fn` pins
    /// that the two agree) without daemon code ever needing to.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production call site constructs this variant — parse failures return \
                      usage() directly (main()'s own dispatch), never through this \
                      classification; kept for the exit-code CONTRACT this enum states and \
                      that this module's own tests assert against usage()'s real code"
        )
    )]
    Usage,
    /// The mount (or `gran umount`) unwound cleanly, but the cache
    /// could not be closed — DISTINCT from `RuntimeFailure` so a script
    /// driving this exit code can tell "the read path failed" from
    /// "everything served correctly and only the final housekeeping
    /// write did not".
    CacheCloseFailed,
    /// A writable mount's shutdown was stopped by its bound or by a further
    /// stop signal before it finished: nothing was lost, and the overlay, staging
    /// and intent are kept for the next start.
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "constructed only by mount_shutdown_outcome, whose production caller \
                      is the target_os = \"linux\"-gated daemon; this module's own tests \
                      construct it on every platform"
        )
    )]
    Stopped,
    /// The authority fenced a writable mount's ownership or its commit: the
    /// overlay is kept and its recovery is explicit.
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "constructed only by mount_shutdown_outcome, whose production caller \
                      is the target_os = \"linux\"-gated daemon; this module's own tests \
                      construct it on every platform"
        )
    )]
    Fenced,
}

pub(crate) fn mount_exit_code(outcome: MountOutcome) -> ExitCode {
    match outcome {
        MountOutcome::Clean => ExitCode::from(0),
        MountOutcome::RuntimeFailure => ExitCode::from(1),
        MountOutcome::Usage => ExitCode::from(2),
        MountOutcome::CacheCloseFailed => ExitCode::from(3),
        MountOutcome::Stopped => ExitCode::from(4),
        MountOutcome::Fenced => ExitCode::from(5),
    }
}

// ============================================================
// The daemon, the shutdown coordinator, and `gran umount`. Everything
// up to here was pure parsing/pre-flight; everything below is what
// wires it to a real `fuser::Session` and gives it a correct shutdown.
//
// **Every decision this coordinator makes is a named function taking
// plain values** — that is this section's own rule, which made it
// possible to construct mutations against its tests:
// a choice living inside a thread closure or after
// `Session::new` is one no test can reach. [`Exit`],
// [`mount_shutdown_outcome`] and [`run_coordinator`] below need no
// `fuser::Session`, no kernel and no real signal to test — the actual
// thread/channel/`SessionUnmounter` wiring that calls them is
// `#[cfg(target_os = "linux")]`, at the bottom of this section, and is
// deliberately thin: everything it could delegate to a plain function
// already has been.
// ============================================================

/// What reaches the shutdown coordinator, on its one channel:
///
/// - `SessionEnded`: the session thread's own `Session::run` returned, for
///   ANY reason — a clean unmount, an I/O error, or (the arm most easily
///   forgotten) an EXTERNAL unmount that ended the session with no signal
///   delivered at all. **This is why the coordinator cannot wait on signals
///   alone**. The session thread's guard sends it on a panic too.
/// - `Signal(name)`: the signal thread took a SIGINT or SIGTERM; it sends one
///   per delivery. `name` is `"SIGINT"` or `"SIGTERM"`.
/// - `Teardown`: the adapter entered `destroy`. The daemon backend sends it
///   from `begin_teardown` before the read drain and cache close.
/// - `Outcome(report)`: a pre-unmount shutdown thread answered; each such thread
///   sends exactly one (`OutcomeGuard`).
/// - `ControlUmount`: an authenticated owner requested shutdown; the control
///   loop sends at most one, before registering its subscribers.
/// - `ControlError`: a once-per-kind transient accept warning or fatal service
///   loss. It is reported without ending the mount or changing shutdown.
///
/// No payload on `SessionEnded`: `Session::run`'s own `io::Result<()>` is
/// authoritative from the join, when it happens, rather than from whichever
/// message won the race — carrying it twice would invite the two to
/// disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "produced only by run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests construct and match on it directly on every platform, \
                  which is what proves the type and run_coordinator's own logic without a \
                  kernel"
    )
)]
enum Exit {
    SessionEnded,
    /// A mount worker panicked. The coordinator unmounts while other workers
    /// may still be serving.
    WorkerPanicked,
    Signal(&'static str),
    /// SIGHUP: a stop request that never cuts a running shutdown.
    Hangup,
    Teardown,
    Outcome(granary_client::ShutdownReport),
    /// The control service enqueued its first admitted owner request.
    ControlUmount,
    /// A control transport failure; reporting loss never ends the FUSE session.
    ControlError {
        kind: std::io::ErrorKind,
        fatal: bool,
    },
}

/// How long a daemon waits, after its unmount, for the kernel to begin
/// tearing its session down. [`Exit::Teardown`] arrives before the bounded
/// read drain and the cache close. The cache close may compact, so a further
/// signal or the service manager's stop timeout bounds that wait.
#[cfg_attr(
    not(target_os = "linux"),
    expect(
        dead_code,
        reason = "read only by run_fuse_daemon, itself target_os = \"linux\"-gated; this \
                  module's own tests pass shorter graces to run_coordinator directly"
    )
)]
const SESSION_END_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Bounds the number of callbacks on a supervised read-only session.
const READ_ONLY_WORKERS: usize = 4;

/// Reports whether the touching-range benchmark was requested.
fn benchmark_touching_pairs() -> bool {
    std::env::var_os("GRANARY_BENCH_MERGE_EXACT_READS").as_deref()
        == Some(std::ffi::OsStr::new("1"))
}

/// Builds the configuration passed to the read-only daemon.
fn read_only_session_config(
    allow_other: bool,
    source: &str,
    touching_pairs: bool,
) -> granary_fuse::SessionConfig {
    let mut config = granary_fuse::session_config_with_source(allow_other, source);
    config.n_threads = Some(if touching_pairs { 1 } else { READ_ONLY_WORKERS });
    config
}

/// How the session thread ended, as far as the daemon could see it.
#[derive(Debug)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "built only by session_verdict, whose production caller is the target_os = \
                  \"linux\"-gated daemon; this module's own tests build every variant"
    )
)]
enum SessionVerdict {
    /// The daemon refused a path operation during shutdown.
    Refused,
    /// The session thread was joined, and its end classified.
    Joined(granary_fuse::SessionEnd),
    /// The session thread or a mount worker panicked.
    Panicked,
    /// The daemon stopped waiting without joining it, with whether the mount
    /// was still in the table then.
    NotJoined { listed: std::io::Result<bool> },
}

/// The daemon's exit, from what its shutdown, its session and its cache
/// reported — plain values in, a [`MountOutcome`] out, first match wins:
///
/// 1. **The data.** A fenced shutdown is [`MountOutcome::Fenced`], one cut by
///    its bound or a further signal [`MountOutcome::Stopped`], one that failed
///    or was lost a runtime failure, and so is an attached `engine` with no
///    report at all: `destroy` found the adapter's lock poisoned and
///    abandoned instead, or the session thread itself panicked. A script's
///    next action depends on these — preserve a kept store, recover a fenced
///    one — so they outrank the session, whose diagnostics are emitted
///    either way.
/// 2. **The session and the unflushed store.** A refused target check,
///    a join that did not classify clean, a session or worker panic, a daemon
///    that stopped waiting with the mount still listed or unverifiable, or an engine-less writable backend's
///    `WritableShutdownCoordinationFailed:` close string, is a runtime
///    failure.
/// 3. **The cache.** A close error, or a daemon that stopped waiting with
///    the mount gone (so `destroy` never closed the cache), is
///    [`MountOutcome::CacheCloseFailed`]; everything else is clean.
///
/// A kept shutdown is therefore never 0. Without a refusal a released one is 0 or 3 when its
/// session ended clean or its daemon gave up with the mount gone, and 1
/// otherwise.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly with plain values on every platform, \
                  needing no fuser::Session anywhere near it"
    )
)]
fn mount_shutdown_outcome(
    report: Option<granary_client::ShutdownReport>,
    engine: bool,
    session: &SessionVerdict,
    cache: Option<Result<(), String>>,
) -> MountOutcome {
    use granary_client::{ShutdownCause, ShutdownOutcome};
    match report.map(|report| report.outcome) {
        Some(ShutdownOutcome::Fenced) => return MountOutcome::Fenced,
        Some(ShutdownOutcome::Incomplete(ShutdownCause::Deadline)) => {
            return MountOutcome::Stopped;
        }
        Some(ShutdownOutcome::Incomplete(_)) => return MountOutcome::RuntimeFailure,
        None if engine => return MountOutcome::RuntimeFailure,
        Some(ShutdownOutcome::Committed(_) | ShutdownOutcome::Clean) | None => (),
    }
    let unflushed = cache.as_ref().is_some_and(|close| {
        close
            .as_ref()
            .is_err_and(|error| error.starts_with("WritableShutdownCoordinationFailed:"))
    });
    let gone_unjoined = matches!(session, SessionVerdict::NotJoined { listed: Ok(false) });
    let clean = matches!(
        session,
        SessionVerdict::Joined(granary_fuse::SessionEnd::Clean)
    );
    if unflushed || !(clean || gone_unjoined) {
        return MountOutcome::RuntimeFailure;
    }
    if gone_unjoined || cache.is_some_and(|close| close.is_err()) {
        return MountOutcome::CacheCloseFailed;
    }
    MountOutcome::Clean
}

#[cfg(any(test, target_os = "linux"))]
fn finish_control(
    control: control::Control,
    report: Option<granary_client::ShutdownReport>,
    engine: bool,
    session: &SessionVerdict,
    cache_close: impl FnOnce() -> Option<Result<(), String>>,
) -> MountOutcome {
    let outcome = mount_shutdown_outcome(report, engine, session, cache_close());
    control.finish(outcome, report);
    outcome
}

/// Starts control only on a resolved target, which the caller can borrow for shutdown.
#[cfg(any(test, target_os = "linux"))]
fn start_control<'a, T>(
    target: &'a DetachTarget,
    start: impl FnOnce(&'a Path) -> std::io::Result<T>,
    report: impl FnOnce(std::fmt::Arguments<'_>),
) -> Option<T> {
    let target = match target {
        DetachTarget::Resolved(target) => target,
        DetachTarget::Unavailable(why) => {
            report(format_args!(
                "gran mount: control endpoint unavailable: {}",
                why.message
            ));
            return None;
        }
    };
    match start(target) {
        Ok(control) => Some(control),
        Err(error) => {
            report(format_args!(
                "gran mount: control endpoint unavailable: {error}"
            ));
            None
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
fn start_support<T>(
    target: &DetachTarget,
    start: impl FnOnce(&Path) -> std::io::Result<T>,
    report: impl FnOnce(std::fmt::Arguments<'_>),
) -> Option<T> {
    let DetachTarget::Resolved(target) = target else {
        report(format_args!("gran mount: support producer unavailable"));
        return None;
    };
    if let Ok(support) = start(target) {
        Some(support)
    } else {
        report(format_args!("gran mount: support producer unavailable"));
        None
    }
}

#[cfg(any(test, target_os = "linux"))]
fn control_mount_key(
    observed: std::io::Result<Vec<mount_table::ControlMount>>,
    owner: u32,
    report: impl FnOnce(std::fmt::Arguments<'_>),
) -> Option<granary_core::mount_control::MountKey> {
    let reason = match observed {
        Ok(observed) => match observed.as_slice() {
            [mount] if mount.owner == owner => return Some(mount.key),
            [mount] => format!(
                "kernel FUSE owner {} differs from admitted owner {owner}",
                mount.owner
            ),
            _ => format!(
                "expected exactly one GranaryFS FUSE row, found {}",
                observed.len()
            ),
        },
        Err(error) => error.to_string(),
    };
    report(format_args!(
        "gran mount: control mount identity/owner capture failed: {reason}"
    ));
    None
}

fn report_control_error(kind: std::io::ErrorKind, fatal: bool) {
    if fatal {
        crate::terminal::write_line(format_args!(
            "gran mount: control service failed ({kind:?}); gran umount can no longer request a shutdown; the mount and signal path remain available"
        ));
    } else {
        crate::terminal::write_line(format_args!(
            "gran mount: control accept failed ({kind:?}); retrying"
        ));
    }
}

/// The session's verdict, with its diagnostic.
///
/// A refused path operation stays a failure even if the original mount
/// subsequently disappears. Other joins go through
/// [`granary_fuse::classify_session_end`]. `listed`
/// is read after the join, so fuser's own drop-unmount has already run.
/// Any exit-time abort happens after this verdict. An
/// `ECONNABORTED` that raced the unmount's teardown with the mount gone is
/// the clean end the classifier names, recorded at debug level; a clean
/// event-loop end with the mount gone emits nothing; every other verdict is
/// warned about. A daemon that did not join reports both the mount table
/// and fusectl observations. A recorded worker panic is reported even
/// if the session could not be joined.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly with plain io::Error values on every \
                  platform, needing no fuser::Session anywhere near it"
    )
)]
fn session_verdict(
    refused: bool,
    worker_panicked: bool,
    unmount: std::io::Result<()>,
    joined: Option<std::thread::Result<std::io::Result<()>>>,
    listed: impl FnOnce() -> std::io::Result<bool>,
    connection_alive: impl FnOnce() -> Option<bool>,
) -> SessionVerdict {
    if worker_panicked {
        granary_client::OperatorDiagnostic::mount_worker_panic().emit();
    }
    let joined = match joined {
        None => {
            use granary_client::{FuseConnection, MountListing};

            let listed = listed();
            let listing = match &listed {
                Ok(false) => MountListing::Gone,
                Ok(true) => MountListing::Listed,
                Err(_) => MountListing::Unknown,
            };
            let connection = match connection_alive() {
                Some(true) => FuseConnection::Alive,
                Some(false) => FuseConnection::Gone,
                None => FuseConnection::Unknown,
            };
            granary_client::OperatorDiagnostic::gran_mount_the_fuse_session_did_not_end_after_its_unmount(
                listing,
                connection,
            )
            .emit();
            return if refused {
                SessionVerdict::Refused
            } else if worker_panicked {
                SessionVerdict::Panicked
            } else {
                SessionVerdict::NotJoined { listed }
            };
        }
        Some(Err(_panic)) => {
            granary_client::OperatorDiagnostic::gran_mount_the_fuse_session_thread_panicked()
                .emit();
            return SessionVerdict::Panicked;
        }
        Some(Ok(joined)) => joined,
    };
    if worker_panicked {
        return if refused {
            SessionVerdict::Refused
        } else {
            SessionVerdict::Panicked
        };
    }
    let report_error = || {
        granary_client::OperatorDiagnostic::gran_mount_the_fuse_session_ended_with_an_error(
            granary_client::FailureClass::Io,
        )
        .emit();
    };
    if refused {
        if joined.is_err() {
            report_error();
        }
        return SessionVerdict::Refused;
    }
    let raced = joined.is_err();
    let end = granary_fuse::classify_session_end(granary_fuse::SessionEndEvidence {
        unmount,
        joined,
        forced: false,
        listed: listed(),
    });
    match (&end, raced) {
        (granary_fuse::SessionEnd::Clean, true) => {
            granary_client::OperatorDiagnostic::gran_mount_the_fuse_session_ended_econnaborted_racing_its_unmount()
                .emit();
        }
        (granary_fuse::SessionEnd::Clean, false) => (),
        _ => report_error(),
    }
    SessionVerdict::Joined(end)
}

/// Drops `held` if the session ended clean, and otherwise keeps it to the end of
/// the process: `run` returns at the first worker that panicked or did not start,
/// and a session that was not joined can still serve.
#[cfg(any(test, target_os = "linux"))]
fn release_after<T>(held: ManuallyDrop<T>, session: &SessionVerdict) {
    if matches!(
        session,
        SessionVerdict::Joined(granary_fuse::SessionEnd::Clean)
    ) {
        drop(ManuallyDrop::into_inner(held));
    }
}

/// Reports any refusal and adds recovery steps only when absence is unconfirmed.
#[cfg(any(test, target_os = "linux"))]
fn unmount_guidance(
    mountpoint: &Path,
    listed: &std::io::Result<bool>,
    refusal: Option<&std::io::Error>,
) -> Option<String> {
    let reason = refusal.map_or_else(String::new, |error| {
        format!(
            "target check refused unmount ({}). ",
            crate::terminal::one_line(&error.to_string())
        )
    });
    let state = match listed {
        Ok(false) if refusal.is_none() => return None,
        Ok(false) => {
            return Some(format!(
                "gran mount: {reason}The original mount is now gone."
            ));
        }
        Ok(true) => "The original FUSE device is still listed",
        Err(_) => "The original mount may still be attached",
    };
    Some(format!(
        "gran mount: {reason}{state}. Check /proc/self/mountinfo in the daemon's mount namespace. \
         If the mount moved, it is no longer at the startup path {}. \
         Have the owner or administrator unmount only the verified original at its current path. \
         Do not unmount by that path while another mount covers the original.",
        escaped_path(mountpoint.as_os_str().as_encoded_bytes())
    ))
}

/// The unmount the classifier weighs: on the session-end path the kernel's
/// own, so `Ok(())`; on the signal path the daemon's unmount, or its detach
/// when the unmount failed, which succeeds once the detach does (a busy
/// root mount's `EBUSY`).
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly on every platform"
    )
)]
fn unmount_evidence(
    arm: Exit,
    unmount: std::io::Result<()>,
    detach: Option<Result<(), granary_client::FailureClass>>,
) -> std::io::Result<()> {
    match (arm, unmount, detach) {
        (Exit::SessionEnded, _, _) | (_, Ok(()), _) | (_, Err(_), Some(Ok(()))) => Ok(()),
        (_, Err(error), _) => Err(error),
    }
}

/// Captures the top FUSE mount at the resolved target at startup.
///
/// A startup error leaves the existing path operations available but cannot
/// establish absence after the join.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly on every platform, needing no \
                  fuser::Session anywhere near it"
    )
)]
fn capture_mount_identity(target: &DetachTarget) -> std::io::Result<granary_fuse::MountIdentity> {
    match target {
        DetachTarget::Resolved(path) => {
            granary_fuse::MountIdentity::capture(path).inspect_err(|error| {
                let class = match error.kind() {
                    std::io::ErrorKind::InvalidData => granary_client::FailureClass::Corrupt,
                    std::io::ErrorKind::NotFound => granary_client::FailureClass::Unavailable,
                    _ => granary_client::FailureClass::Io,
                };
                granary_client::OperatorDiagnostic::gran_mount_could_not_capture_the_mount_identity(
                    class,
                )
                .emit();
            })
        }
        DetachTarget::Unavailable(why) => Err(std::io::Error::other(why.message.clone())),
    }
}

/// Keeps path-based shutdown without a startup identity and reports a replacement
/// only when the original mount is gone.
#[cfg(any(test, target_os = "linux"))]
fn daemon_unmount_action<I>(
    expected: Option<&I>,
    check: impl FnOnce(&I) -> std::io::Result<UnmountAction>,
    report_replacement: impl FnOnce(),
) -> std::io::Result<UnmountAction> {
    let action = expected.map_or(Ok(UnmountAction::Proceed), check)?;
    if action == UnmountAction::LeaveReplacement {
        report_replacement();
    }
    Ok(action)
}

/// What the shutdown coordinator did, in the order it did it.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "constructed only inside run_coordinator, itself called only from \
                  run_fuse_daemon (target_os = \"linux\"-gated) — this module's own tests read \
                  every field directly on every platform, needing no fuser::Session/kernel \
                  anywhere near it"
    )
)]
struct Coordinated<T> {
    /// The first stop request or session end; a `Teardown` before it is counted in
    /// `teardown_seen`.
    arm: Exit,
    /// A refused operation cannot be excused by a later clean join.
    refused: bool,
    /// Whether the coordinator received the worker panic notification.
    worker_panicked: bool,
    unmount: std::io::Result<()>,
    /// `None` when the plain operation succeeded or a check stopped us.
    detach: Option<Result<(), granary_client::FailureClass>>,
    /// `None` when the session thread was not joined: the daemon stopped
    /// waiting for its session to end.
    joined: Option<T>,
    /// The report a pre-unmount shutdown thread answered, before the unmount.
    report: Option<granary_client::ShutdownReport>,
    /// Every signal acted on, the first included.
    #[cfg_attr(
        all(not(test), target_os = "linux"),
        expect(
            dead_code,
            reason = "held so a TEST can count the signals the coordinator acted on; \
                      run_coordinator has already acted on each one, and run_fuse_daemon \
                      needs only what they led to"
        )
    )]
    signals: usize,
    /// Whether `destroy` announced that it was running.
    #[cfg_attr(
        all(not(test), target_os = "linux"),
        expect(
            dead_code,
            reason = "held so a TEST can see whether the teardown notice arrived; \
                      run_coordinator has already acted on it by lifting the grace"
        )
    )]
    teardown_seen: bool,
}

#[cfg(any(test, target_os = "linux"))]
impl<T> Coordinated<T> {
    /// Checks the worker's record even if its message was still queued at join.
    fn worker_panicked(&self, recorded: &std::sync::atomic::AtomicBool) -> bool {
        self.worker_panicked || recorded.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// How the coordinator stops a writable mount's engine before its unmount.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "built only by run_fuse_daemon, itself target_os = \"linux\"-gated; this \
                  module's own tests build it with fake closures on every platform"
    )
)]
struct EngineStop<S, X> {
    /// Begin the shutdown on a thread of its own, which answers with exactly
    /// one [`Exit::Outcome`]; `Err` when that thread could not be spawned,
    /// and then nothing was begun.
    start: S,
    /// Cut the shutdown, running or not yet begun.
    expire: X,
}

/// The shutdown coordinator, minus everything that needs a kernel: one
/// channel of [`Exit`] in, the order of the ending out.
///
/// **Serving.** The first `Signal`, `Hangup` or `ControlUmount`, for a writable mount
/// with an engine (`stop`), calls `start` with its distinct trigger. Only a
/// `Signal` or `Hangup` emits the received-signal diagnostic:
/// the shutdown runs BEFORE the unmount, while the adapter still serves, so
/// its outcome is a message on this channel and never depends on the join.
/// A failed `start`, or a mount with no engine, goes straight to the
/// unmount; `destroy` then runs the sequence on the session-end path, and
/// its outcome is read from the handle after the join. A `SessionEnded`
/// goes through the same path checks, even after an external unmount.
/// A `WorkerPanicked` starts no engine either and unmounts, which makes the
/// remaining workers leave. The recorded panic decides the exit even when
/// `run` returns without an error.
///
/// **Stopping.** Every later `Signal` calls `expire` to request a cut.
/// Controls only subscribe, a `Hangup` is ignored, and `Teardown` and `SessionEnded` are noted.
/// The wait ends at the `Outcome`. The controller reports a lost sequence
/// if its answer misses the bound and margin. A blocked worker can still
/// delay runtime teardown.
///
/// **Unmounting.** A failed check or a vanished mount stops further attempts.
/// A plain unmount asks the kernel to end the session's `/dev/fuse` read
/// so that `run` can return. After a failure such as a busy root mount's
/// `EBUSY`, a fresh check must allow the fallback to `detach`
/// (`MNT_DETACH`), which removes the mount from the table at once. Neither
/// is a promise that the session ends soon: a non-root daemon's unmount is
/// fuser's lazy `fusermount -u -z`, which answers `Ok` with a descriptor
/// still held, and a detached connection lives until its last close.
///
/// **Draining.** So the join waits for `SessionEnded` on the channel, never
/// blindly: a join that follows one returns as soon as the session thread's
/// closure ends. Before `Teardown` an absolute `grace` deadline on `now` covers
/// the wait for `destroy` after an unmount with nothing held. When it
/// runs out the daemon exits without the join. At process exit it can abort a
/// connection held open by a blocked notice. Once `Teardown` has arrived the
/// wait covers the adapter's read drain and cache close. A SIGTERM or SIGINT while
/// draining ends the wait, except where an engine's sequence may still be running
/// in `destroy` (no report yet): it is expired instead, and the wait goes on
/// after `Teardown` until session end or a further signal.
///
/// **Pulled out of the real wiring so it is testable without any of it.**
/// `rx` is a real `mpsc::Receiver<Exit>`, but `start`, `expire`, `unmount`,
/// `detach` and `join` are closures a test can substitute to observe call
/// ORDER while keeping every `fuser::Session`, kernel and tokio runtime out
/// of the test binary. `join`'s return type is generic so a test can hand
/// back a plain marker while production hands back the real
/// `std::thread::Result<std::io::Result<()>>`.
///
/// A channel with every sender dropped has no real trigger in production:
/// the daemon keeps a sender for `start`. It is still handled rather than
/// `.unwrap()`'d — this crate denies `unwrap_used` — as a session that
/// ended without saying why.
///
/// The caller weighs the unmount evidence separately from `joined`. A
/// check that finds the mount gone supersedes a failed plain unmount.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests drive it with a real mpsc::Receiver plus fake \
                  closures on every platform, needing no fuser::Session/kernel anywhere near it"
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "one state loop keeps begin-before-unmount and bounded draining order visible"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the coordinator also owns cancellation of the optional listener"
)]
fn run_coordinator<T, S, X>(
    rx: &std::sync::mpsc::Receiver<Exit>,
    ending: impl Fn(),
    check: impl Fn() -> std::io::Result<UnmountAction>,
    metrics: Option<granary_net::metrics_listener::Listener>,
    stop: Option<EngineStop<S, X>>,
    unmount: impl FnOnce() -> std::io::Result<()>,
    detach: impl FnOnce() -> Result<(), DetachFailure>,
    join: impl FnOnce() -> T,
    grace: std::time::Duration,
    now: impl Fn() -> tokio::time::Instant,
) -> Coordinated<T>
where
    S: FnOnce(granary_client::ShutdownTrigger) -> std::io::Result<()>,
    X: Fn(),
{
    let (start, expire) = match stop {
        Some(EngineStop { start, expire }) => (Some(start), Some(expire)),
        None => (None, None),
    };
    let mut teardown = false;
    let mut ended = false;
    let mut worker_panicked = false;
    let mut signals = 0_usize;
    let mut report = None;
    // Serving: no shutdown thread runs yet, so no outcome can arrive.
    let arm = loop {
        match rx.recv().unwrap_or(Exit::SessionEnded) {
            // The adapter entered destroy. Draining reads and closing the cache
            // can take time, and the mount can still be listed.
            Exit::Teardown => {
                ending();
                teardown = true;
            }
            Exit::Outcome(_) => (),
            Exit::ControlError { kind, fatal } => report_control_error(kind, fatal),
            arm @ (Exit::Signal(_)
            | Exit::Hangup
            | Exit::ControlUmount
            | Exit::SessionEnded
            | Exit::WorkerPanicked) => break arm,
        }
    };
    ending();
    drop(metrics);
    let stopping = match arm {
        Exit::Signal(_) | Exit::Hangup => {
            signals += 1;
            let name = match arm {
                Exit::Signal(name) => name,
                _ => "SIGHUP",
            };
            granary_client::OperatorDiagnostic::gran_mount_received_signal_unmounting(
                granary_client::SignalKind::from_adapter(name),
            )
            .emit();
            start.is_some_and(|start| start(granary_client::ShutdownTrigger::Signal).is_ok())
        }
        Exit::ControlUmount => {
            start.is_some_and(|start| start(granary_client::ShutdownTrigger::Umount).is_ok())
        }
        Exit::WorkerPanicked => {
            worker_panicked = true;
            false
        }
        _ => {
            ended = true;
            false
        }
    };
    // Stopping: the controller bounds its wait for the sequence.
    if stopping {
        loop {
            match rx.recv() {
                Ok(Exit::Signal(_)) => {
                    signals += 1;
                    if let Some(expire) = &expire {
                        expire();
                    }
                }
                Ok(Exit::Teardown) => teardown = true,
                Ok(Exit::ControlUmount | Exit::Hangup) => (),
                Ok(Exit::ControlError { kind, fatal }) => report_control_error(kind, fatal),
                Ok(Exit::SessionEnded) => ended = true,
                Ok(Exit::WorkerPanicked) => worker_panicked = true,
                Ok(Exit::Outcome(answer)) => {
                    report = Some(answer);
                    break;
                }
                // Every sender is gone, so no outcome can come.
                Err(_) => {
                    ended = true;
                    break;
                }
            }
        }
    }
    let (unmount_result, detach_result, refused) = unmount_or_detach(check, unmount, detach);
    // Draining: the join only ever follows a `SessionEnded`.
    let mut expired = false;
    let grace_end = now().checked_add(grace);
    let joined = loop {
        if ended {
            break Some(join());
        }
        let next = if teardown {
            rx.recv()
                .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected)
        } else {
            let remaining = grace_end.map_or(std::time::Duration::ZERO, |end| {
                end.saturating_duration_since(now())
            });
            if remaining.is_zero() {
                break None;
            }
            rx.recv_timeout(remaining)
        };
        match next {
            Ok(Exit::SessionEnded) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                ended = true;
            }
            Ok(Exit::Teardown) => teardown = true,
            Ok(Exit::WorkerPanicked) => worker_panicked = true,
            // Each shutdown thread sends one outcome, already taken.
            // A stop is already under way, and a SIGHUP cuts nothing.
            Ok(Exit::Outcome(_) | Exit::ControlUmount | Exit::Hangup) => (),
            Ok(Exit::ControlError { kind, fatal }) => report_control_error(kind, fatal),
            Ok(Exit::Signal(_)) => {
                signals += 1;
                match (&expire, report) {
                    // A sequence `destroy` runs, or has yet to run, is cut;
                    // once it is running it answers, and the session end
                    // follows. A signal after that cut ends the wait for
                    // `destroy`'s cache close too.
                    (Some(expire), None) if !expired => {
                        expire();
                        expired = true;
                        if !teardown {
                            break None;
                        }
                    }
                    _ => break None,
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break None,
        }
    };
    Coordinated {
        arm,
        refused,
        worker_panicked,
        unmount: unmount_result,
        detach: detach_result,
        joined,
        report,
        signals,
        teardown_seen: teardown,
    }
}

/// Only a failed identity check overrides a later observation of absence.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only the Linux daemon performs a detach")
)]
enum DetachFailure {
    TargetCheck(std::io::Error),
    Operation(granary_client::FailureClass),
}

#[cfg(target_os = "linux")]
impl From<granary_fuse::UnmountError> for DetachFailure {
    /// Retains the retry check's cause before translating ordinary errors for diagnostics.
    fn from(error: granary_fuse::UnmountError) -> Self {
        match error {
            granary_fuse::UnmountError::TargetCheck(error) => Self::TargetCheck(error),
            other => Self::Operation(detach_failure_class(&other)),
        }
    }
}

/// Checks the target before each attempt. A vanished mount counts as success.
/// Only a failed plain operation can lead to a lazy detach.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_coordinator, whose production caller is the \
                  target_os = \"linux\"-gated daemon"
    )
)]
fn unmount_or_detach(
    check: impl Fn() -> std::io::Result<UnmountAction>,
    unmount: impl FnOnce() -> std::io::Result<()>,
    detach: impl FnOnce() -> Result<(), DetachFailure>,
) -> (
    std::io::Result<()>,
    Option<Result<(), granary_client::FailureClass>>,
    bool,
) {
    let unmounted = match check() {
        Ok(UnmountAction::Proceed) => unmount(),
        Ok(_) => Ok(()),
        Err(error) => return (Err(error), None, true),
    };
    if unmounted.is_ok() {
        return (unmounted, None, false);
    }
    match check() {
        Ok(UnmountAction::Proceed) => (),
        Ok(_) => return (Ok(()), None, false),
        Err(error) => return (Err(error), None, true),
    }
    granary_client::OperatorDiagnostic::gran_mount_unmount_failed_falling_back_to_a_lazy(
        granary_client::FailureClass::Io,
    )
    .emit();
    let detached = match detach() {
        Err(DetachFailure::TargetCheck(error)) => return (Err(error), None, true),
        Err(DetachFailure::Operation(class)) => Err(class),
        Ok(()) => Ok(()),
    };
    if let Err(detach_error) = detached {
        granary_client::OperatorDiagnostic::gran_mount_both_the_plain_unmount_and_the_mnt(
            granary_client::FailureClass::Io,
            detach_error,
        )
        .emit();
    }
    (unmounted, Some(detached), false)
}

/// A writable mount's shutdown as the daemon drives it: implemented by the
/// engine's [`granary_client::ShutdownHandle`] and by the tests' fake, so
/// the coordinator's rows need no engine.
#[cfg(any(test, target_os = "linux"))]
trait DaemonStop: Send + Sync {
    /// Run the requested shutdown, while the session serves, and
    /// answer its report.
    fn begin(&self, trigger: granary_client::ShutdownTrigger) -> granary_client::ShutdownReport;
    /// Cut it, running or not yet begun.
    #[cfg_attr(
        all(test, not(target_os = "linux")),
        expect(
            dead_code,
            reason = "called by the target_os = \"linux\"-gated daemon's coordinator closure; \
                      this module's portable rows drive the coordinator with closures of their \
                      own"
        )
    )]
    fn expire(&self);
    /// The report of a shutdown that has ended, `None` before it has.
    fn report(&self) -> Option<granary_client::ShutdownReport>;
}

#[cfg(target_os = "linux")]
impl DaemonStop for granary_client::ShutdownHandle {
    fn begin(&self, trigger: granary_client::ShutdownTrigger) -> granary_client::ShutdownReport {
        granary_client::ShutdownHandle::begin(self, trigger)
    }
    fn expire(&self) {
        granary_client::ShutdownHandle::expire(self);
    }
    fn report(&self) -> Option<granary_client::ShutdownReport> {
        granary_client::ShutdownHandle::report(self)
    }
}

/// Sends the one [`Exit::Outcome`] each pre-unmount shutdown thread owes: its
/// report through [`OutcomeGuard::send`] when `begin` returns, or a lost
/// one from its `Drop` when `begin` unwinds.
///
/// Unlike [`SessionEndedGuard`], which sends on every exit because its
/// thread has no other send, this guard is disarmed by its normal send, so
/// each shutdown thread sends exactly one `Outcome`, and the coordinator,
/// which waits for exactly one, never reads a second as the answer.
#[cfg(any(test, target_os = "linux"))]
struct OutcomeGuard(Option<std::sync::mpsc::Sender<Exit>>);

#[cfg(any(test, target_os = "linux"))]
impl OutcomeGuard {
    fn send(mut self, report: granary_client::ShutdownReport) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(Exit::Outcome(report));
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
impl Drop for OutcomeGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(Exit::Outcome(granary_client::ShutdownReport::lost()));
        }
    }
}

/// Begin `stop`'s shutdown on a `granary-shutdown` thread that answers with
/// one [`Exit::Outcome`] on `tx`, whether `begin` returns or unwinds.
///
/// # Errors
///
/// The thread could not be spawned, and nothing was begun.
#[cfg(any(test, target_os = "linux"))]
fn start_shutdown(
    stop: std::sync::Arc<dyn DaemonStop>,
    tx: std::sync::mpsc::Sender<Exit>,
    trigger: granary_client::ShutdownTrigger,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("granary-shutdown".into())
        .spawn(move || {
            let guard = OutcomeGuard(Some(tx));
            let report = stop.begin(trigger);
            guard.send(report);
        })
        .map(drop)
}

/// The shutdown's report: the pre-unmount worker's message, else what the handle
/// holds once `destroy` has run the sequence on the session-end path.
#[cfg(any(test, target_os = "linux"))]
fn shutdown_report(
    message: Option<granary_client::ShutdownReport>,
    stop: Option<&dyn DaemonStop>,
) -> Option<granary_client::ShutdownReport> {
    message.or_else(|| stop.and_then(DaemonStop::report))
}

/// The one line a writable daemon prints as it exits, from its shutdown's
/// report and the operator's own `--store-dir` as given; `None` for a
/// read-only mount (`ending` is `None`), which prints nothing.
///
/// A stopped shutdown's line names what actually cut it, from the report's
/// recorded cut. Every kept outcome names the store and what the next start
/// does with it: interrupted non-fenced state can finish before serving, while
/// fenced or damaged state requires explicit recovery.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly on every platform"
    )
)]
fn shutdown_status_line(
    command: &str,
    ending: Option<(Option<granary_client::ShutdownReport>, &Path)>,
) -> Option<String> {
    use granary_client::{ShutdownCause, ShutdownCut, ShutdownOutcome};
    use std::os::unix::ffi::OsStrExt as _;
    let (report, store) = ending?;
    let store = escaped_path(store.as_os_str().as_bytes());
    let refused = "preserve it; the next mount with this store can finish interrupted non-fenced shutdown before serving; fenced or damaged state needs explicit recovery";
    let Some(report) = report else {
        return Some(format!(
            "{command}: the shutdown did not run; the overlay is kept in {store}: {refused}"
        ));
    };
    let ms = report.elapsed_ms;
    let left = report.residue.map_or_else(
        || "what was left could not be read".to_owned(),
        |left| {
            format!(
                "{} files ({} bytes) unsynced, {} operations uncommitted",
                left.files, left.bytes, left.operations
            )
        },
    );
    let kept = format!("the overlay, staging and intent are kept in {store}: {refused}");
    Some(match report.outcome {
        ShutdownOutcome::Committed(seq) => {
            format!("{command}: shutdown committed seq={seq} in {ms} ms")
        }
        ShutdownOutcome::Clean => format!("{command}: shutdown had nothing to commit"),
        ShutdownOutcome::Incomplete(ShutdownCause::Deadline) => {
            let by = match report.cut {
                Some(ShutdownCut::Signal) => "by a signal",
                Some(ShutdownCut::Bound) => "at its bound",
                None => "; the cut was not recorded",
            };
            let separator = if report.cut.is_none() { "" } else { " " };
            format!("{command}: shutdown stopped{separator}{by} after {ms} ms: {left}; {kept}")
        }
        ShutdownOutcome::Incomplete(ShutdownCause::Failed(class)) => format!(
            "{command}: shutdown failed ({}) after {ms} ms: {left}; {kept}",
            class.as_str()
        ),
        ShutdownOutcome::Incomplete(ShutdownCause::Internal) => {
            format!("{command}: shutdown lost its sequence after {ms} ms: {left}; {kept}")
        }
        ShutdownOutcome::Fenced => format!(
            "{command}: shutdown fenced after {ms} ms: {left}; the authority refused this mount's \
             ownership or its commit; the overlay is kept in {store}: preserve it; recovery is \
             explicit"
        ),
    })
}

fn escaped_path(path: &[u8]) -> String {
    path.iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect()
}

/// Adds a shell-quoted mkdir command to a missing-mountpoint diagnostic.
fn missing_mountpoint_diagnostic(mut diagnostic: String, mountpoint: &Path) -> String {
    use std::fmt::Write as _;

    if let Some(word) = shell_word(mountpoint.as_os_str()) {
        let _ = write!(diagnostic, ". Run `mkdir -p -- {word}`");
    }
    diagnostic
}

/// Checks whether omitting --force leaves a retry facing a nonempty mountpoint.
fn retry_needs_empty_mountpoint(force: bool, mountpoint: &Path) -> bool {
    force
        && matches!(
            refuse_if_nonempty(mountpoint),
            Err(MountPreflightError::NotEmpty(_))
        )
}

/// Reports a refusal by a look at the mountpoint after the server answered.
#[cfg(target_os = "linux")]
fn refuse_late(config: &fuser::Config, error: &MountPreflightError) -> MountOutcome {
    if config.mount_options.contains(&fuser::MountOption::RW) {
        granary_client::op_failed(
            granary_client::OperationKind::Session,
            granary_client::FailureClass::Refused,
        );
    }
    crate::terminal::write_line(format_args!("gran mount: {error}"));
    MountOutcome::RuntimeFailure
}

/// Renders a failure to set up FUSE, attach to the kernel or bind the live
/// view of a writable mount.
#[cfg(any(test, target_os = "linux"))]
fn writable_attach_diagnostic(mountpoint: &Path, error: &dyn std::fmt::Display) -> String {
    crate::terminal::named_refusal_sentence(
        &format!(
            "GranaryFS could not attach the writable mount at {} ({error}), so check the FUSE device and mountpoint before retrying.",
            mountpoint.display()
        ),
        "WritableMountAttachFailed",
    )
}

/// Reports a writable startup refusal with the mount command's terminal prefix.
fn report_writable_start_error(
    error: &granary_client::WritableStartError,
    args: &MountArgs,
    connection: &MountConnection,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) {
    let diagnostic = writable_start_diagnostic(error, args, connection);
    report(format_args!("gran mount: {diagnostic}"));
}

/// Renders writable startup errors with a shell-quoted next command when available.
fn writable_start_diagnostic(
    error: &granary_client::WritableStartError,
    args: &MountArgs,
    connection: &MountConnection,
) -> String {
    use crate::terminal::{coordination_remedy, named_refusal_sentence};
    use granary_client::{CoordinationError, WritableStartError};
    use std::fmt::Write as _;

    let recovery = match error {
        WritableStartError::Coordination(
            error @ CoordinationError::RefusalReportsPending { writer },
        ) => coordination_remedy(error, None).map(|(sentence, _)| (*writer, sentence)),
        WritableStartError::CommitRecoveryRequired { writer } => Some((
            *writer,
            named_refusal_sentence(
                "A fenced commit needs to be settled before the saved file sync can finish.",
                error.name(),
            ),
        )),
        _ => None,
    };
    if let Some((writer, sentence)) = recovery {
        let command = crate::recover::recover_command(
            &args.logging,
            args.store_dir.as_deref(),
            &connection.volume,
            writer,
            &connection.endpoint,
            &connection.tls_pins,
            args.key_seed.as_deref(),
            args.credential.context.as_ref(),
            args.credential.certificate.as_deref(),
            args.credential.key.as_deref(),
            connection.root_key.as_slice(),
            args.construction_workspace_bytes,
            args.overlay_cap_bytes,
            false,
            false,
        );
        let next = command
            .unwrap_or_else(|input| crate::terminal::command_input_remedy("gran recover", input));
        return format!("{sentence}\n{next}");
    }

    if matches!(
        error,
        WritableStartError::Coordination(CoordinationError::Overlay(
            granary_client::OverlayError::CutOperationAcrossOwedCommit(
                granary_client::OwedCommitBlock::FileInUse
            )
        ))
    ) {
        let next = discovery_command(args, connection, true, None)
            .unwrap_or_else(|input| crate::terminal::command_input_remedy("gran mount", input));
        return format!("{error}\n{next}");
    }

    if error.name() == "SyncWorkspaceExhausted" {
        let (sentence, larger) =
            construction_workspace_diagnostic(args.construction_workspace_bytes);
        let mut diagnostic = format!("{}. {sentence}", error.name());
        if let Some(mib) = larger {
            let next =
                match mount_retry_command(args, connection, true, None, None, Some(mib), None) {
                    Ok(command) => {
                        if retry_needs_empty_mountpoint(args.force, &connection.mountpoint) {
                            diagnostic.push_str(" The retry needs an empty mountpoint.");
                        }
                        command
                    }
                    Err(input) => construction_workspace_input_remedy("gran mount", input, mib),
                };
            let _ = write!(diagnostic, "\n{next}");
        } else {
            diagnostic.push_str(" A read-only mount does not have this limit.");
        }
        return diagnostic;
    }

    let retry_notice = args.force.then_some("The retry needs an empty mountpoint.");
    if let Some(diagnostic) =
        crate::terminal::writable_store_diagnostic(error, "gran mount", retry_notice, |scope| {
            discovery_command(args, connection, true, scope)
        })
    {
        return diagnostic;
    }
    if let WritableStartError::MountpointMissing { path } = error {
        return missing_mountpoint_diagnostic(crate::terminal::one_line(&error.to_string()), path);
    }
    let WritableStartError::StoreRootMode { path, mode } = error else {
        return crate::terminal::one_line(&error.to_string());
    };
    let path_text = escaped_path(path.as_os_str().as_encoded_bytes());
    let mut diagnostic = format!(
        "{error}: store root \"{path_text}\" has mode {mode:04o}. A writable mount requires mode 0700"
    );
    if mode & 0o077 != 0 {
        diagnostic.push_str(" to protect unpublished file contents");
    }
    if path.parent().is_some_and(Path::is_absolute)
        && let Some(word) = shell_word(path.as_os_str())
    {
        let _ = write!(diagnostic, ". Run `chmod 700 {word}`");
    }
    diagnostic
}

#[cfg(any(test, target_os = "linux"))]
fn mount_status_line(
    command: &str,
    ending: Option<(Option<granary_client::ShutdownReport>, &Path)>,
    outcome: MountOutcome,
) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    let mut line = shutdown_status_line(command, ending)
        .unwrap_or_else(|| format!("{command}: read-only daemon ending"));
    if let Some((report, store)) = ending {
        match report {
            Some(report)
                if matches!(
                    report.outcome,
                    granary_client::ShutdownOutcome::Committed(_)
                        | granary_client::ShutdownOutcome::Clean
                ) =>
            {
                if matches!(report.outcome, granary_client::ShutdownOutcome::Clean) {
                    let _ = write!(line, " in {} ms", report.elapsed_ms);
                }
                let _ = write!(
                    line,
                    "; store {}; counts not reported",
                    escaped_path(store.as_os_str().as_bytes())
                );
            }
            None => line.push_str("; elapsed time and counts unknown"),
            _ => (),
        }
    }
    line.push_str(match outcome {
        MountOutcome::Clean => "; daemon ending clean (exit 0)",
        MountOutcome::RuntimeFailure | MountOutcome::Usage => {
            "; daemon session/cache ending was not clean (exit 1)"
        }
        MountOutcome::CacheCloseFailed => {
            "; daemon session/cache ending was not clean; cache failed or was not closed (exit 3)"
        }
        MountOutcome::Stopped => "; daemon stopped (exit 4)",
        MountOutcome::Fenced => "; daemon fenced (exit 5)",
    });
    line
}

/// Guarantees [`Exit::SessionEnded`] reaches the shutdown coordinator
/// even when the session thread's own closure PANICS instead of
/// returning normally. The guard sends the notification when it drops,
/// including during unwinding.
///
/// `mpsc::Receiver::recv()` returns `Err` only once EVERY `Sender` has
/// dropped. A bare `tx.send(Exit::SessionEnded)` written as a statement
/// AFTER `fuser_session.run()` never executes on an unwind — and the
/// armed stop-signal route holds a live `Sender`, so `recv()` can block
/// forever.
///
/// A `Drop` impl runs during an unwind too (unless the unwind strategy
/// is `panic = "abort"`, which this workspace does not set), so wrapping
/// the send in a guard's `Drop` sends it unconditionally, on every path
/// out of the closure — normal return OR panic — exactly once.
///
/// Portable and gate-free on purpose (unlike the daemon body that
/// constructs it): a real `mpsc::channel`, a real spawned thread and a
/// real panic are enough to prove this on every platform, with no
/// `fuser::Session` or kernel anywhere near the test.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "constructed only by run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own test constructs and drops it directly (via a real thread panic) on \
                  every platform, needing no fuser::Session/kernel anywhere near it"
    )
)]
struct SessionEndedGuard(std::sync::mpsc::Sender<Exit>);

impl Drop for SessionEndedGuard {
    fn drop(&mut self) {
        let _ = self.0.send(Exit::SessionEnded);
    }
}

/// Read the cache-close outcome even when the `Mutex` guarding it was
/// POISONED. `.lock().ok().and_then(...)`
/// silently answers `None` on a poisoned lock, indistinguishable from
/// "the mount never got as far as `destroy`", so a real cache-close
/// failure that happened to poison the mutex while being recorded would
/// exit 0 instead of 3 — silently losing the exit-status signal that the
/// cache failed to close cleanly. `PoisonError::into_inner()` recovers the guarded value
/// regardless of poisoning, so the last value written is read either
/// way.
///
/// Portable (plain `std::sync::Mutex`, no `fuser`/kernel involved), so
/// it is tested directly by deliberately poisoning a mutex on every
/// platform.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own test poisons a real Mutex directly on every platform, needing no \
                  fuser::Session/kernel anywhere near it"
    )
)]
fn read_cache_close_slot(
    slot: &std::sync::Mutex<Option<Result<(), String>>>,
) -> Option<Result<(), String>> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Record the cache-close outcome, recovering a POISONED slot rather
/// than skipping the write. The mirror of `read_cache_close_slot`, and
/// for the same reason: a slot left empty is indistinguishable from
/// "destroy never ran", which `mount_shutdown_outcome` reads as a clean
/// shutdown — so a lock poisoned by an unrelated panic would turn a real
/// close FAILURE into exit 0. The value is a plain `Option`, so a
/// poisoned mutex's contents are as usable as an unpoisoned one's.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from DaemonBackend::shutdown, itself target_os = \"linux\"-gated — \
                  this module's own test poisons a real Mutex directly on every platform, needing \
                  no fuser::Session/kernel anywhere near it"
    )
)]
fn write_cache_close_slot(
    slot: &std::sync::Mutex<Option<Result<(), String>>>,
    outcome: Result<(), String>,
) {
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(outcome);
}

// ---------------------------------------------------------- `gran mount`

/// Why [`mount_attempt_with_credentials`] refused before reaching the
/// platform-gated daemon tail. Writable startup failures can share a
/// variant even when their diagnostics differ. `cmd_mount` maps
/// every variant to the runtime-failure exit code described in `MOUNT_HELP`.
#[derive(Debug)]
pub(crate) enum MountRefusal {
    Writable,
    MetricsConfiguration,
    /// A feature-built `gran mount`
    /// REFUSES TO START without `--breakage`. This is a
    /// RUNTIME-start property, not a parse
    /// property, so it lives here — the ONE function both entry
    /// points converge on (`cmd_mount_gran` -> `parse_mount_gran` ->
    /// `cmd_mount` -> this function, unconditionally; `gran mount`
    /// -> `parse_mount` -> `cmd_mount` -> this function, same) —
    /// rather than duplicated per-parser or, worse, exposed as a
    /// second arming vocabulary through `mount.gran`'s `-o` options
    /// (rejected: that would have let a REAL fstab line arm a
    /// feature binary with no harness/caller check at all, widening
    /// the arming path to accept ordinary fstab input).
    #[cfg(feature = "conformance-breakage")]
    BreakageRequired,
    /// A set-ID `gran mount` invocation.
    /// Every credential-using command calls `set_id_refusal`. In
    /// `mount_attempt_with_credentials` it runs before any mount work
    /// (the helper's foreground check, preflight and `MountSession::open`);
    /// only a conformance-breakage build's `--breakage` refusal and
    /// `GRANARY_STDERR_PANIC` trigger run before it.
    SetIdExecution,
    /// `mount.gran` was invoked without its required `-o foreground`.
    MountGranForegroundRequired,
    Preflight(
        #[cfg_attr(
            not(test),
            expect(
                dead_code,
                reason = "the specific MountPreflightError is read only by this module's own \
                          tests (mount_attempt_calls_preflight_and_reports_which_refusal_fired) \
                          matching on it to prove WHICH pre-flight condition fired — a real \
                          `gran mount` invocation only needs to know a refusal happened at all, \
                          which the bounded terminal reporter already reported \
                          before constructing this variant"
            )
        )]
        MountPreflightError,
    ),
    ConfiguredName,
    NotRoot,
    ConfiguredVolume,
    ConfiguredCache,
    /// The preparation lock or guarded creation refused the default mountpoint.
    #[cfg(target_os = "linux")]
    PrepareMountpoint,
    CacheDirRequired,
    ResetFloorOpen,
    ResetFloorReset,
    ResetFloorClose,
    Store,
    SessionOpen,
    Snapshot,
}

fn manifest_prefetch_env_opt_out(lookup: impl FnOnce(&'static str) -> Option<OsString>) -> bool {
    // Temporary environment opt-out (#246).
    lookup("GRANARY_NO_MANIFEST_PREFETCH").as_deref() == Some(OsStr::new("1"))
}

/// Applies the read-only startup and sharing choices to one session open.
fn read_only_mount_options(
    args: &MountArgs,
    existing_cache_only: bool,
    lookup: impl FnOnce(&'static str) -> Option<OsString>,
) -> MountOpenOptions {
    MountOpenOptions {
        sharing: MountOptions {
            allow_other: args.allow_other,
            allow_root: false,
        },
        manifest_prefetch: !args.no_manifest_prefetch && !manifest_prefetch_env_opt_out(lookup),
        existing_cache_only,
        retryable_startup: args.wait_for_server,
    }
}

/// Check mount admission and preflight before starting the read-only or
/// writable lifecycle. Each startup gate reports its own diagnostic and
/// returns a typed [`MountRefusal`] to [`cmd_mount`].
///
/// `report` writes bounded diagnostics separately from the queued `log`.
/// After a stall, later warnings about other cards and settings are skipped.
/// Tests can inject a blocked destination without touching process stderr.
pub(crate) fn mount_attempt_with_credentials(
    margs: &MountArgs,
    credentials: &ProcessCredentials,
    log: &mut dyn granary_client::LocalReporter,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<MountOutcome, MountRefusal> {
    let system = granary_client::VolumeCards::system();
    let cards = if matches!(margs.target, MountTarget::Configured { at_boot: false, .. }) {
        crate::command::card::cards_for_user(system, credentials, std::env::var_os)
    } else {
        system
    };
    mount_attempt(
        margs,
        credentials,
        &cards,
        &boot::Places::system(),
        std::env::var_os,
        log,
        report,
    )
}

/// Loads the selected card before choosing the local mountpoint.
fn configured_mount(
    raw: &OsStr,
    mountpoint: Option<&Path>,
    euid: u32,
    cards: &granary_client::VolumeCards,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<(granary_client::ConfiguredVolume, MountConnection), MountRefusal> {
    let name =
        granary_client::ConfiguredVolume::parse(raw.as_encoded_bytes()).map_err(|error| {
            report(format_args!("gran mount: {error}"));
            MountRefusal::ConfiguredName
        })?;
    let loaded = crate::command::card::load_configured(cards, &name, "gran mount", report)
        .map_err(|error| {
            report(format_args!(
                "gran mount: {}",
                crate::command::card::refused_card(cards, &name, &error)
            ));
            MountRefusal::ConfiguredVolume
        })?;
    let mountpoint = match mountpoint {
        Some(path) => path.to_owned(),
        None if euid == 0 => Path::new("/gran").join(name.to_string()),
        None => {
            report(format_args!(
                "gran mount: a mountpoint is required for this user. Repeat your command with an \
                 empty directory of your own after {name}"
            ));
            return Err(MountRefusal::ConfiguredName);
        }
    };
    let card = loaded.card.card();
    let connection = MountConnection {
        volume: name.volume().clone(),
        mountpoint,
        endpoint: card.endpoint.clone(),
        tls_pins: card.pins.clone(),
        root_key: Some(card.publisher_key),
        manifest_root: None,
        trust_server: false,
        writable: false,
        card: Some(loaded.path),
    };
    Ok((name, connection))
}

/// Checks or prepares the default cache using the trusted base and a no-symlink suffix.
/// A waiting mount prepares the same path that passed the overlap check.
fn configured_cache(
    location: Option<&(PathBuf, PathBuf)>,
    selected: Option<&Path>,
    euid: u32,
    create: bool,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<PathBuf, MountRefusal> {
    let refuse = |cause: &str| {
        report(format_args!(
            "gran mount: {}. Repeat your command with --cache-dir and a missing or empty directory \
             of your own",
            crate::terminal::one_line(cause)
        ));
        MountRefusal::ConfiguredCache
    };
    let (base, suffix) =
        location.ok_or_else(|| refuse("HOME does not name an absolute directory"))?;
    let cache = base.join(suffix);
    let refuse_cache = |error: std::fmt::Arguments<'_>| {
        refuse(&format!(
            "the default cache {} cannot be used: {error}",
            cache.display()
        ))
    };
    let resolved_base;
    let base = if let Some(selected) = selected {
        resolved_base = crate::path_separation::canonicalize_existing(base)
            .map_err(|error| refuse_cache(format_args!("{}: {error}", base.display())))?;
        if let Err(error) = check_startup_path(
            selected,
            &resolved_base.join(suffix),
            "the default cache directory now leads elsewhere",
        ) {
            // Recover the ordinary refusal for a link without looking up its target.
            granary_client::check_private_cache(base, suffix, euid)
                .map_err(|error| refuse_cache(format_args!("{error}")))?;
            return Err(refuse(&error.to_string()));
        }
        &resolved_base
    } else {
        base
    };
    if create {
        granary_client::prepare_private_cache(base, suffix, euid)
    } else {
        granary_client::check_private_cache(base, suffix, euid).map(drop)
    }
    .map_err(|error| refuse_cache(format_args!("{error}")))?;
    Ok(selected.map_or(cache, Path::to_owned))
}

/// Selects the trusted start and directory suffix for the default cache.
pub(crate) fn configured_cache_location(
    euid: u32,
    lookup: impl Fn(&'static str) -> Option<OsString>,
) -> Option<(PathBuf, PathBuf)> {
    let home = || {
        lookup("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    if euid == 0 {
        Some((PathBuf::from("/var"), PathBuf::from("cache/granary")))
    } else if let Some(xdg) = lookup("XDG_CACHE_HOME")
        // Collecting the components drops every `.` one.
        .map(|path| Path::new(&path).components().collect::<PathBuf>())
        .filter(|path| path.is_absolute())
    {
        let base = home()
            .filter(|path| xdg.starts_with(path))
            .unwrap_or_else(|| PathBuf::from("/"));
        let suffix = xdg.strip_prefix(&base).ok()?.join("granary");
        Some((base, suffix))
    } else {
        home().map(|home| (home, PathBuf::from(".cache/granary")))
    }
}

/// Admits a mount before opening its connection.
#[expect(
    clippy::too_many_lines,
    reason = "admission, path checks and dispatch share one order for both mount entry points"
)]
fn mount_attempt(
    margs: &MountArgs,
    credentials: &ProcessCredentials,
    cards: &granary_client::VolumeCards,
    places: &boot::Places,
    lookup: impl Fn(&'static str) -> Option<OsString>,
    log: &mut dyn granary_client::LocalReporter,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<MountOutcome, MountRefusal> {
    // The ABSOLUTE first action
    // — ahead of even the set-ID check just below — a
    // feature-built `gran mount` REFUSES TO START without
    // `--breakage`. Refusing to start is a
    // runtime-start property, so it belongs here rather than in
    // either parser: this is the ONE function BOTH entry points
    // converge on (`gran mount` -> `parse_mount` -> `cmd_mount`
    // -> here; `mount.gran` -> `parse_mount_gran` -> `cmd_mount`
    // -> here, unconditionally — see `main`'s own dispatch and
    // `cmd_mount_gran`), so one check here covers both with no
    // per-parser duplication and no second arming vocabulary.
    #[cfg(feature = "conformance-breakage")]
    if margs.breakage.is_none() {
        report(format_args!(
            "gran mount: --breakage <name> is required: this binary was built with \
             conformance-breakage, which must never mount honestly. \
             Accepted: {}",
            granary_fuse::Breakage::ALL
                .iter()
                .map(|b| b.name())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        return Err(MountRefusal::BreakageRequired);
    }

    // Only an explicitly armed debug conformance binary can reach this trigger.
    // The panic is on the main thread, with the real hook already installed.
    #[cfg(feature = "conformance-breakage")]
    if std::env::var_os("GRANARY_STDERR_PANIC").as_deref() == Some(std::ffi::OsStr::new("1")) {
        crate::conformance_stderr_checkpoint("panic");
        std::panic::panic_any("stderr conformance panic");
    }

    // The first REMAINING action —
    // before the helper's foreground check, before any pre-flight, before any
    // side effect: a set-ID `gran mount` invocation, which mounts a
    // filesystem, is refused here. Every credential-using command
    // calls `set_id_refusal` at its own entry, and this is the
    // `gran mount` one.
    if let Some(e) = set_id_refusal(credentials) {
        if margs.metrics.configured() {
            granary_client::op_failed(
                granary_client::OperationKind::Session,
                granary_client::FailureClass::Refused,
            );
        }
        report(format_args!("gran mount: {e}"));
        return Err(MountRefusal::SetIdExecution);
    }

    if margs.mount_gran_missing_foreground {
        report(format_args!(
            "mount.gran: the foreground option is missing. Add foreground to the -o options because mount waits until unmount."
        ));
        return Err(MountRefusal::MountGranForegroundRequired);
    }

    let refuse_preflight = |error: MountPreflightError| {
        report(format_args!(
            "gran mount: {}",
            mount_preflight_diagnostic(&error, margs)
        ));
        MountRefusal::Preflight(error)
    };
    let mut configured;
    let mut at_boot = None;
    let mut preflight = MountpointPreflight::Resolve;
    #[cfg(target_os = "linux")]
    let mut prepare_mountpoint = None;
    let (connection, name) = match &margs.target {
        MountTarget::Explicit(connection) => (connection, None),
        MountTarget::Configured {
            name,
            mountpoint,
            at_boot: false,
        } => {
            configured =
                configured_mount(name, mountpoint.as_deref(), credentials.euid, cards, report)?;
            #[cfg(target_os = "linux")]
            let exists = if margs.target.uses_default_mountpoint() && credentials.euid == 0 {
                let volume = boot::BootVolume::new(places, &configured.0);
                volume.mountpoint().clone_into(&mut configured.1.mountpoint);
                // Check the table before looking at a possibly unresponsive mount.
                let exists = volume.check_mountpoint().map_err(refuse_preflight)?;
                if !exists {
                    preflight = MountpointPreflight::Missing;
                    prepare_mountpoint = Some(volume);
                }
                exists
            } else {
                true
            };
            #[cfg(not(target_os = "linux"))]
            let exists = true;
            if margs.wait_for_server && exists {
                // Use the selected path for admission, retries and the whole mount lifecycle.
                configured.1.mountpoint = resolve_startup_mountpoint(&configured.1.mountpoint)
                    .map_err(refuse_preflight)?;
                preflight = MountpointPreflight::Resolved;
            }
            (&configured.1, Some(&configured.0))
        }
        MountTarget::Configured { name, .. } => {
            if credentials.euid != 0 {
                report(format_args!(
                    "gran mount: {} is for root, as in the service gran-boot@",
                    boot::SYSTEMD_INSTANCE
                ));
                return Err(MountRefusal::NotRoot);
            }
            let mountpoint = places.mounts.join(name);
            configured =
                configured_mount(name, Some(&mountpoint), credentials.euid, cards, report)?;
            let volume = boot::BootVolume::new(places, &configured.0);
            // Nothing before this may touch the mountpoint, where a dead mount
            // can keep every caller waiting.
            if let Err(error) = volume.check() {
                report(format_args!("gran mount: {error}"));
                return Err(MountRefusal::Preflight(error));
            }
            at_boot = Some(volume);
            (&configured.1, Some(&configured.0))
        }
    };

    if connection.writable && manifest_prefetch_env_opt_out(&lookup) {
        granary_client::op_failed(
            granary_client::OperationKind::Session,
            granary_client::FailureClass::Refused,
        );
        report(format_args!(
            "gran mount: GRANARY_NO_MANIFEST_PREFETCH=1 is only for read-only mounts"
        ));
        return Err(MountRefusal::Writable);
    }

    let mut default_cache = None;
    let selected_cache = mount_preflight(
        &connection.mountpoint,
        margs.force,
        || {
            if let Some(cache) = &margs.cache_dir {
                return Some(Cow::Borrowed(cache.as_path()));
            }
            let name = name?;
            let (base, suffix) = if at_boot.is_some() {
                (places.caches.clone(), PathBuf::new())
            } else {
                configured_cache_location(credentials.euid, &lookup)?
            };
            let suffix = suffix.join(name.to_string());
            let cache = base.join(&suffix);
            default_cache = Some((base, suffix));
            Some(Cow::Owned(cache))
        },
        margs.store_dir.as_deref(),
        preflight,
    )
    .map_err(refuse_preflight)?;

    let metrics_config = margs.metrics.prepare(credentials.euid).map_err(|error| {
        report(format_args!("gran mount: {error}"));
        MountRefusal::MetricsConfiguration
    })?;

    if connection.writable {
        return writable_mount_attempt(margs, connection, credentials, metrics_config, log, report);
    }
    #[cfg(target_os = "linux")]
    let selected_cache = if let Some(volume) = prepare_mountpoint {
        if default_cache.is_some() {
            configured_cache(
                default_cache.as_ref(),
                selected_cache.as_deref(),
                credentials.euid,
                false,
                report,
            )?;
        }
        volume
            .prepare_mountpoint(places)
            .map_err(|error| match error {
                boot::PrepareError::Refused(error) => refuse_preflight(error),
                error => {
                    report(format_args!("gran mount: {error}"));
                    MountRefusal::PrepareMountpoint
                }
            })?;
        mount_preflight(
            &connection.mountpoint,
            margs.force,
            || {
                margs.cache_dir.as_deref().map(Cow::Borrowed).or_else(|| {
                    default_cache
                        .as_ref()
                        .map(|(base, suffix)| Cow::Owned(base.join(suffix)))
                })
            },
            None,
            MountpointPreflight::Resolved,
        )
        .map_err(refuse_preflight)?
    } else {
        selected_cache
    };
    let cache_dir = if at_boot.is_some() {
        // `BootVolume` checked it by its own rules. Nothing here creates it.
        default_cache
            .as_ref()
            .map(|(base, suffix)| base.join(suffix))
    } else if margs.cache_dir.is_none() && name.is_some() {
        Some(configured_cache(
            default_cache.as_ref(),
            selected_cache.as_deref(),
            credentials.euid,
            true,
            report,
        )?)
    } else {
        None
    };
    read_only_mount_attempt(
        margs,
        connection,
        name,
        selected_cache
            .as_deref()
            .or(margs.cache_dir.as_deref())
            .or(cache_dir.as_deref()),
        default_cache.as_ref(),
        at_boot.as_ref(),
        credentials,
        metrics_config,
        read_only_mount_options(margs, at_boot.is_some(), lookup),
        log,
        report,
    )
}

/// Checks the selected path before inspecting its directory, with the mount table checked first on Linux.
fn check_startup_mountpoint(mountpoint: &Path, force: bool) -> Result<(), MountPreflightError> {
    #[cfg(target_os = "linux")]
    mount_table::refuse_if_mounted_at(mountpoint, mountpoint)?;
    // Resolving the parent can still block if it now leads into a dead mount.
    check_startup_path(
        mountpoint,
        &resolve_startup_mountpoint(mountpoint)?,
        "the mountpoint now leads elsewhere",
    )?;
    check_mountpoint_directory(mountpoint)?;
    if !force {
        refuse_if_nonempty(mountpoint)?;
    }
    Ok(())
}

/// Refuses a startup path whose resolved form differs from the selected path.
fn check_startup_path(
    selected: &Path,
    resolved: &Path,
    detail: &str,
) -> Result<(), MountPreflightError> {
    if resolved != selected {
        return Err(MountPreflightError::Io {
            path: selected.to_owned(),
            detail: detail.to_owned(),
        });
    }
    Ok(())
}

/// Resolves a cache path without requiring its directory to exist.
fn resolve_startup_cache(path: &Path) -> Result<PathBuf, MountPreflightError> {
    crate::path_separation::canonicalize_for_nest_check(path).map_err(|error| {
        MountPreflightError::Io {
            path: path.to_owned(),
            detail: format!("cannot resolve the cache directory ({error})"),
        }
    })
}

/// Checks the selected cache before opening another session, preparing a default cache again.
fn check_startup_cache(
    cache_dir: &Path,
    default_cache: Option<&(PathBuf, PathBuf)>,
    euid: u32,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<(), MountRefusal> {
    if let Some(location) = default_cache {
        return configured_cache(Some(location), Some(cache_dir), euid, true, report).map(drop);
    }
    resolve_startup_cache(cache_dir)
        .and_then(|resolved| {
            check_startup_path(
                cache_dir,
                &resolved,
                "the cache directory now leads elsewhere",
            )
        })
        .map_err(|error| {
            report(format_args!("gran mount: {error}"));
            MountRefusal::Preflight(error)
        })
}

/// Resolves the mountpoint for a waiting mount and reports mount preflight errors.
fn resolve_startup_mountpoint(mountpoint: &Path) -> Result<PathBuf, MountPreflightError> {
    resolve_mountpoint(mountpoint).map_err(|error| {
        let detail = match error {
            MountpointResolutionError::Parent(ref parent, ref error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(parent)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return MountPreflightError::NotFound(mountpoint.to_owned());
            }
            MountpointResolutionError::NoFinalComponent(_) => {
                "cannot mount at a filesystem root or a path ending in `..`".to_owned()
            }
            MountpointResolutionError::Absolute(error) => {
                format!("could not resolve to an absolute mountpoint ({error})")
            }
            MountpointResolutionError::Parent(parent, error) => {
                format!(
                    "could not resolve the mountpoint's parent {} ({error})",
                    parent.display()
                )
            }
        };
        MountPreflightError::Io {
            path: mountpoint.to_owned(),
            detail,
        }
    })
}

/// Renders preflight refusals with guidance for configured volumes.
fn mount_preflight_diagnostic(error: &MountPreflightError, args: &MountArgs) -> String {
    if let MountPreflightError::RootNestsWithMountpoint {
        flag: "--cache-dir",
        root,
        mountpoint,
    } = error
        && args.cache_dir.is_none()
    {
        let next = if args.target.at_boot().is_some() {
            "Correct the link that leads there"
        } else {
            "Use another mountpoint or choose another folder with --cache-dir \
             (a new cache starts without saved minimum versions)"
        };
        return crate::terminal::one_line(&format!(
            "the default cache '{}' resolves to a path that overlaps mountpoint '{}'. {next}",
            root.display(),
            mountpoint.display()
        ));
    }
    if let MountPreflightError::RootResolutionFailed {
        flag: "--cache-dir",
        root,
        source,
        ..
    } = error
        && args.cache_dir.is_none()
    {
        let next = if args.target.at_boot().is_some() {
            ""
        } else {
            ". Choose another folder with --cache-dir (a new cache starts without saved minimum \
             versions)"
        };
        return crate::terminal::one_line(&format!(
            "cannot resolve the default cache '{}' ({source}){next}",
            root.display()
        ));
    }
    if let MountPreflightError::NotFound(path) = error
        && matches!(&args.target, MountTarget::Configured { .. })
    {
        return match args.target.at_boot() {
            Some(name) => format!("{error}. Run `gran prepare-mount {name}`"),
            None => missing_mountpoint_diagnostic(error.to_string(), path),
        };
    }
    #[cfg(target_os = "linux")]
    if let MountPreflightError::BootFolder(granary_client::BootFolderError::Unsafe { .. }) = error
        && args.target.uses_default_mountpoint()
    {
        return format!(
            "{error}. Correct the ownership or permissions of the default path, or use an explicit mountpoint"
        );
    }
    error.to_string()
}

/// Reports retained index counters without walking the cache or taking its writer lock.
fn report_cache_size(
    log: &mut dyn granary_client::LocalReporter,
    counters: Result<BundleCache, BundleRefusal>,
    size: CacheSize,
) {
    match counters {
        Ok(BundleCache::Writer {
            total_bytes,
            quota_bytes,
            ..
        }) => {
            let _delivery = writeln!(
                log,
                "gran mount: Cache uses {total_bytes} bytes, limit {quota_bytes} bytes."
            );
        }
        Ok(BundleCache::ReadOnlyDegraded) | Err(_) => {
            let _delivery = writeln!(
                log,
                "gran mount: Cache usage is unavailable, requested limit {} bytes.",
                size.bytes()
            );
        }
    }
}

/// Open the read-only HTTP session, build its snapshot, and hand it to the
/// Linux daemon.
#[expect(
    clippy::too_many_arguments,
    reason = "the resolved connection, cache, options and report destinations are independent startup inputs"
)]
#[expect(
    clippy::too_many_lines,
    reason = "ordered startup keeps the floor reset, session open, snapshot and kernel handoff visible"
)]
fn read_only_mount_attempt(
    margs: &MountArgs,
    connection: &MountConnection,
    name: Option<&granary_client::ConfiguredVolume>,
    cache_dir: Option<&Path>,
    default_cache: Option<&(PathBuf, PathBuf)>,
    at_boot: Option<&boot::BootVolume>,
    credentials: &ProcessCredentials,
    metrics_config: Option<granary_net::metrics_listener::Configuration>,
    options: MountOpenOptions,
    log: &mut dyn granary_client::LocalReporter,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<MountOutcome, MountRefusal> {
    let Some(cache_dir) = cache_dir else {
        #[cfg(feature = "conformance-breakage")]
        crate::conformance_stderr_checkpoint("cache-dir-refusal");
        report(format_args!(
            "gran mount: --cache-dir <path> is required — the mount's whole read path serves \
             through it for the life of the session"
        ));
        return Err(MountRefusal::CacheDirRequired);
    };

    let origin = cache_origin(
        &connection.endpoint,
        &connection.tls_pins,
        connection.root_key.as_ref(),
    );

    // `--reset-floor`: clears anchors/<volume>.mount and
    // NOTHING else, before the mount itself ever opens the SAME
    // directory as a second, held-open writer — `Cache::open` uses a
    // writer flock per directory, so this has to close cleanly before
    // `MountSession::open` opens it again just below.
    if margs.reset_floor {
        let refuse = |error: MountError| {
            report_read_only_mount_open_error(
                &error,
                margs,
                connection,
                name,
                cache_dir,
                options.manifest_prefetch,
                report,
            );
            Err(MountRefusal::ResetFloorOpen)
        };
        let open = if options.existing_cache_only {
            Cache::open_existing
        } else {
            Cache::open
        };
        match open(cache_dir, margs.cache_size.bytes(), &origin) {
            Ok(cache) if name.is_some() && cache.is_read_only_degraded() => {
                return refuse(MountError::DegradedCacheRefused);
            }
            Err(error) if name.is_some() => return refuse(MountError::Cache(error)),
            Ok(mut cache) => {
                let reset_result = cache.reset_mount_anchor(&connection.volume);
                let close_result = Cache::close(cache);
                if let Err(e) = reset_result {
                    report(format_args!("gran mount --reset-floor: {e}"));
                    return Err(MountRefusal::ResetFloorReset);
                }
                if let Err(e) = close_result {
                    report(format_args!("gran mount --reset-floor: cache close: {e}"));
                    return Err(MountRefusal::ResetFloorClose);
                }
            }
            Err(e) => {
                report(format_args!("gran mount --reset-floor: {e}"));
                return Err(MountRefusal::ResetFloorOpen);
            }
        }
    }

    let store = match HttpStore::new(
        &connection.endpoint,
        connection.tls_pins.clone(),
        &AmbientNetwork,
    ) {
        Ok(s) => s,
        Err(e) => {
            report(format_args!("gran mount: {e}"));
            return Err(MountRefusal::Store);
        }
    };
    let metrics =
        granary_client::ClientMetrics::new(&mut granary_net::secure_random::OsSecureRandom::new());
    // Each attempt's fresh pool shares this wire instrument.

    let wire_handle = store.wire_bytes();

    // The uid/gid every synthesised attribute reports (MOUNT_HELP: "The
    // invented uid and gid are PRESENTATION, not confidentiality") —
    // `--uid`/`--gid` when given, else this process's own effective
    // ids. `cmd_mount` snapshots them once. `mount_attempt_with_credentials`
    // uses that snapshot for the set-ID check before dispatching here.
    let policy = granary_vfs::AttrPolicy {
        uid: margs.uid.unwrap_or(credentials.euid),
        gid: margs.gid.unwrap_or(credentials.egid),
    };

    // >>> THE CALLER'S DESTINATION, NOT `std::io::stderr()`. <<< The library
    // takes `sink` as a PARAMETER precisely so the caller decides where its
    // one-shot reports land. Handing it a BLOCKING handle would put its
    // `writeln!`s into a real stderr, on the startup path, before the
    // kernel filesystem exists, where a peer who fills that pipe wedges
    // the mount. What the caller passes is threaded in, so a test
    // can supply a destination that never drains and watch this call return
    // anyway.
    let open = |facade, log: &mut dyn granary_client::LocalReporter| {
        MountSession::open(
            facade,
            connection.volume.clone(),
            connection.root_key.map(Box::new),
            connection.manifest_root,
            connection.trust_server,
            margs.seq,
            cache_dir,
            margs.cache_size.bytes(),
            &origin,
            options,
            log,
        )
    };
    let session = if let Some(name) = name.filter(|_| margs.wait_for_server) {
        use granary_client::{SyncRuntime as _, TokioSyncRuntime};
        let timer = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|error| {
                report(format_args!(
                    "gran mount: could not start the wait timer: {error}"
                ));
                MountRefusal::SessionOpen
            })?;
        let check = || {
            at_boot
                .map_or_else(
                    || check_startup_mountpoint(&connection.mountpoint, margs.force),
                    boot::BootVolume::check,
                )
                .map_err(|error| {
                    report(format_args!(
                        "gran mount: {}",
                        mount_preflight_diagnostic(&error, margs)
                    ));
                    MountRefusal::Preflight(error)
                })?;
            if at_boot.is_none() {
                check_startup_cache(cache_dir, default_cache, credentials.euid, report)?;
            }
            Ok(())
        };
        startup::wait_for_server(
            name,
            |log| {
                store
                    .with_metrics(metrics.clone())
                    .with_stop_on_tls_refusal(|facade| open(facade, log))
            },
            check,
            |pause| {
                #[cfg(target_os = "linux")]
                stop_signals::accept_startup_stops();
                #[cfg(all(test, target_os = "linux"))]
                if tests::wait_at_startup_barrier("GRANARY_TEST_STARTUP_PAUSE") {
                    return;
                }
                timer.block_on(async { TokioSyncRuntime.sleep(pause).await });
            },
            || TokioSyncRuntime.now(),
            &mut granary_core::rng::ProcessRng::default(),
            log,
        )?
    } else {
        open(store.with_metrics(metrics.clone()), log)
    };
    drop(store);
    let mut session = match session {
        Ok(s) => s,
        Err(e) => {
            report_read_only_mount_open_error(
                &e,
                margs,
                connection,
                name,
                cache_dir,
                options.manifest_prefetch,
                report,
            );
            return Err(MountRefusal::SessionOpen);
        }
    };
    // Read-only benchmark opt-in. An admitted probe can hold a server read
    // permit long enough to shed exact recovery. Recovery and retries share the
    // cooperative pair deadline, and verified pairs must finish before it.
    let touching_pairs = benchmark_touching_pairs();
    if touching_pairs {
        session.enable_benchmark_touching_pairs();
    }
    let source = name.map(ToString::to_string);
    let config = read_only_session_config(
        margs.allow_other,
        source.as_deref().unwrap_or("gran"),
        touching_pairs,
    );
    #[cfg(test)]
    tests::probe_mount_reads(&connection.mountpoint, &mut session, &config);
    // MountSession's retained record means a cached root and the
    // wire root disagreed at open, and the mount proceeded on the WIRE
    // bytes. `open`'s own one-shot sink write already told an operator
    // watching THIS invocation; `tracing` is what tells one watching
    // logs on a long-lived, daemonised mount instead.
    if session.equivocation().is_some() {
        granary_client::OperatorDiagnostic::gran_mount_a_cached_root_and_the_wire_root().emit();
    }
    let snapshot = prepared_read_only_snapshot(
        session.snapshot(policy),
        margs,
        connection,
        session.startup_sequence(),
        log,
        report,
    )?;
    report_cache_size(log, session.bundle_cache(), margs.cache_size);

    // The inode table's per-mount generation stamp (`GranaryFs::new`'s
    // own doc: distinct across remounts matters for e.g. NFS export).
    // Wall-clock seconds is not a proof of distinctness for two mounts
    // started in the same second, but the mount is a CLI-invoked,
    // by-hand operation with no such use case documented in
    // `docs/operating-a-mount.md`, so exact precision is not load-bearing here —
    // this is the same ambient-time seam `cmd_publish`'s own
    // identity/timestamp reads already use, at the CLI edge only.
    let generation = u64::try_from(WallClock.now().secs).unwrap_or(0);

    #[cfg(target_os = "linux")]
    {
        let export = metrics_export::start(metrics_config, &metrics);
        let support = if margs.support_bundle {
            let Some(context) = margs.read_only_support(connection) else {
                report(format_args!("gran mount: support producer unavailable"));
                return Err(MountRefusal::SessionOpen);
            };
            let Ok(roots) = resolve_support_roots([(RootRole::Cache, cache_dir.to_owned())]) else {
                report(format_args!("gran mount: support producer unavailable"));
                return Err(MountRefusal::SessionOpen);
            };
            Some(SupportOwners {
                context,
                metrics: session.metrics().cloned(),
                overlay: None,
                roots,
            })
        } else {
            None
        };
        let wire = MountWireSnapshot {
            config: margs.wire.clone(),
            handle: wire_handle,
            endpoint: connection.endpoint.clone(),
            pinned_seq: margs.seq,
        };
        // The content handle releases the adapter and cache locks before
        // downloading so the other workers can serve reads and metadata.
        let (read_stop, stopped) = tokio::sync::watch::channel(false);
        if let Err(reason) = session.set_read_stop(stopped) {
            report(format_args!("gran mount: {reason}"));
            return Err(MountRefusal::SessionOpen);
        }
        let status = mount_status(
            connection,
            name,
            Some((cache_dir, margs.cache_size)),
            session.watch(std::sync::Arc::new(WallClock)),
        );
        let reads = DaemonReads {
            stop: std::sync::Arc::new(read_stop),
            content: session.clone_read_content(),
        };
        let sharing_notice = mount_sharing_notice(margs, connection, name, credentials.euid);
        Ok(run_fuse_daemon::<MountSession<HttpStore>>(
            session,
            snapshot,
            generation,
            granary_fuse::MountWritability::ReadOnly,
            &connection.mountpoint,
            at_boot,
            &config,
            #[cfg(feature = "conformance-breakage")]
            margs.breakage,
            &wire,
            None,
            move || {
                if let Some(notice) = sharing_notice {
                    crate::terminal::write_line(format_args!("{notice}"));
                }
            },
            None,
            Some(reads),
            support,
            export,
            DaemonControl {
                owner: credentials.euid,
                mode: granary_core::mount_control::Mode::ReadOnly,
                status,
                arm_at_attachment: margs.wait_for_server,
                resolved_mountpoint: at_boot.is_none()
                    && (margs.wait_for_server || margs.target.uses_default_mountpoint()),
                force: margs.force,
            },
            stop_signals::arm,
            #[cfg(feature = "conformance-breakage")]
            log,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            session,
            snapshot,
            generation,
            config,
            wire_handle,
            metrics_config,
        );
        report(format_args!(
            "gran mount: FUSE mounts are Linux-only; this build was compiled for {} (fuser's \
             own macos-no-mount configuration makes Session::new fail at runtime here \
             regardless — this refusal names the reason instead of leaking that internal \
             error string)",
            std::env::consts::OS
        ));
        Ok(MountOutcome::RuntimeFailure)
    }
}

/// What the serving process will answer to `gran status`.
#[cfg(target_os = "linux")]
fn mount_status(
    connection: &MountConnection,
    name: Option<&granary_client::ConfiguredVolume>,
    cache: Option<(&Path, CacheSize)>,
    facts: Option<granary_client::MountFacts>,
) -> control::MountStatus {
    // The user who asks has another working directory.
    let cache = cache.map(|(path, size)| {
        (
            std::path::absolute(path).unwrap_or_else(|_| path.to_owned()),
            size.bytes(),
        )
    });
    control::MountStatus::new(
        WallClock.now().secs,
        name.map_or_else(
            || connection.volume.as_str().to_owned(),
            ToString::to_string,
        ),
        &connection.endpoint,
        &connection.tls_pins,
        connection.root_key,
        cache.as_ref().map(|(path, limit)| (path.as_path(), *limit)),
        facts,
    )
}

/// Reports how to select the mounted publication again, then returns its snapshot.
fn prepared_read_only_snapshot(
    snapshot: Result<Snapshot, SnapshotError>,
    args: &MountArgs,
    connection: &MountConnection,
    seq: u64,
    log: &mut dyn granary_client::LocalReporter,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<Snapshot, MountRefusal> {
    let snapshot = snapshot.map_err(|error| {
        report(format_args!("gran mount: {error}"));
        MountRefusal::Snapshot
    })?;
    let unmount = shell_word(connection.mountpoint.as_os_str()).map_or_else(
        || "run `gran umount` with your mountpoint".to_owned(),
        |mountpoint| format!("run `gran umount {mountpoint}`"),
    );
    // Use the receipt queue so these three lines reach the sink in order.
    if args.seq.is_some() {
        let _delivery = writeln!(
            log,
            "gran mount: Publication {seq} was selected for this mount. To stop it, close files, \
             leave the mount directory and {unmount} from another terminal. \
             After a clean stop, your original mount command selects {seq} again."
        );
    } else if connection.manifest_root.is_some() {
        let _delivery = writeln!(
            log,
            "gran mount: The tree with your requested manifest digest was selected for this mount. \
             To stop it, close files, leave the mount directory and {unmount} \
             from another terminal. After a clean stop, add `--seq {seq}` to your original command \
             to select this numbered publication and check the same digest."
        );
    } else {
        let _delivery = writeln!(
            log,
            "gran mount: If startup succeeds, this mount will serve publication {seq} until you \
             unmount it. To see a later publication, close files and leave the mount directory, \
             then {unmount} from another terminal. After a clean stop, repeat \
             your original mount command. To select publication {seq} by number, repeat it with \
             `--seq {seq}`."
        );
    }
    Ok(snapshot)
}

/// Advises root how to share a verified, private snapshot after manual attachment.
#[cfg(any(test, target_os = "linux"))]
fn mount_sharing_notice(
    args: &MountArgs,
    connection: &MountConnection,
    name: Option<&granary_client::ConfiguredVolume>,
    euid: u32,
) -> Option<String> {
    let name = name?;
    if euid != 0
        || !args.target.uses_default_mountpoint()
        || connection.writable
        || connection.root_key.is_none()
        || args.allow_other
    {
        return None;
    }
    let command = sharing_mount_command(args, name);
    let advice = command.map_or_else(
        || "use `--allow-other` on your next mount".to_owned(),
        |command| format!("run `{command}`"),
    );
    Some(format!(
        "Only root can read this mount. To let every local user read the entire volume and run \
         its programs, unmount it and {advice}."
    ))
}

/// Renders the same manual mount with sharing if its options are safe to repeat.
#[cfg(any(test, target_os = "linux"))]
fn sharing_mount_command(
    args: &MountArgs,
    name: &granary_client::ConfiguredVolume,
) -> Option<String> {
    use std::fmt::Write as _;

    // Resetting the floor changes trust state. Logging can name private files.
    if args.reset_floor || args.logging.has_log_file_options() {
        return None;
    }
    let mut command = args.logging.command("mount").ok()?;
    // A validated configured name contains only shell-safe characters.
    let _ = write!(command, " {name}");
    for (flag, value) in &args.retry_flags {
        // An explicit cache path can resolve elsewhere on replay. A wire snapshot
        // needs a fresh destination, and metrics can name private credential files.
        if !matches!(
            flag.as_str(),
            "--cache-size"
                | "--foreground"
                | "--no-manifest-prefetch"
                | "--support-bundle"
                | "--uid"
                | "--gid"
                | "--wait-for-server"
        ) {
            return None;
        }
        append_mount_option(&mut command, flag, value.as_deref())?;
    }
    if let Some(seq) = args.seq {
        append_mount_option(&mut command, "--seq", Some(OsStr::new(&seq.to_string())))?;
    }
    if args.force {
        command.push_str(" --force");
    }
    command.push_str(" --allow-other");
    Some(command)
}

/// Appends a known mount flag and its value if the value fits on one shell line.
fn append_mount_option(command: &mut String, flag: &str, value: Option<&OsStr>) -> Option<()> {
    let word = match value {
        Some(value) => Some(shell_word(value)?),
        None => None,
    };
    command.push(' ');
    command.push_str(flag);
    if let Some(word) = word {
        command.push(' ');
        command.push_str(&word);
    }
    Some(())
}

/// Renders mount discovery or a writable retry with an optional recorded scope.
fn discovery_command<'a>(
    args: &'a MountArgs,
    connection: &MountConnection,
    manifest_prefetch: bool,
    recorded: Option<(
        &str,
        &[SpkiPin],
        &granary_client::publication_config::CredentialContext,
    )>,
) -> Result<String, &'a str> {
    mount_retry_command(
        args,
        connection,
        manifest_prefetch,
        recorded,
        None,
        None,
        None,
    )
}

/// Renders a mount retry with an optional replacement cache, workspace size or exact sequence.
fn mount_retry_command<'a>(
    args: &'a MountArgs,
    connection: &MountConnection,
    manifest_prefetch: bool,
    recorded: Option<(
        &str,
        &[SpkiPin],
        &granary_client::publication_config::CredentialContext,
    )>,
    replacement_cache: Option<&Path>,
    workspace_mib: Option<u64>,
    seq: Option<u64>,
) -> Result<String, &'a str> {
    let (name, endpoint) = match &args.target {
        MountTarget::Explicit(_) => {
            let endpoint =
                recorded.map_or(connection.endpoint.as_str(), |(endpoint, _, _)| endpoint);
            let endpoint = granary_net::endpoint::check_base(endpoint).map_err(|_| "--endpoint")?;
            (connection.volume.as_str(), Some(endpoint))
        }
        MountTarget::Configured { name, .. } => (name.to_str().ok_or("the volume")?, None),
    };
    let mut command = args.logging.command("mount")?;
    let mut operands = shell_word(OsStr::new(name)).ok_or("the volume")?;
    let has_mountpoint = !matches!(
        &args.target,
        MountTarget::Configured {
            mountpoint: None,
            ..
        }
    );
    let needs_delimiter = has_mountpoint
        && connection
            .mountpoint
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(b"-");
    if has_mountpoint {
        operands.push(' ');
        operands
            .push_str(&shell_word(connection.mountpoint.as_os_str()).ok_or("the mountpoint path")?);
    }
    if !needs_delimiter {
        command.push(' ');
        command.push_str(&operands);
    }
    if let Some(endpoint) = endpoint {
        command.push_str(" --endpoint ");
        command.push_str(&shell_word(OsStr::new(endpoint)).ok_or("--endpoint")?);
    }
    if let Some((_, pins, _)) = recorded {
        for pin in pins {
            command.push_str(" --pin ");
            let pin = render_tls_pin(pin);
            command.push_str(&shell_word(OsStr::new(&pin)).ok_or("--pin")?);
        }
    }
    let mut has_context = false;
    for (flag, value) in &args.retry_flags {
        if flag == "--foreground" || (replacement_cache.is_some() && flag == "--cache-dir") {
            continue;
        }
        let value = match (flag.as_str(), recorded) {
            ("--pin", Some(_)) => continue,
            ("--construction-workspace-mib", _) if workspace_mib.is_some() => continue,
            ("--credential-context", Some((_, _, context))) => {
                has_context = true;
                Some(OsStr::new(context.as_str()))
            }
            _ => value.as_deref(),
        };
        append_mount_option(&mut command, flag, value).ok_or(flag.as_str())?;
    }
    if !has_context && let Some((_, _, context)) = recorded {
        command.push_str(" --credential-context ");
        command.push_str(&shell_word(OsStr::new(context.as_str())).ok_or("--credential-context")?);
    }
    if let Some(mib) = workspace_mib {
        command.push_str(" --construction-workspace-mib ");
        command.push_str(
            &shell_word(OsStr::new(&mib.to_string())).ok_or("--construction-workspace-mib")?,
        );
    }
    if !manifest_prefetch && !args.no_manifest_prefetch {
        command.push_str(" --no-manifest-prefetch");
    }
    if let Some(cache) = replacement_cache {
        command.push_str(" --cache-dir ");
        command.push_str(&shell_word(cache.as_os_str()).ok_or("--cache-dir")?);
    }
    if let Some(seq) = seq {
        command.push_str(" --seq ");
        command.push_str(&seq.to_string());
    }
    if needs_delimiter {
        command.push_str(" -- ");
        command.push_str(&operands);
    }
    Ok(command)
}

/// Completes "repeat your command with" where only the operator knows the number.
const TRUSTED_SEQ: &str = "--seq, followed by the sequence from a trusted release record";

/// Says how to check the installed card when a cache belongs to other settings.
fn compare_card(card: &Path) -> String {
    shell_word(card.as_os_str()).map_or_else(
        || "compare the installed card with the card its publisher gives out".to_owned(),
        |word| {
            format!(
                "run `cat -- {word}` and compare the result with the card its publisher gives out"
            )
        },
    )
}

/// Quotes the selected replacement cache for terminal advice.
fn new_cache_words(replacement: &Path) -> Option<String> {
    let word = shell_word(replacement.as_os_str())?;
    Some(format!("--cache-dir {word}"))
}

const ANOTHER_CACHE: &str = "another --cache-dir";
const WHEN_MOUNTPOINT_READY: &str = "when the mountpoint is ready";

/// What `gran mount` advises when the cache of a configured volume belongs to
/// other settings, for a command that is not a mount itself.
pub(crate) fn mount_with_new_cache(
    volume: &granary_client::ConfiguredVolume,
    card: &Path,
    cache_dir: &Path,
) -> String {
    let cache_words = free_cache_beside(cache_dir, None)
        .as_deref()
        .and_then(new_cache_words);
    let cache_words = cache_words.as_deref().unwrap_or(ANOTHER_CACHE);
    format!(
        "{}. If it is right, mount the volume with a new cache: run `gran mount {volume}` with \
         {cache_words} and {TRUSTED_SEQ}. If you are not root, also give it an empty directory.",
        compare_card(card)
    )
}

/// The cause and the next step where a mount at boot needs its cache for itself
/// or a new one. It takes no --cache-dir. `seq` is what the operator gave.
fn boot_cache_refusal(
    error: &MountError,
    name: &str,
    seq: Option<u64>,
    card: &Path,
    cache_dir: &Path,
    mountpoint: &Path,
) -> Option<(String, String)> {
    let shown = cache_dir.display();
    match error {
        MountError::DegradedCacheRefused => Some((
            format!(
                "{shown}: another process is using this cache. You can use it again after that \
                 process has ended"
            ),
            format!(
                "the process can be a mount of this volume or another `gran` command. To see the \
                 mounts, run `findmnt --source {name}`. If one of them uses this cache, stop it \
                 with gran umount. Then repeat your command."
            ),
        )),
        MountError::Cache(error) if error.is_marker_mismatch() => {
            let words = |path: &Path| shell_word(path.as_os_str());
            let aside = free_cache_beside(cache_dir, Some(mountpoint));
            let new_cache = match words(cache_dir).zip(aside.as_deref().and_then(words)) {
                Some((cache, aside)) => format!(
                    "run `mv -nT -- {cache} {aside}` as root. It can end without an error and \
                     without a move, so go on only if the old directory is gone from its place"
                ),
                None => "give the old cache another name".to_owned(),
            };
            let repeat = match seq {
                Some(_) => "repeat your command".to_owned(),
                None => format!("repeat your command with {TRUSTED_SEQ}"),
            };
            Some((
                format!("{shown}: {}", error.unquoted()),
                format!(
                    "{}. If it is right, {new_cache}. Then run `gran prepare-mount {name}` as \
                     root and {repeat}. Keep the old cache, because it holds the saved minimum.",
                    compare_card(card)
                ),
            ))
        }
        _ => None,
    }
}

/// Finds a missing sibling for a new cache without probing the mountpoint.
/// The dot in its name keeps it apart from the default cache of every volume.
fn free_cache_beside(cache_dir: &Path, mountpoint: Option<&Path>) -> Option<PathBuf> {
    let name = cache_dir.file_name()?;
    if !granary_client::can_create_in(cache_dir.parent()?) {
        return None;
    }
    let resolved_mountpoint = mountpoint.and_then(|path| resolve_mountpoint(path).ok());
    let resolved_cache = mountpoint.and_then(|_| resolve_mountpoint(cache_dir).ok());
    (2..100).find_map(|number| {
        let mut name = name.to_owned();
        name.push(format!(".{number}"));
        let path = cache_dir.with_file_name(&name);
        if mountpoint == Some(path.as_path())
            || resolved_mountpoint
                .as_ref()
                .zip(resolved_cache.as_ref())
                .is_some_and(|(target, cache)| target == &cache.with_file_name(name))
        {
            return None;
        }
        std::fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            .then_some(path)
    })
}

/// Renders a busy-cache retry that keeps the sequence the operator chose.
fn busy_cache_retry(
    args: &MountArgs,
    connection: &MountConnection,
    manifest_prefetch: bool,
    replacement: &Path,
) -> Option<String> {
    // A replacement cache has no saved minimum. Reuse only an explicit sequence.
    let seq = args.seq?;
    let command = mount_retry_command(
        args,
        connection,
        manifest_prefetch,
        None,
        Some(replacement),
        None,
        Some(seq),
    )
    .ok()?;
    let omitted = match (args.force, args.reset_floor) {
        (false, false) => "",
        (true, false) => " It leaves out --force. Add it again if you still want it.",
        (false, true) => " It leaves out --reset-floor. Add it again if you still want it.",
        (true, true) => {
            " It leaves out --force and --reset-floor. Add them again if you still want them."
        }
    };
    let when = if args.force && args.wait_for_server && args.target.at_boot().is_none() {
        // The mountpoint may have changed while waiting, including to an unresponsive mount.
        WHEN_MOUNTPOINT_READY
    } else if retry_needs_empty_mountpoint(args.force, &connection.mountpoint) {
        "the retry needs an empty mountpoint. Once it is empty"
    } else {
        "to start now"
    };
    Some(format!("{when}, run `{command}`.{omitted}"))
}

/// Reports why a read-only mount did not open, and what the operator can do next.
fn report_read_only_mount_open_error(
    error: &MountError,
    args: &MountArgs,
    connection: &MountConnection,
    name: Option<&granary_client::ConfiguredVolume>,
    cache_dir: &Path,
    manifest_prefetch: bool,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) {
    if let (Some(seq), MountError::Resolve(granary_client::ResolveError::NoHead)) =
        (args.seq, error)
    {
        let message = crate::unavailable_version_message(&connection.volume, name, seq);
        report(format_args!("gran mount: {message}"));
        return;
    }
    let report_lines = |cause: &str, next: Option<&str>| {
        report(format_args!(
            "gran mount: {}",
            crate::terminal::one_line(cause)
        ));
        if let Some(next) = next {
            report(format_args!("gran mount: {next}"));
        }
    };
    if let Some(card) = &connection.card {
        if let Some((cause, next)) = args.target.at_boot().and_then(|name| {
            boot_cache_refusal(
                error,
                name,
                args.seq,
                card,
                cache_dir,
                &connection.mountpoint,
            )
        }) {
            return report_lines(&cause, Some(&next));
        }
        let shown = cache_dir.display();
        let new_cache = free_cache_beside(cache_dir, Some(&connection.mountpoint));
        let cache_words = new_cache.as_deref().and_then(new_cache_words);
        let cache_words = cache_words.as_deref().unwrap_or(ANOTHER_CACHE);
        let (cause, next) = match error {
            MountError::DegradedCacheRefused => {
                let next = new_cache
                    .as_deref()
                    .and_then(|cache| busy_cache_retry(args, connection, manifest_prefetch, cache))
                    .unwrap_or_else(|| {
                        let seq = args.seq.map_or(TRUSTED_SEQ, |_| "the same --seq");
                        let when = if args.force
                            && args.wait_for_server
                            && args.target.at_boot().is_none()
                        {
                            WHEN_MOUNTPOINT_READY
                        } else {
                            "to start now"
                        };
                        format!("{when}, repeat your command with {cache_words} and {seq}.")
                    });
                (
                    format!(
                        "{shown}: another process is using this cache. You can use it again \
                         after that process has ended. A new cache has no saved minimum."
                    ),
                    Some(next),
                )
            }
            MountError::Cache(error) => (
                format!("{shown}: {}", error.unquoted()),
                error.is_marker_mismatch().then(|| {
                    format!(
                        "{}. If it is right, repeat your command with {cache_words} \
                         and {TRUSTED_SEQ}.",
                        compare_card(card)
                    )
                }),
            ),
            MountError::StaleHead { .. } => (
                error.to_string(),
                Some(format!("repeat your command with {TRUSTED_SEQ}.")),
            ),
            error => (error.to_string(), None),
        };
        return report_lines(&cause, next.as_deref());
    }
    let MountError::StaleHead { .. } = error else {
        report(format_args!("gran mount: {error}"));
        return;
    };
    let trust = if connection.trust_server {
        "The pinned server supplies the root at that sequence."
    } else {
        "The root must pass publisher signature verification."
    };
    if let Ok(command) = discovery_command(args, connection, manifest_prefetch, None) {
        report(format_args!(
            "gran mount: {error} To mount a sequence you selected, add {TRUSTED_SEQ}. For a confirmed poisoned \
             floor, have the store operator remove the offending root before clearing any saved \
             minimum. `--reset-floor` affects only the mount-private minimum. See ‘If a mount \
             refuses to start with StaleHead’ in Operating a mount. To retry discovery after the \
             store and any affected floor are repaired, run `{command}`. {trust}"
        ));
    } else {
        report(format_args!(
            "gran mount: {error} Run `gran help mount`. Repeat your original mount command with \
             `--seq` and the sequence you selected. Omit `--reset-floor` and `--force`. {trust}"
        ));
    }
}

/// `--commit-on-sync` selects the published profile; without it a writable
/// mount keeps the durable-prepared default.
fn sync_profile(args: &MountArgs) -> granary_client::SyncProfile {
    if args.commit_on_sync {
        granary_client::SyncProfile::Published
    } else {
        granary_client::SyncProfile::DurablePrepared
    }
}

/// Starts and serves the writable mount after the native preflight.
#[expect(
    clippy::too_many_lines,
    reason = "ordered startup keeps admission, engine attachment and kernel handoff visible"
)]
fn writable_mount_attempt(
    args: &MountArgs,
    connection: &MountConnection,
    credentials: &ProcessCredentials,
    metrics_config: Option<granary_net::metrics_listener::Configuration>,
    log: &mut dyn granary_client::LocalReporter,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<MountOutcome, MountRefusal> {
    use granary_client::{WritableStart, start_writable};
    let scope = args
        .credential
        .context
        .as_ref()
        .map(|context| {
            granary_client::publication_config::publication_scope(
                &connection.endpoint,
                &connection.tls_pins,
                context,
            )
        })
        .transpose()
        .map_err(|error| {
            granary_client::op_failed(
                granary_client::OperationKind::Session,
                granary_client::FailureClass::Refused,
            );
            report(format_args!(
                "gran mount: WritableScopeRefused: --endpoint, --pin and --credential-context do \
                 not form a valid scope: {}",
                crate::terminal::one_line(&error.to_string())
            ));
            MountRefusal::Writable
        })?;
    let input = WritableStart {
        contention_threshold: args.contention_threshold,
        construction_workspace_bytes: args.construction_workspace_bytes,
        overlay_cap_bytes: args.overlay_cap_bytes,
        volume: connection.volume.clone(),
        process: granary_client::WritableProcess {
            ruid: credentials.ruid,
            rgid: credentials.rgid,
            egid: credentials.egid,
            set_id_tainted: credentials.set_id_tainted,
        },
        force: args.force,
        mountpoint: &connection.mountpoint,
        root_key: connection.root_key,
        manifest_root: connection.manifest_root,
        trust_server: connection.trust_server,
        options: MountOptions {
            allow_other: args.allow_other,
            allow_root: false,
        },
        seq: args.seq,
        seed: args.key_seed.as_deref(),
        certificate: args.credential.certificate.as_deref(),
        credential_key: args.credential.key.as_deref(),
        scope,
        store: args.store_dir.as_deref(),
        acknowledge_missing_commit: args.acknowledge_missing_commit,
        cache: args.cache_dir.as_deref(),
        cache_origin: cache_origin(
            &connection.endpoint,
            &connection.tls_pins,
            connection.root_key.as_ref(),
        ),
        cache_quota: args.cache_size.bytes(),
        reset_floor: args.reset_floor,
        policy: granary_vfs::AttrPolicy {
            uid: args.uid.unwrap_or(credentials.euid),
            gid: args.gid.unwrap_or(credentials.egid),
        },
        euid: credentials.euid,
        sync_profile: sync_profile(args),
        view: args.view,
    };
    let proof = start_writable(
        &input,
        &WallClock,
        &mut granary_core::rng::ProcessRng::new(),
        &mut granary_net::secure_random::OsSecureRandom::new(),
        log,
    );
    let proof = match proof {
        Ok(proof) => proof,
        Err(error) => {
            report_writable_start_error(&error, args, connection, report);
            return Err(MountRefusal::Writable);
        }
    };
    #[cfg(target_os = "linux")]
    let wire_handle = proof.wire_bytes();
    let attachment = proof.attach();
    report_cache_size(log, attachment.backend.bundle_cache(), args.cache_size);
    #[cfg(target_os = "linux")]
    {
        let mut attachment = attachment;
        attachment.set_shutdown_bound(std::time::Duration::from_secs(args.shutdown_bound.into()));
        let status = mount_status(
            connection,
            None,
            args.cache_dir
                .as_deref()
                .map(|cache| (cache, args.cache_size)),
            attachment.watch(std::sync::Arc::new(WallClock)),
        );
        let _sync_runtime = attachment
            .start_sync(std::sync::Arc::new(WallClock))
            .map_err(|error| {
                report_writable_start_error(&error, args, connection, report);
                MountRefusal::Writable
            })?;
        let export = if let Some(config) = metrics_config {
            let (metrics, _) = attachment.bundle_handles();
            let Some(metrics) = metrics else {
                granary_client::op_failed(
                    granary_client::OperationKind::Session,
                    granary_client::FailureClass::Internal,
                );
                report(format_args!("gran mount: metrics store unavailable"));
                return Err(MountRefusal::MetricsConfiguration);
            };
            metrics_export::start(Some(config), &metrics)
        } else {
            None
        };
        let support = if args.support_bundle {
            let Some(context) = args.support_context.clone() else {
                report(format_args!("gran mount: support producer unavailable"));
                return Err(MountRefusal::Writable);
            };
            let (metrics, overlay) = attachment.bundle_handles();
            let mut roots = Vec::new();
            if let Some(cache) = &args.cache_dir {
                roots.push((RootRole::Cache, cache.clone()));
            }
            if let Some(store) = &args.store_dir {
                roots.push((RootRole::Overlay, store.join("overlay")));
                roots.push((RootRole::Store, store.clone()));
            }
            let Ok(roots) = resolve_support_roots(roots) else {
                report(format_args!("gran mount: support producer unavailable"));
                return Err(MountRefusal::Writable);
            };
            Some(SupportOwners {
                context,
                metrics,
                overlay: Some(overlay),
                roots,
            })
        } else {
            None
        };
        let wire = MountWireSnapshot {
            config: args.wire.clone(),
            handle: wire_handle,
            endpoint: connection.endpoint.clone(),
            pinned_seq: None,
        };
        // `start_writable` refuses a writable mount without a store, so a
        // started engine always has one to name.
        let stop = attachment
            .shutdown_handle()
            .zip(args.store_dir.as_deref())
            .map(|(handle, store)| {
                (
                    std::sync::Arc::new(handle) as std::sync::Arc<dyn DaemonStop>,
                    store,
                )
            });
        // Every later landing installs as the view this daemon serves.
        let start_report = attachment.backend.reserve_start_report();
        let bind = attachment
            .backend
            .take_view_binding()
            .map(|binding| Box::new(move |view| binding.bind(view, daemon_session)) as BindView<_>);
        Ok(run_fuse_daemon(
            attachment.backend,
            attachment.snapshot,
            u64::try_from(WallClock.now().secs).unwrap_or(0),
            granary_fuse::MountWritability::Writable,
            &connection.mountpoint,
            None,
            &attachment.config,
            #[cfg(feature = "conformance-breakage")]
            args.breakage,
            &wire,
            bind,
            start_report,
            stop,
            None,
            support,
            export,
            DaemonControl {
                owner: credentials.euid,
                mode: granary_core::mount_control::Mode::Writable {
                    bound_seconds: args.shutdown_bound,
                    store: {
                        use std::os::unix::ffi::OsStrExt as _;
                        args.store_dir
                            .as_deref()
                            .map(|store| store.as_os_str().as_bytes().to_vec())
                            .unwrap_or_default()
                    },
                },
                status,
                arm_at_attachment: false,
                resolved_mountpoint: false,
                force: args.force,
            },
            stop_signals::arm,
            #[cfg(feature = "conformance-breakage")]
            log,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((attachment, metrics_config));
        report(format_args!("gran mount: WritablePlatformUnsupported"));
        Err(MountRefusal::Writable)
    }
}

/// Snapshot process credentials once, run mount startup, and map its result to
/// the exit code specified by `MOUNT_HELP`.
pub(crate) fn cmd_mount(
    margs: &MountArgs,
    log: &mut dyn granary_client::LocalReporter,
) -> ExitCode {
    let credentials = process_credentials();
    match mount_attempt_with_credentials(margs, &credentials, log, &crate::terminal::write_line) {
        Ok(outcome) => mount_exit_code(outcome),
        Err(MountRefusal::ConfiguredName) => ExitCode::from(2),
        Err(_) => mount_exit_code(MountOutcome::RuntimeFailure),
    }
}

// -------------------------------------------------------- `gran umount`

/// Ask the owner daemon for its settled shutdown, session and cache result.
/// For mounts with source `gran`, root crossing uids detaches only, and
/// a verified pre-Stop absent/refused endpoint permits emergency detach.
/// For these, a lost receipt after Stop never authorizes another detach or
/// connection. For a mount by name, `dead_mount::remove` runs after any missing
/// answer, also after Stop, and decides on the evidence that it checks.
///
/// The caller supplies a nonblocking reporting sink in production; tests inject
/// a sink to observe set-ID and non-Linux refusals. Credentials are sampled once.
pub(crate) fn cmd_umount(mountpoint: &Path, err: &mut dyn std::io::Write) -> ExitCode {
    let credentials = process_credentials();
    cmd_umount_with_credentials(mountpoint, &credentials, err)
}

/// See [`cmd_umount`]'s own doc. The set-ID refusal is this function's
/// FIRST action — before the platform split, before any pre-flight,
/// before any side effect — and, unlike every diagnostic below it, is
/// written to the `err` SINK rather than `eprintln!`'d directly: that
/// sink is a parameter precisely so a test can assert what was written,
/// which an inline `eprintln!` literal is not.
fn cmd_umount_with_credentials(
    mountpoint: &Path,
    credentials: &ProcessCredentials,
    err: &mut dyn std::io::Write,
) -> ExitCode {
    if let Some(e) = set_id_refusal(credentials) {
        let _ = writeln!(err, "gran umount: {e}");
        return mount_exit_code(MountOutcome::RuntimeFailure);
    }
    #[cfg(target_os = "linux")]
    {
        let _ = err;
        mount_exit_code(cmd_umount_linux(mountpoint, credentials.euid))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mountpoint;
        let _ = writeln!(
            err,
            "gran umount: not supported on {} — nix::mount::umount2 does not exist here; gran \
             umount is a Linux-only verb (this build's gran mount refuses to mount here for the \
             same reason)",
            std::env::consts::OS
        );
        mount_exit_code(MountOutcome::RuntimeFailure)
    }
}

/// Why a mountpoint could not be resolved for verification: the operator
/// text, and the closed class the telemetry diagnostic reports instead of it.
#[derive(Debug, PartialEq, Eq)]
struct VerifyRefusal {
    class: granary_client::FailureClass,
    message: String,
}
impl VerifyRefusal {
    fn io(message: String) -> Self {
        Self {
            class: granary_client::FailureClass::Io,
            message,
        }
    }
}
impl std::fmt::Display for VerifyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The closed class of a failed lazy detach, derived from the error.
#[cfg(target_os = "linux")]
fn detach_failure_class(error: &granary_fuse::UnmountError) -> granary_client::FailureClass {
    use granary_client::FailureClass;
    use granary_fuse::UnmountError;
    match error {
        UnmountError::TargetCheck(_)
        | UnmountError::NoFinalComponent { .. }
        | UnmountError::ParentNotCanonical { .. } => FailureClass::Refused,
        UnmountError::NoFusermountHelper { .. } => FailureClass::Unavailable,
        _ => FailureClass::Io,
    }
}

/// The step at which a mountpoint path could not be resolved.
enum MountpointResolutionError {
    Absolute(std::io::Error),
    NoFinalComponent(PathBuf),
    Parent(PathBuf, std::io::Error),
}

/// Resolves a mountpoint's parent and appends the final component literally.
///
/// Mount startup and unmount verification use the same absolute path shape
/// as the mount table. Resolving the final component could cross into an
/// unresponsive mount before either caller reads the table. Every caller
/// follows symlinked parents. Resolution errors leave the target unknown.
#[expect(
    clippy::disallowed_methods,
    reason = "canonicalize only the parent so the mount table can be checked without touching \
              a possibly unresponsive mount at the final component"
)]
fn resolve_mountpoint(mountpoint: &Path) -> Result<PathBuf, MountpointResolutionError> {
    let requested = std::path::absolute(mountpoint).map_err(MountpointResolutionError::Absolute)?;
    let mut components = requested.components();
    let Some(Component::Normal(final_component)) = components.next_back() else {
        return Err(MountpointResolutionError::NoFinalComponent(requested));
    };
    let parent = components.as_path();
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|error| MountpointResolutionError::Parent(parent.to_owned(), error))?;
    Ok(canonical_parent.join(final_component))
}

/// Resolves the mountpoint for verification and renders the unmount diagnostic on failure.
fn resolve_for_verification(mountpoint: &Path) -> Result<PathBuf, VerifyRefusal> {
    resolve_mountpoint(mountpoint).map_err(|error| match error {
        MountpointResolutionError::Absolute(e) => VerifyRefusal::io(format!(
            "could not resolve {} to an absolute path ({e}) — refusing to verify rather than \
             treating an unresolved path as \"definitely unmounted\"",
            mountpoint.display()
        )),
        MountpointResolutionError::NoFinalComponent(requested) => VerifyRefusal {
            class: granary_client::FailureClass::Refused,
            message: format!(
                "refusing to verify {}: it does not name a mountpoint -- it is a filesystem \
                 root, or it ends in `..`, and neither is something gran umount acts on",
                requested.display()
            ),
        },
        MountpointResolutionError::Parent(parent, e) => VerifyRefusal::io(format!(
            "could not resolve {}'s parent directory {} to its canonical form ({e}) — refusing \
             to verify rather than treating an unresolved path as \"definitely unmounted\"",
            mountpoint.display(),
            parent.display()
        )),
    })
}

/// What `run_fuse_daemon`'s lazy-detach fallback should hand to
/// `granary_fuse::detach_unmount` at shutdown — decided ONCE, at
/// startup, rather than lazily when
/// the signal arrives.
///
/// `detach_unmount`'s own `resolve_target` canonicalizes the PARENT and
/// refuses when it disagrees with the lexical parent
/// (`UnmountError::ParentNotCanonical`) — so a mount made through a
/// symlinked ancestor (`gran mount /tmp/link/x` where `/tmp/link ->
/// /real`) mounts fine (the mountpoint pre-flight only checks the FINAL
/// component for a symlink), and an EBUSY fallback handed the raw path
/// would refuse with `ParentNotCanonical`, leaving the mount attached —
/// failing precisely in the case it exists for. [`resolve_mountpoint`]
/// already produces the one shape `resolve_target` accepts (a canonical
/// parent joined to the literal final component) while the path is stable.
///
/// The RAW mountpoint is never used as a fallback on a resolution
/// failure: a failure here means the
/// decision is [`DetachTarget::Unavailable`], carrying the reason,
/// rather than a path.
#[derive(Debug, PartialEq, Eq)]
enum DetachTarget {
    /// Hand this path to `detach_unmount` — it satisfies `resolve_target`.
    Resolved(PathBuf),
    /// Target resolution failed. Control startup rejects this before mounting.
    Unavailable(VerifyRefusal),
}

/// The pure decision behind [`DetachTarget`] — a plain function of
/// `mountpoint`, portable and testable on every platform exactly like
/// [`resolve_for_verification`] itself, which is all this calls.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from run_fuse_daemon, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly against a real scratch directory reached \
                  through a symlink, needing no FUSE session anywhere near it"
    )
)]
fn detach_target_for(mountpoint: &Path) -> DetachTarget {
    match resolve_for_verification(mountpoint) {
        Ok(resolved) => DetachTarget::Resolved(resolved),
        Err(why) => DetachTarget::Unavailable(VerifyRefusal {
            class: why.class,
            message: format!(
                "gran mount: the lazy-detach fallback is unavailable for {}: {why} — an EBUSY \
                 session-unmounter failure will not be able to fall back to a detach, and will \
                 report this reason instead of unmounting",
                mountpoint.display()
            ),
        }),
    }
}

/// Whether `gran umount` may proceed to `detach_unmount` at all, from
/// the PRE-check's own verdict, before any detach is attempted.
/// A successful detach and a target whose mounts never matched can
/// both leave no FUSE row with source `gran`. Before any detach, the
/// pre-check requires at least one row at the target and requires
/// every row there to match.
///
/// A pre-check that could not verify anything is a REFUSAL, not a
/// silent skip — the same "could not verify" shape `still_mounted_via_
/// findmnt`'s own `Err` arm already uses, applied here before the first
/// privileged syscall rather than only after it.
///
/// **Authorizes ONLY [`TargetRows::AllGran`].** `umount2`
/// detaches the TOPMOST mount at a path, so a pre-check that stopped at
/// the FIRST matching row would let a lower `gran` row on an over-mounted
/// target authorize detaching an unrelated upper filesystem.
/// [`TargetRows::Mixed`] gets its OWN refusal, distinct from
/// [`TargetRows::Absent`]'s: it names that the target carries a mount
/// that is not `GranaryFS`'s, that `umount2` detaches the TOPMOST one
/// regardless, and that this command will not detach a mount it cannot
/// attest is `GranaryFS`'s own.
///
/// **This is a POLICY, not an exact attestation.** Refusing `Mixed`
/// also refuses a legitimate stack with a `GranaryFS` mount ON TOP of
/// something else at one pathname. `GranaryFS`'s own `gran mount`
/// pre-flight never creates that (it refuses an already-mounted or
/// non-empty target), but `mount --beneath` or a unit file outside this
/// binary's control can. This is fail-closed on purpose, because
/// nothing in the row list says which mount is topmost.
///
/// Any FUSE filesystem can report a `GranaryFS` source label.
/// This check establishes the filesystem family and
/// source label. Ownership requires independent evidence.
///
/// Pure — a plain `std::io::Result<TargetRows>` in, a plain `Result` out
/// — so it is tested directly with synthetic `Ok`/`Err` inputs on every
/// platform, with no process or filesystem anywhere near it.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from detach_umount_linux, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly with synthetic Ok/Err values on every \
                  platform, needing no findmnt/kernel anywhere near it"
    )
)]
fn umount_preflight_verdict(pre_check: std::io::Result<TargetRows>) -> Result<(), String> {
    match pre_check {
        Ok(TargetRows::AllGran) => Ok(()),
        Ok(TargetRows::ConfiguredGran) => Err(
            "refusing: a mount by name requires a verified reply from its serving process"
                .to_owned(),
        ),
        Ok(TargetRows::Absent) => Err(
            "refusing: not a GranaryFS mount (no `gran` source found there) — detach_unmount is \
             never called on a target this process never established was its own"
                .to_owned(),
        ),
        Ok(TargetRows::Mixed { .. }) => Err(
            "refusing: the target carries a mount that is not GranaryFS's, and umount2 detaches \
             only the TOPMOST mount at a path — this command will not detach a mount it cannot \
             attest is GranaryFS's own"
                .to_owned(),
        ),
        Err(e) => Err(format!(
            "could not verify it is a GranaryFS mount before detaching ({e}) — refusing rather \
             than guessing"
        )),
    }
}

/// Reports whether a `GranaryFS` mount row remains after `detach_unmount`.
///
/// **"Still mounted" here means [`TargetRows::AllGran`],
/// [`TargetRows::ConfiguredGran`] or [`TargetRows::Mixed`] with `any_gran: true`** — a `GranaryFS` row is
/// still there, alone or mixed in with something else. `Absent` and
/// `Mixed { any_gran: false }` mean no `GranaryFS` row remains, i.e. the
/// detach worked.
///
/// **The ASYMMETRY with [`umount_preflight_verdict`] is deliberate — the
/// two ask DIFFERENT questions of the same [`TargetRows`] data** (see
/// that type's own doc). The pre-flight authorizes ONLY `AllGran`,
/// because `umount2` detaches the TOPMOST mount at a path and an
/// over-mounted target must never let a lower `GranaryFS` row authorize
/// detaching an unrelated upper filesystem. The post-check instead
/// treats `Mixed { any_gran: true }` as still-mounted: after the detach,
/// ANY remaining `GranaryFS` row at the target means `GranaryFS`'s mount is
/// still there, regardless of what else shares the path.
///
/// **Pure, so it is tested directly with synthetic [`TargetRows`]
/// values on every platform** this repo targets, so the outcome
/// mapping has coverage independent of Linux-only detach calls.
///
/// Returns `Result<(), &'static str>` rather than a bare `MountOutcome`,
/// mirroring `umount_preflight_verdict`'s own shape: a helper that
/// returned only the outcome would leave the operator-facing
/// `eprintln!` at the call site as an unassertable literal — the same
/// problem the non-Linux refusal avoids with its diagnostic sink.
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(
        dead_code,
        reason = "called only from detach_umount_linux, itself target_os = \"linux\"-gated — this \
                  module's own tests call it directly with synthetic TargetRows values on every \
                  platform, needing no findmnt/kernel anywhere near it"
    )
)]
fn umount_postcheck_verdict(post_check: TargetRows) -> Result<(), &'static str> {
    match post_check {
        TargetRows::Absent | TargetRows::Mixed { any_gran: false } => Ok(()),
        TargetRows::AllGran | TargetRows::ConfiguredGran | TargetRows::Mixed { any_gran: true } => {
            Err("is still mounted after detach_unmount")
        }
    }
}

#[cfg(target_os = "linux")]
fn cmd_umount_linux(mountpoint: &Path, admitted: u32) -> MountOutcome {
    let real = match resolve_for_verification(mountpoint) {
        Ok(p) => p,
        Err(e) => {
            crate::terminal::write_line(format_args!("gran umount: {e}"));
            return MountOutcome::RuntimeFailure;
        }
    };
    let mounts = match mount_table::control_mounts(&real) {
        Ok(mounts) => mounts,
        Err(error) => {
            crate::terminal::write_line(format_args!("gran umount: {error}"));
            crate::terminal::write_line(format_args!("gran umount: {}", inspect_mounts(&real)));
            return MountOutcome::RuntimeFailure;
        }
    };
    let observed = match umount_control_target(&mounts, admitted) {
        Ok(Some(observed)) => observed,
        Ok(None) => {
            crate::terminal::write_line(format_args!(
                "gran umount: detach only; shutdown outcome was not requested"
            ));
            return detach_umount_linux(mountpoint, &real);
        }
        Err(error) => {
            crate::terminal::write_line(format_args!("gran umount: {error}"));
            if mounts.iter().any(|mount| mount.configured) {
                crate::terminal::write_line(format_args!("{}", configured_unmount_guidance(&real)));
            }
            return MountOutcome::RuntimeFailure;
        }
    };
    let attempt = || {
        control::umount(&real, observed, admitted, &|line| {
            crate::terminal::write_line(format_args!("{line}"));
        })
    };
    if observed.configured {
        // No answer can also mean that the process ended during the exchange.
        // Its lock decides, whatever was sent before.
        return attempt().unwrap_or_else(|_| {
            for line in dead_mount_report(&dead_mount::remove(&real, &observed), &real) {
                crate::terminal::write_line(format_args!("{line}"));
            }
            MountOutcome::RuntimeFailure
        });
    }
    owner_umount(
        attempt,
        || detach_umount_linux(mountpoint, &real),
        &|line| crate::terminal::write_line(format_args!("{line}")),
    )
}

/// Explains how to inspect and remove a mount by name that `gran umount` left alone.
#[cfg(any(test, target_os = "linux"))]
fn configured_unmount_guidance(mountpoint: &Path) -> String {
    format!(
        "gran umount: nothing was unmounted. {}",
        manual_unmount(mountpoint)
    )
}

/// The two commands with which an administrator checks and removes a mount by name.
#[cfg(any(test, target_os = "linux"))]
fn manual_unmount(mountpoint: &Path) -> String {
    let remove = shell_word(mountpoint.as_os_str()).map_or_else(
        || "remove it with umount".to_owned(),
        |path| format!("run `umount -- {path}`"),
    );
    format!(
        "{}. After confirming the serving process has ended and the only mount there is the one you intend to remove, an administrator can {remove}",
        inspect_mounts(mountpoint)
    )
}

/// The command that shows what is mounted at one path.
#[cfg(any(test, target_os = "linux"))]
fn inspect_mounts(mountpoint: &Path) -> String {
    shell_word(mountpoint.as_os_str()).map_or_else(
        || "Check this mountpoint with findmnt".to_owned(),
        |path| {
            format!(
                "Check the mount with `findmnt -rn -o SOURCE,FSTYPE,OPTIONS --mountpoint {path}`"
            )
        },
    )
}

/// What `gran umount` prints after it looked for a dead mount by name.
#[cfg(target_os = "linux")]
fn dead_mount_report(
    result: &Result<dead_mount::Removal, dead_mount::Failure>,
    mountpoint: &Path,
) -> Vec<String> {
    use dead_mount::{Failure, Removal};
    match result {
        Ok(Removal::Detached) => vec![DETACHED_WITHOUT_OUTCOME.to_owned()],
        Ok(Removal::DetachedHere) => vec![
            "gran umount: an unmount at this path succeeded, and the recorded mount is listed at another path; shutdown outcome unavailable".to_owned(),
        ],
        Ok(Removal::AlreadyGone) => {
            vec!["gran umount: the mount is gone; shutdown outcome unavailable".to_owned()]
        }
        Err(Failure::NothingUnmounted(reason)) => vec![
            format!("gran umount: {reason}"),
            configured_unmount_guidance(mountpoint),
        ],
        Err(Failure::ResultUnknown(reason)) => vec![
            format!("gran umount: {reason}"),
            format!(
                "gran umount: it is not known whether the mount was removed. {}",
                manual_unmount(mountpoint)
            ),
        ],
        Err(Failure::StillThere) => vec![format!(
            "gran umount: an unmount at this path succeeded, but this mount is still there. Another mount was probably on top of it. {}",
            manual_unmount(mountpoint)
        )],
    }
}

/// Says that the serving process gave no result for a mount that was removed without it.
#[cfg(any(test, target_os = "linux"))]
const DETACHED_WITHOUT_OUTCOME: &str = "gran umount: detached; shutdown outcome unavailable";

#[cfg(any(test, target_os = "linux"))]
fn owner_umount(
    attempt: impl FnOnce() -> Result<MountOutcome, control::Failure>,
    detach: impl FnOnce() -> MountOutcome,
    report: &dyn Fn(&str),
) -> MountOutcome {
    match attempt() {
        Ok(outcome) => outcome,
        Err(error) if error.absent_before_stop => {
            if detach() == MountOutcome::Clean {
                report(DETACHED_WITHOUT_OUTCOME);
            }
            MountOutcome::RuntimeFailure
        }
        Err(_) => MountOutcome::RuntimeFailure,
    }
}

/// Selects the control target for an unmount. `Ok(None)` leaves root to try
/// detach-only, `Ok(Some(_))` selects the owner's mount row, and `Err` refuses
/// the request because it lacks a single row for the invoking owner.
#[cfg(any(test, target_os = "linux"))]
fn umount_control_target(
    mounts: &[mount_table::ControlMount],
    admitted: u32,
) -> Result<Option<mount_table::ControlMount>, String> {
    if admitted == 0
        && !mounts.is_empty()
        && mounts
            .iter()
            .all(|mount| mount.owner != 0 && !mount.configured)
    {
        return Ok(None);
    }
    let [mount] = mounts else {
        return Err("refusing: owner wait requires exactly one GranaryFS mount row".into());
    };
    if mount.owner != admitted {
        return Err("refusing: mount belongs to another uid".into());
    }
    Ok(Some(*mount))
}

#[cfg(target_os = "linux")]
fn detach_umount_linux(mountpoint: &Path, real: &Path) -> MountOutcome {
    // Established BEFORE the first privileged syscall below,
    // never after. `still_mounted_via_findmnt` is the SAME helper the
    // post-check uses further down, with the OPPOSITE expectation (here
    // it must answer `AllGran`, the only row classification admitted
    // for unauthenticated detach).
    let pre_check = still_mounted_via_findmnt(real);
    let configured = matches!(pre_check, Ok(TargetRows::ConfiguredGran));
    if let Err(e) = umount_preflight_verdict(pre_check) {
        if configured {
            crate::terminal::write_line(format_args!("{}", configured_unmount_guidance(real)));
        } else {
            crate::terminal::write_line(format_args!("gran umount: {e}"));
        }
        return MountOutcome::RuntimeFailure;
    }
    if let Err(e) = granary_fuse::detach_unmount(mountpoint) {
        crate::terminal::write_line(format_args!("gran umount: {e}"));
        return MountOutcome::RuntimeFailure;
    }
    // The post-detach check, routed through `umount_postcheck_verdict` —
    // see that function's own doc for the mapping and the deliberate
    // asymmetry with the pre-flight above.
    match still_mounted_via_findmnt(real) {
        Ok(rows) => match umount_postcheck_verdict(rows) {
            Ok(()) => MountOutcome::Clean,
            Err(why) => {
                crate::terminal::write_line(format_args!(
                    "gran umount: {} {why}",
                    mountpoint.display()
                ));
                MountOutcome::RuntimeFailure
            }
        },
        Err(e) => {
            crate::terminal::write_line(format_args!(
                "gran umount: could not verify the unmount ({e}) — is findmnt installed?"
            ));
            MountOutcome::RuntimeFailure
        }
    }
}

// ------------------------------------------- the Linux-only daemon body
//
// Everything below this line touches `fuser::Session` directly and is
// gated to Linux because the
// workspace's `fuser` line carries `macos-no-mount` UNCONDITIONALLY
// (Cargo.toml's own comment on that line), and macOS's own build.rs
// arm for that configuration makes `Session::new`'s private `Mount::new`
// ALWAYS return `io::Error::other("Mount is not enabled; this is
// test-only configuration")` — never a real mount, on this workspace's
// pin, regardless of host OS support. Gating the whole daemon body here
// turns that internal string into the NAMED, operator-facing refusal
// `cmd_mount`'s non-Linux arm prints instead, and keeps every DECISION
// this body makes ([`Exit`], [`mount_shutdown_outcome`], the pre-flight,
// the store/cache/session/snapshot construction) in the ungated,
// testable region above.

/// The abort file of this process's own mount, from its unmount or the end of
/// its session thread until a clean end. Only an exit of the process uses it.
#[cfg(target_os = "linux")]
static EXIT_ABORT: std::sync::Mutex<Option<granary_fuse::FuseAbort>> = std::sync::Mutex::new(None);

/// Replaces the abort file for the exit and returns the previous one, still open.
#[cfg(target_os = "linux")]
fn set_exit_abort(abort: Option<granary_fuse::FuseAbort>) -> Option<granary_fuse::FuseAbort> {
    let mut held = EXIT_ABORT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::replace(&mut *held, abort)
}

/// Releases a connection that could keep the mount process from exiting.
/// Call it only when nothing but the exit follows.
#[cfg(target_os = "linux")]
fn abort_before_exit() {
    if let Some(abort) = set_exit_abort(None) {
        // fusectl can only abort the original connection, if it still lives.
        let _ = abort.abort();
    }
}

/// Calls [`abort_before_exit`] when `main` has dropped everything else.
#[cfg(target_os = "linux")]
pub(super) struct AbortAtExit;

#[cfg(target_os = "linux")]
impl Drop for AbortAtExit {
    fn drop(&mut self) {
        abort_before_exit();
    }
}

/// Shares the cache close result with `main` because `Filesystem::destroy`
/// returns `()`.
///
/// `GrainFetch` delegates straight to the [`MountSession`] this type
/// owns; `MountBackend::shutdown` calls the SAME inner method, then
/// writes its `Result` into `cache_close` before returning it —
/// unchanged, so a DIRECT caller (a test) still gets the honest value,
/// and the slot is a side channel, not a replacement.
///
/// **Why the write is visible to `main`'s later read.**
/// After a session with no worker panic, `Filesystem::destroy` runs on the
/// session's own OS thread, inside `Session::run`, before `run` returns
/// (the read pool timeout also writes a failure); after a join, `main` reads
/// `cache_close` only once `session_thread.join()` has returned. A
/// `JoinHandle::join` happens-after everything the joined thread did before
/// exiting, so the write below is ordered before the read. A daemon that
/// stopped waiting reads the slot without a join, under the same `Mutex`,
/// and may find it empty.
///
/// `exit` tells the coordinator when the adapter enters `destroy`,
/// including if fuser drops it after a session error. This ends the
/// coordinator's unmount grace so the read drain and cache close can run.
#[cfg(any(test, target_os = "linux"))]
struct DaemonBackend<B> {
    session: B,
    cache_close: std::sync::Arc<std::sync::Mutex<Option<Result<(), String>>>>,
    exit: std::sync::mpsc::Sender<Exit>,
}

/// The session a daemon's adapter wraps, as a view install reaches it.
#[cfg(any(test, target_os = "linux"))]
fn daemon_session<B>(daemon: &mut DaemonBackend<B>) -> &mut B {
    &mut daemon.session
}

/// Binds an engine's view hook to the daemon's adapter once the kernel
/// session exists.
#[cfg(target_os = "linux")]
type BindView<B> = Box<
    dyn FnOnce(
        granary_fuse::ViewHandle<DaemonBackend<B>>,
    ) -> Result<(), granary_client::CoordinationError>,
>;

/// What [`run_fuse_daemon`] needs to write its own wire-byte
/// snapshot at clean exit, bundled so the daemon's already-long
/// parameter list does not grow four more scalars.
#[cfg(target_os = "linux")]
struct MountWireSnapshot {
    config: Option<WireSnapshotArgs>,
    handle: WireByteHandle,
    endpoint: String,
    pinned_seq: Option<u64>,
}

#[cfg(any(test, target_os = "linux"))]
#[deny(clippy::missing_trait_methods)]
impl<B: granary_fuse::MountBackend> granary_vfs::GrainFetch for DaemonBackend<B> {
    fn grain(
        &mut self,
        id: &GrainId,
        unpacked_len: u32,
    ) -> Result<Vec<u8>, granary_vfs::GrainUnavailable> {
        granary_vfs::GrainFetch::grain(&mut self.session, id, unpacked_len)
    }

    fn grain_pair(
        &mut self,
        first: granary_vfs::GrainSlice,
        second: granary_vfs::GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], granary_vfs::GrainUnavailable>> {
        granary_vfs::GrainFetch::grain_pair(&mut self.session, first, second)
    }
}

#[cfg(any(test, target_os = "linux"))]
#[deny(clippy::missing_trait_methods)]
impl<B: granary_fuse::MountBackend> granary_fuse::MountBackend for DaemonBackend<B> {
    type DirectoryCursor = B::DirectoryCursor;
    fn overlay_path(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.session.overlay_path(path)
    }
    fn overlay_lookup(
        &mut self,
        parent: &[granary_core::manifest::Name],
        name: &granary_core::manifest::Name,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.session.overlay_lookup(parent, name)
    }
    fn overlay_directory(
        &mut self,
        path: &[granary_core::manifest::Name],
        after: Option<&granary_core::manifest::Name>,
    ) -> Result<granary_fuse::OverlayDirectory<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.session.overlay_directory(path, after)
    }
    fn overlay_children(
        &mut self,
        cursor: &Self::DirectoryCursor,
    ) -> Result<granary_fuse::OverlayChildren<Self::DirectoryCursor>, granary_fuse::WriteError>
    {
        self.session.overlay_children(cursor)
    }

    fn overlay_nodes(
        &mut self,
    ) -> Result<Vec<granary_fuse::OverlayNode>, granary_fuse::WriteError> {
        self.session.overlay_nodes()
    }
    fn overlay_capacity(
        &mut self,
    ) -> Result<granary_fuse::OverlayCapacity, granary_fuse::WriteError> {
        self.session.overlay_capacity()
    }
    fn overlay_readlink(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        self.session.overlay_readlink(path)
    }
    fn prepare_shrink_retry(
        &mut self,
        request: granary_fuse::MountShrinkRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        self.session.prepare_shrink_retry(request)
    }

    fn prepare_sync(
        &mut self,
        request: granary_fuse::MountSyncRequest,
    ) -> Result<Box<dyn granary_fuse::MountSyncJob>, granary_fuse::MountSyncError> {
        self.session.prepare_sync(request)
    }

    fn overlay_open(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Option<u64>, granary_fuse::WriteError> {
        self.session.overlay_open(path)
    }
    fn overlay_object(
        &mut self,
        object: u64,
    ) -> Result<granary_fuse::OverlayNode, granary_fuse::WriteError> {
        self.session.overlay_object(object)
    }
    fn overlay_close(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        self.session.overlay_close(object)
    }
    fn prepare_object(&mut self, object: u64) -> Result<(), granary_fuse::WriteError> {
        self.session.prepare_object(object)
    }
    fn prepare_detach(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.session.prepare_detach(path)
    }
    fn read_object(
        &mut self,
        object: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, granary_fuse::WriteError> {
        self.session.read_object(object, offset, length)
    }
    fn prepare_overlay(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<(), granary_fuse::WriteError> {
        self.session.prepare_overlay(path)
    }
    fn overlay_setattr(
        &mut self,
        path: &[granary_core::manifest::Name],
        size: Option<u64>,
        exec: Option<bool>,
    ) -> Result<granary_fuse::OverlayMetadata, granary_fuse::WriteError> {
        self.session.overlay_setattr(path, size, exec)
    }
    fn overlay_mutate(
        &mut self,
        operation: granary_fuse::OverlayMutation<'_>,
    ) -> Result<(), granary_fuse::WriteError> {
        self.session.overlay_mutate(operation)
    }

    fn callback_observer(&self) -> Option<std::sync::Arc<dyn granary_fuse::CallbackObserver>> {
        self.session.callback_observer()
    }
    fn view_boundary(&self) -> Option<std::sync::Arc<dyn granary_fuse::ViewBoundary>> {
        self.session.view_boundary()
    }
    fn snapshot_fixture(&self) -> bool {
        self.session.snapshot_fixture()
    }
    fn mutation_readiness(&mut self) -> Result<(), granary_fuse::MountError> {
        self.session.mutation_readiness()
    }
    fn content(&mut self) -> Option<Box<dyn granary_vfs::GrainFetch>> {
        self.session.content()
    }
    fn begin_teardown(&mut self) {
        let _ = self.exit.send(Exit::Teardown);
    }

    fn shutdown(&mut self) -> Result<(), String> {
        let result = granary_fuse::MountBackend::shutdown(&mut self.session);
        write_cache_close_slot(&self.cache_close, result.clone());
        result
    }

    fn read_pool_drain_timed_out(&mut self) {
        write_cache_close_slot(&self.cache_close, Err("mount read drain timed out".into()));
        self.session.read_pool_drain_timed_out();
    }

    fn abandon(&mut self) {
        granary_fuse::MountBackend::abandon(&mut self.session);
        // This path attempts no cache close. The daemon reports a recorded
        // worker panic through the session verdict even if `destroy` has
        // yet to run.
    }
}

/// A writable daemon's engine shutdown, and the operator's own `--store-dir`
/// its status line names.
#[cfg(target_os = "linux")]
type DaemonStopping<'a> = (std::sync::Arc<dyn DaemonStop>, &'a Path);

/// Unmounts a session that never entered its serving loop before dropping it,
/// if its mount is on top at its path. `Session` itself unmounts by path only,
/// also when its handshake fails inside `Session::new`, before this exists.
#[cfg(target_os = "linux")]
struct UnmountOnDrop<F: fuser::Filesystem> {
    session: Option<fuser::Session<F>>,
    /// `None` if the mount could not be found at its path after it was made.
    identity: Option<granary_fuse::MountIdentity>,
    target: PathBuf,
}

#[cfg(target_os = "linux")]
impl<F: fuser::Filesystem> UnmountOnDrop<F> {
    /// Takes the session with its mount slot intact.
    fn into_inner(mut self) -> Option<fuser::Session<F>> {
        self.session.take()
    }
}

#[cfg(target_os = "linux")]
impl<F: fuser::Filesystem> Drop for UnmountOnDrop<F> {
    /// Gives the unmount its own wait before `Session` runs `destroy`.
    fn drop(&mut self) {
        let Some(mut session) = self.session.take() else {
            return;
        };
        let on_top = self.identity.is_some_and(|identity| {
            matches!(
                identity.check_unmount_target(&self.target),
                Ok(UnmountAction::Proceed)
            )
        });
        if on_top {
            // This takes the same mount slot as SessionUnmounter. The session
            // drops with an empty slot, and its cache close has no helper wait.
            let result = {
                let _wait = stop_signals::HelperWait::start();
                session.unmount()
            };
            if let Err(error) = result {
                tracing::warn!(target: "fuser::session", "Failed to umount filesystem: {error}");
            }
        } else {
            // Its drop would unmount whatever is on top at the path now. The
            // process ends after this and closes the connection.
            std::mem::forget(session);
        }
        if !matches!(
            self.identity.map(|identity| identity.listed()),
            Some(Ok(false))
        ) {
            crate::terminal::write_line(format_args!("{}", left_mount_diagnostic(&self.target)));
        }
    }
}

/// Whether the mount shows the name of a configured volume as its source.
#[cfg(target_os = "linux")]
fn is_mount_by_name(config: &fuser::Config) -> bool {
    !config
        .mount_options
        .contains(&fuser::MountOption::FSName("gran".to_owned()))
}

/// Who may control a mount, how it is served and what it says about itself.
#[cfg(target_os = "linux")]
struct DaemonControl {
    owner: u32,
    mode: granary_core::mount_control::Mode,
    status: control::MountStatus,
    arm_at_attachment: bool,
    resolved_mountpoint: bool,
    force: bool,
}

/// Saves what `gran umount` and `gran status` need to recognize this mount after
/// a crash. The caller keeps the returned file as long as the mount can be
/// served.
///
/// # Errors
/// Fails if `mounted` is not the only mount at `target`, or if the record
/// cannot be written.
#[cfg(target_os = "linux")]
fn save_mount_record(
    file: &control::MountRecordFile,
    target: &Path,
    mounted: granary_fuse::MountIdentity,
) -> std::io::Result<std::fs::File> {
    let record = mount_table::mount_record(target, &mount_table::boot_id()?)?
        .filter(|record| record.mount.identity == mounted)
        .ok_or_else(|| std::io::Error::other("the mount table does not show this mount"))?;
    file.write(&record.text)
}

/// Says that the mount of a failed start may still be there, and how to remove it.
#[cfg(any(test, target_os = "linux"))]
fn left_mount_diagnostic(target: &Path) -> String {
    format!(
        "gran mount: the mount of this failed start may still be there. {}",
        manual_unmount(target)
    )
}

/// Stop signal and optional pooled content for the read-only daemon.
#[cfg(target_os = "linux")]
struct DaemonReads {
    stop: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    content: Option<Box<dyn granary_fuse::ReadContent>>,
}

/// The daemon body proper: build the channel and the adapter, point the
/// stop signals at the channel (`signals`; production passes
/// [`stop_signals::arm`]) before ever mounting, take the unmounter
/// (fact 3 — after `run(self)` consumes the session it is too late), spawn
/// the session thread (fact 1's consequence — it needs its own OS thread
/// because the mount's own is busy `block_on`ing `GrainFetch` calls from
/// the FUSE callback thread), then hand everything real to
/// [`run_coordinator`], [`session_verdict`] and [`mount_shutdown_outcome`],
/// and print [`mount_status_line`]'s line.
#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_lines,
    reason = "the daemon's lifecycle is ONE ordered sequence and its order is the \
              correctness property: take the unmounter before `run` consumes the session, \
              arm the stop signals before the kernel mount \
              exists, then hand everything to `run_coordinator`. Splitting it would put a \
              function boundary between steps whose ordering is that property, so no one \
              piece would show a reader the order it depends on; the file takes this expect \
              elsewhere on the same ground. **Only Linux ever compiles this**, so the \
              lint fires nowhere else and this attribute is unfulfilled on no platform \
              that builds it"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "a writable daemon also receives its view binding and its engine's shutdown, \
              a test its own signal producer, and an armed one the protected banner \
              destination"
)]
fn run_fuse_daemon<B: granary_fuse::MountBackend + SupportBackend>(
    session: B,
    snapshot: granary_vfs::Snapshot,
    generation: u64,
    writability: granary_fuse::MountWritability,
    mountpoint: &Path,
    at_boot: Option<&boot::BootVolume>,
    config: &fuser::Config,
    #[cfg(feature = "conformance-breakage")] breakage: Option<granary_fuse::Breakage>,
    wire: &MountWireSnapshot,
    bind: Option<BindView<B>>,
    start_report: impl FnOnce() + Send + 'static,
    stop: Option<DaemonStopping<'_>>,
    mut read_resources: Option<DaemonReads>,
    support: Option<SupportOwners>,
    metrics: Option<granary_net::metrics_listener::Listener>,
    served: DaemonControl,
    signals: impl FnOnce(std::sync::mpsc::Sender<Exit>) -> std::io::Result<()>,
    #[cfg(feature = "conformance-breakage")] log: &mut dyn Write,
) -> MountOutcome {
    let DaemonControl {
        owner: control_owner,
        mode: control_mode,
        status,
        arm_at_attachment,
        resolved_mountpoint,
        force,
    } = served;
    // Before the adapter, so `destroy` can say it is running. The daemon
    // keeps a sender for the shutdown thread, so the coordinator's channel
    // never disconnects while it runs.
    let (tx, rx) = std::sync::mpsc::channel::<Exit>();
    let cache_close: std::sync::Arc<std::sync::Mutex<Option<Result<(), String>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let backend = DaemonBackend {
        session,
        cache_close: std::sync::Arc::clone(&cache_close),
        exit: tx.clone(),
    };
    // `GranaryFs::new` verifies the snapshot it was handed admits no
    // looser a `readlink` bound than this adapter can serve. A refusal here
    // is a pre-flight one — before the stop signals are armed below and
    // before the kernel mount exists — so the early return below leaves nothing to
    // unwind. Dropping `backend` (and so the `MountSession` it owns) on this
    // path still closes the cache: `MountSession`'s `Drop`
    // (`granary-client/src/mount.rs`) takes `self.cache` and calls
    // `Cache::close`, logging a close failure through `tracing` rather than
    // losing the signal.
    let mut fs = match granary_fuse::GranaryFs::new(snapshot, backend, generation, writability) {
        Ok(fs) => fs,
        Err(e) => {
            if config.mount_options.contains(&fuser::MountOption::RW) {
                granary_client::op_failed(
                    granary_client::OperationKind::Session,
                    granary_client::FailureClass::Io,
                );
                crate::terminal::write_line(format_args!(
                    "gran mount: {}",
                    writable_attach_diagnostic(mountpoint, &e)
                ));
            } else {
                crate::terminal::write_line(format_args!("gran mount: {e}"));
            }
            return MountOutcome::RuntimeFailure;
        }
    };
    // `run` joins its workers in order, so with several of them it can keep
    // serving after one panicked. The coordinator ends the session instead.
    // This cannot go through `DaemonBackend`'s own sender: the panicking
    // fetch holds or has poisoned the locks in front of it.
    let worker_panicked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    fs.on_worker_panic(Box::new({
        let (tx, panicked) = (tx.clone(), std::sync::Arc::clone(&worker_panicked));
        // Keep the sender owned by the daemon so an unwind closes the channel.
        let read_stop = read_resources
            .as_ref()
            .map(|reads| std::sync::Arc::downgrade(&reads.stop));
        move || {
            panicked.store(true, std::sync::atomic::Ordering::Release);
            // fuser can unmount as soon as it joins this worker.
            if let Some(stop) = read_stop.as_ref().and_then(std::sync::Weak::upgrade) {
                stop.send_replace(true);
            }
            let _ = tx.send(Exit::WorkerPanicked);
        }
    }));
    let stop_reads = if let Some(reads) = &mut read_resources
        && let Some(content) = reads.content.take()
    {
        let stop = std::sync::Arc::downgrade(&reads.stop);
        match fs.start_read_pool(
            content,
            Box::new(move || {
                if let Some(stop) = stop.upgrade() {
                    stop.send_replace(true);
                }
            }),
        ) {
            Ok(stop) => Some(stop),
            Err(error) => {
                crate::terminal::write_line(format_args!(
                    "gran mount: cannot start download workers: {error}"
                ));
                return MountOutcome::RuntimeFailure;
            }
        }
    } else {
        None
    };
    // Arm the mount and print the grepped banner BEFORE
    // `fuser::Session::new` below ever takes `fs` — a feature build
    // with no `--breakage` never reaches this function at all (the
    // mutual refusal is `mount_attempt_with_credentials`'s own first
    // check, not `parse_mount`'s), so `breakage`
    // is always `Some` here on that build; this still handles `None`
    // rather than asserting, matching the "no panic reachable from a
    // CLI-composed value" rule the rest of this crate holds to.
    #[cfg(feature = "conformance-breakage")]
    if let Some(breakage) = breakage {
        fs.set_breakage(breakage);
        crate::conformance_stderr_checkpoint("banner");
        emit_breakage_banner(breakage.name(), log);
    }

    let mut signals = Some(signals);
    let mut arm = || {
        if let Some(signals) = signals.take()
            && let Err(error) = signals(tx.clone())
        {
            crate::terminal::write_line(format_args!(
                "gran mount: nothing was mounted, because SIGHUP, SIGINT and SIGTERM cannot be handled: {error}"
            ));
            return false;
        }
        true
    };
    if !arm_at_attachment && !arm() {
        return MountOutcome::RuntimeFailure;
    }

    // Fix the target for control and lazy detach before Session::new. A resolved
    // manual mount keeps the path selected before its first request.
    let look = |target: &Path| {
        if resolved_mountpoint {
            check_startup_mountpoint(target, force)
        } else {
            mount_table::refuse_if_mounted_at(target, mountpoint)
        }
    };
    let detach_target = if resolved_mountpoint {
        DetachTarget::Resolved(mountpoint.to_owned())
    } else {
        detach_target_for(mountpoint)
    };
    if let DetachTarget::Unavailable(why) = &detach_target {
        granary_client::OperatorDiagnostic::gran_mount_detach_target_unavailable_lazy_detach_cannot_be(why.class).emit();
    }
    let support_view = fs.view_handle();
    let mut view = fs.view_handle();
    // The directory, every source root and the support endpoint are still
    // pre-mount objects here. Their identities and pinned descriptors anchor
    // custody without issuing an operation to the FUSE session; the mount key
    // captured from mountinfo below identifies the mounted object at the same
    // resolved pathname that a requester independently observes. A runtime
    // directory covered by the mount must not be walked after Session::new
    // hides it behind the as-yet-unserved mount.
    let support_proof = if let Some(support) = &support {
        let DetachTarget::Resolved(target) = &detach_target else {
            crate::terminal::write_line(format_args!("gran mount: support producer unavailable"));
            return MountOutcome::RuntimeFailure;
        };
        // The next call opens the path, where a dead mount could have appeared
        // since the first look.
        if let Err(error) = look(target) {
            return refuse_late(config, &error);
        }
        let Ok((identity, _)) = granary_client::prove_mountpoint(target) else {
            crate::terminal::write_line(format_args!("gran mount: support producer unavailable"));
            return MountOutcome::RuntimeFailure;
        };
        let Ok(roots) = prove_support_roots(&support.roots) else {
            crate::terminal::write_line(format_args!("gran mount: support producer unavailable"));
            return MountOutcome::RuntimeFailure;
        };
        let Some(endpoint) = start_support(
            &detach_target,
            |target| control::Support::prepare(control_owner, target),
            crate::terminal::write_line,
        ) else {
            return MountOutcome::RuntimeFailure;
        };
        Some((identity, roots, endpoint))
    } else {
        if resolved_mountpoint && let Err(error) = look(mountpoint) {
            return refuse_late(config, &error);
        }
        None
    };
    // A worker can serve on after any unclear end, also after a panic in this
    // function. So the lock stays held to the end of the process unless
    // `release_after` frees it.
    let Some((mut control, mut custody, target)) = start_control(
        &detach_target,
        |target| {
            control::Control::start(control_owner, target, control_mode, tx.clone())
                .map(|(control, custody)| (control, ManuallyDrop::new(custody), target))
        },
        crate::terminal::write_line,
    ) else {
        return MountOutcome::RuntimeFailure;
    };
    let Ok(mark) =
        granary_fuse::MountMark::draw(&mut granary_net::secure_random::OsSecureRandom::new())
    else {
        crate::terminal::write_line(format_args!(
            "gran mount: nothing was mounted, because no randomness was available"
        ));
        return MountOutcome::RuntimeFailure;
    };
    // If the handshake after the mount fails, this call also runs the helper
    // that unmounts, within the same timeout.
    let mounted = {
        let mut config = config.clone();
        // Every mount carries a mark, so the end of the session can tell this
        // mount from a later one with the same device number.
        config.mount_options.push(mark.mount_option());
        // The server can take long to answer, so look again before the
        // attachment. The endpoint above holds the control lock of this path,
        // but anybody else can have mounted something there meanwhile.
        let ready = match at_boot {
            // The walk opens the mountpoint, so it needs a look of its own. It
            // can take long on a slow disk, so nothing may come after the last.
            Some(volume) => look(target).and_then(|()| volume.check_folders()),
            None => Ok(()),
        };
        #[cfg(test)]
        tests::before_last_look();
        let ready = ready.and_then(|()| look(target));
        if let Err(error) = ready {
            return refuse_late(&config, &error);
        }
        // A wait-enabled start remains in the starting route through the
        // late checks. A stop from here can let attachment complete and
        // then go through the coordinator's normal unmount and shutdown.
        if !arm() {
            return MountOutcome::RuntimeFailure;
        }
        #[cfg(test)]
        tests::wait_at_startup_barrier("GRANARY_TEST_STARTUP_ATTACHMENT");
        let _wait = stop_signals::HelperWait::start();
        // A rename of the resolved path can still race this call.
        fuser::Session::new(fs, mountpoint, &config)
    };
    let mut fuser_session = match mounted {
        Ok(s) => s,
        Err(e) => {
            if config.mount_options.contains(&fuser::MountOption::RW) {
                granary_client::op_failed(
                    granary_client::OperationKind::Session,
                    granary_client::FailureClass::Io,
                );
                crate::terminal::write_line(format_args!(
                    "gran mount: {}",
                    writable_attach_diagnostic(mountpoint, &e)
                ));
            } else {
                crate::terminal::write_line(format_args!("gran mount: {e}"));
            }
            return MountOutcome::RuntimeFailure;
        }
    };
    let bind = bind.map(|bind| (bind, std::sync::Arc::new(fuser_session.notifier())));
    // This shares fuser's mount slot. Session::run also takes it on drop,
    // including on error or unwind, before SessionEnded reaches us. A
    // callback panic signals read stop before that worker exits. When all
    // workers return normally, destroy has drained the pool or abandoned it. fuser offers
    // no hook for checking the path on its own unmount route.
    let mut unmounter = fuser_session.unmount_callable();
    // Captured now, while the mount is fresh at the resolved path and before
    // the session serves, so that the end of the session can ask whether
    // THIS mount is still in the table wherever it has moved since. A failed
    // capture is kept as the error the end of the session will read: a
    // mount whose presence cannot be checked never classifies as gone.
    let identity = capture_mount_identity(&detach_target).and_then(|identity| {
        if identity.mark() == Some(mark) {
            Ok(identity)
        } else {
            Err(std::io::Error::other("another mount is on top of this one"))
        }
    });
    let abort = std::cell::Cell::new(
        identity
            .as_ref()
            .ok()
            .and_then(|id| id.open_abort(target).ok()),
    );
    // Only with fuser's own unmount, or once the session thread has ended. An abort can
    // end that thread, whose cleanup could else unmount what the daemon left alone.
    let abort_at_exit = || {
        if let Some(abort) = abort.take() {
            set_exit_abort(Some(abort));
        }
    };
    let fuser_session = UnmountOnDrop {
        session: Some(fuser_session),
        identity: identity.as_ref().ok().copied(),
        target: target.to_owned(),
    };
    let observed = mount_table::control_mounts(target);
    let Some(key) = control_mount_key(observed, control_owner, crate::terminal::write_line) else {
        return MountOutcome::RuntimeFailure;
    };
    // Before the control service reports ready, so a mount that was ready has
    // its record. A process that is killed before this leaves a mount that
    // gran umount refuses.
    #[cfg(test)]
    tests::before_mount_record();
    let saved = match &identity {
        Ok(mounted) => save_mount_record(&custody.record, target, *mounted),
        Err(error) => Err(std::io::Error::other(error.to_string())),
    };
    match saved {
        Ok(record) => custody.alive = Some(record),
        Err(error) if is_mount_by_name(config) => {
            crate::terminal::write_line(format_args!(
                "gran mount: the record for gran umount cannot be saved: {error}"
            ));
            return MountOutcome::RuntimeFailure;
        }
        // gran umount removes this mount without the record.
        Err(error) => crate::terminal::write_line(format_args!(
            "gran mount: the record for gran status cannot be saved, so it will not see when this \
             process has ended: {error}"
        )),
    }
    let (support_service, support_presence) = if let Some(support) = support {
        let Some((mountpoint, roots, endpoint)) = support_proof else {
            crate::terminal::write_line(format_args!("gran mount: support producer unavailable"));
            return MountOutcome::RuntimeFailure;
        };
        let layout = support_layout(mountpoint, key, roots);
        let owners = crate::support_bundle::LiveOwners {
            configuration: support.context.configuration,
            history: support.context.history,
            metrics: support.metrics,
            overlay: support.overlay.map(|overlay| {
                std::sync::Arc::new(move || overlay.try_overlay_bundle())
                    as std::sync::Arc<
                        dyn Fn() -> Result<granary_core::support::BundleOverlay, BundleRefusal>
                            + Send
                            + Sync,
                    >
            }),
        };
        let producer = control::SupportProducer::new(layout, move || {
            collect_support(&support_view, &owners, WallClock.now()).map_err(std::io::Error::other)
        });
        let presence = producer.clone();
        let Some(service) = start_support(
            &detach_target,
            |_target| control::Support::start(control_owner, endpoint, producer),
            crate::terminal::write_line,
        ) else {
            return MountOutcome::RuntimeFailure;
        };
        (Some(service), Some(presence))
    } else {
        (None, None)
    };
    if let Err(error) = control.serving(key, mark.number(), status) {
        crate::terminal::write_line(format_args!("gran mount: control startup failed: {error}"));
        return MountOutcome::RuntimeFailure;
    }
    if let Some((bind, notifier)) = bind {
        view.set_notifier(notifier);
        if let Err(error) = bind(view) {
            granary_client::op_failed(
                granary_client::OperationKind::Session,
                granary_client::FailureClass::Io,
            );
            crate::terminal::write_line(format_args!(
                "gran mount: {}",
                writable_attach_diagnostic(mountpoint, &error)
            ));
            return MountOutcome::RuntimeFailure;
        }
    }
    // The shutdown thread's sender: the daemon keeps it, so the
    // coordinator's channel stays connected while the coordinator runs.
    let tx_shutdown = tx.clone();

    // Producer 1: the session thread, taking the ORIGINAL `tx`.
    // FACT 1: `run` blocks its calling thread in `thread.join()` at any
    // `n_threads` (one for writable mounts and the read-only touching-range
    // experiment, `READ_ONLY_WORKERS` for ordinary read-only mounts),
    // so it needs its own OS thread for the coordinator below to run.
    // `tokio::spawn`/`spawn_blocking` are banned workspace-wide;
    // `std::thread::spawn` is not a `tokio` seam.
    //
    // The send is a `SessionEndedGuard`'s `Drop`, not a bare
    // statement after `run()` — see that type's own doc for why a
    // statement placed there never runs on a panic and hangs the
    // coordinator's `rx.recv()` forever.
    let session_thread = std::thread::spawn(move || {
        let _guard = SessionEndedGuard(tx);
        start_report();
        fuser_session
            .into_inner()
            .map_or(Ok(()), fuser::Session::run)
    });

    let engine = stop.as_ref().map(|(stop, _)| std::sync::Arc::clone(stop));
    let expected = identity.as_ref().ok();
    let check = || {
        let action = daemon_unmount_action(
            expected,
            |identity| identity.check_unmount_target(target),
            || {
                crate::terminal::write_line(format_args!(
                    "gran mount: another mount is at {} and was left alone",
                    escaped_path(mountpoint.as_os_str().as_encoded_bytes())
                ));
            },
        )?;
        if action != UnmountAction::Proceed
            && let Some(producer) = &support_presence
        {
            producer.mark_absent();
        }
        Ok(action)
    };
    let listed = || expected.map_or(Ok(true), granary_fuse::MountIdentity::listed);
    let coordinated = run_coordinator(
        &rx,
        || control.mark_ending(),
        || {
            // Wake reads before the coordinator checks or removes the
            // mount, even if it was notified that the session already ended.
            if let Some(stop) = &stop_reads {
                stop();
            } else if let Some(reads) = &read_resources {
                reads.stop.send_replace(true);
            }
            check()
        },
        metrics,
        engine.as_ref().map(|engine| EngineStop {
            start: |trigger| start_shutdown(std::sync::Arc::clone(engine), tx_shutdown, trigger),
            expire: || engine.expire(),
        }),
        || {
            support_absence_after(
                support_presence.as_ref(),
                || {
                    abort_at_exit();
                    let _wait = stop_signals::HelperWait::start();
                    unmounter.unmount()?;
                    if worker_panicked.load(std::sync::atomic::Ordering::Acquire)
                        && matches!(listed(), Ok(true))
                    {
                        // `run` may have returned at the panicked worker's join and
                        // emptied the slot above, and fuser drops its own unmount's
                        // error. Report the mount as busy so that it is detached.
                        return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
                    }
                    Ok(())
                },
                listed,
            )
        },
        || {
            support_absence_after(
                support_presence.as_ref(),
                || {
                    granary_fuse::detach_unmount_with_retry_check(target, check)
                        .map(|outcome| {
                            if outcome == granary_fuse::DetachOutcome::Detached {
                                granary_client::OperatorDiagnostic::gran_mount_the_mount_was_lazily_detached_mnt_detach().emit();
                            }
                        })
                        .map_err(DetachFailure::from)
                },
                listed,
            )
        },
        || session_thread.join(),
        SESSION_END_GRACE,
        || granary_client::SyncRuntime::now(&granary_client::TokioSyncRuntime),
    );
    if coordinated.joined.is_some() {
        abort_at_exit();
    }
    // `joined` is `None` when the daemon stopped waiting for its session
    // to end: the grace ran out with a descriptor or namespace copy still
    // held, or a signal ended the wait.
    let connection_identity = identity.as_ref().ok().copied();
    let final_listing = identity.and_then(|identity| identity.listed());
    let refusal = if coordinated.refused {
        coordinated.unmount.as_ref().err()
    } else {
        None
    };
    let guidance = unmount_guidance(mountpoint, &final_listing, refusal);
    let gone = matches!(final_listing, Ok(false));
    let session = session_verdict(
        coordinated.refused,
        coordinated.worker_panicked(&worker_panicked),
        unmount_evidence(coordinated.arm, coordinated.unmount, coordinated.detach),
        coordinated.joined,
        || final_listing,
        || connection_identity.and_then(|identity| identity.connection_alive().ok()),
    );
    if let Some(line) = guidance {
        crate::terminal::write_line(format_args!("{line}"));
    }
    // While the lock is still held. A mount that stays keeps its record, so
    // that gran status can show it and gran umount can remove it later.
    if gone && custody.alive.is_some() {
        let _ = custody.record.remove();
    }
    // Before `gran umount` hears the result: a new mount at this path can
    // follow at once, and it needs this lock and the one of the support
    // service. The control thread gives its own hold on this one back just
    // before it sends the result. A collection that still runs after
    // `DONE_BOUND` keeps the lock of the support service a little longer.
    // This holds for the two locks only: with a writable mount, this process
    // keeps the local store until it ends, and a new mount cannot have it
    // before that.
    drop(support_service);
    release_after(custody, &session);
    // Session classification never adds another detach. fuser may already
    // have removed this mount before its worker reports a failure, exposing
    // another filesystem at the same pathname. The coordinator owns the
    // unmount fallback; the administrative command owns its attested detach.
    // Recovers the slot even if the Mutex was poisoned,
    // rather than `.lock().ok()` silently answering None for that case
    // too (indistinguishable from "destroy never ran").
    let report = shutdown_report(coordinated.report, engine.as_deref());
    let outcome = finish_control(control, report, engine.is_some(), &session, || {
        read_cache_close_slot(&cache_close)
    });
    let line = mount_status_line(
        "gran mount",
        stop.map(|(_, store)| (report, store)),
        outcome,
    );
    crate::terminal::write_line(format_args!("{line}"));
    // Written here — after the session has ended AND the cache has
    // closed (both folded into `outcome` above already), and ONLY on a
    // clean exit. A `RuntimeFailure`/`CacheCloseFailed` outcome means
    // the session did not end the way this measurement needs, the same
    // reasoning the server's own writer uses for `DeadlineExpired`.
    if outcome == MountOutcome::Clean {
        write_wire_snapshot_if_requested(
            wire.config.as_ref(),
            &wire.handle,
            Some(&wire.endpoint),
            wire.pinned_seq,
        );
    }
    if matches!(
        session,
        SessionVerdict::Joined(granary_fuse::SessionEnd::Clean)
    ) {
        // After any other end a notice can still hold /dev/fuse at the exit.
        set_exit_abort(None);
    }
    outcome
}
