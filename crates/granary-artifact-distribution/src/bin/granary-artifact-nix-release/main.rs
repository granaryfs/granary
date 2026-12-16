// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publish a realized Nix closure as a signed `GranaryFS` release.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
use granary_artifact_distribution::nix_release::gran_publish::LandedRelease;
use granary_artifact_distribution::nix_release::gran_publish::{
    Connection, GranProcess, GranPublisher, PublishConfig, validate_key_seed,
    validate_publisher_key,
};
use granary_artifact_distribution::nix_release::narinfo::TrustedPublicKey;
use granary_bench::json::Json;
use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{self, LeakedRoot, ProcessHost, PublicationReceipt};
use granary_bench::nix_closure::store_path::StoreBasename;
use granary_core::{hash::GrainId, root::VolumeName};

const USAGE: &str = "\
Usage: granary-artifact-nix-release --nix-bin DIR --gran PATH --writer-dir DIR --volume NAME
       --key-seed FILE --publisher-key ed25519:HEX --endpoint URL --pin sha256/PIN
       --root /nix/store/PATH --trusted-public-key NAME:BASE64 --output-dir NEW_DIR

Repeat --root, --pin and --trusted-public-key as needed. --nix-bin is a
directory whose nix and nix-store resolve, after following symlinks, into
the qualified Nix in the Nix store (for example
/nix/store/HASH-nix-2.34.6/bin, or a profile bin directory that links
there); other locations are refused. Supply an
existing regular signing seed file for gran. The output directory must not
exist.
Requires Linux. One pinned mount observes the landed signed root and checks
every path and every file byte a client can be served from that root.
If removing the verification directory fails, the command exits nonzero
and reports that the release was verified.";

#[derive(Debug)]
struct Args {
    nix_bin: PathBuf,
    gran: PathBuf,
    writer_dir: PathBuf,
    volume: VolumeName,
    key_seed: PathBuf,
    publisher: String,
    connection: Connection,
    roots: Vec<StoreBasename>,
    trusted_public_keys: Vec<TrustedPublicKey>,
    output_dir: PathBuf,
}

impl Args {
    fn parse(raw: Vec<OsString>) -> Result<Self, String> {
        let mut args = raw.into_iter();
        let mut single = BTreeMap::new();
        let mut pins = Vec::new();
        let mut roots = Vec::new();
        let mut trusted_public_keys = Vec::new();
        while let Some(flag) = args.next() {
            let Some(
                name @ ("--nix-bin"
                | "--gran"
                | "--writer-dir"
                | "--volume"
                | "--key-seed"
                | "--publisher-key"
                | "--endpoint"
                | "--pin"
                | "--root"
                | "--trusted-public-key"
                | "--output-dir"),
            ) = flag.to_str()
            else {
                return Err("unknown release option. See --help".into());
            };
            let value = args
                .next()
                .filter(|arg| !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("{name} needs a value"))?;
            match name {
                "--pin" => pins.push(text(name, value)?),
                "--trusted-public-key" => trusted_public_keys.push(
                    text(name, value)?
                        .parse()
                        .map_err(|e| format!("{name}: {e}"))?,
                ),
                "--root" => roots.push(
                    StoreBasename::from_store_path(&text(name, value)?)
                        .map_err(|e| format!("--root: {e}"))?,
                ),
                _ => {
                    if single.insert(name.to_owned(), value).is_some() {
                        return Err(format!("duplicate {name}"));
                    }
                }
            }
        }

        if roots.is_empty() || trusted_public_keys.is_empty() {
            return Err("at least one --root and --trusted-public-key are required".into());
        }
        TrustedPublicKey::validate_set(&trusted_public_keys)?;
        let mut need = |name: &str| {
            single
                .remove(name)
                .ok_or_else(|| format!("{name} is required"))
        };
        let endpoint = text("--endpoint", need("--endpoint")?)?;
        let connection = Connection::new(endpoint, pins)?;
        let publisher = text("--publisher-key", need("--publisher-key")?)?;
        validate_publisher_key(&publisher)?;
        let volume = VolumeName::new(text("--volume", need("--volume")?)?)
            .map_err(|e| format!("--volume: {e}"))?;
        Ok(Self {
            nix_bin: need("--nix-bin")?.into(),
            gran: {
                // The mount child runs with a fixed PATH, so a bare name could
                // publish with one gran and verify with another.
                let gran = PathBuf::from(need("--gran")?);
                if !gran.is_absolute() {
                    return Err("--gran must be an absolute path".into());
                }
                gran
            },
            writer_dir: need("--writer-dir")?.into(),
            volume,
            key_seed: need("--key-seed")?.into(),
            publisher,
            connection,
            roots,
            trusted_public_keys,
            output_dir: need("--output-dir")?.into(),
        })
    }
}

fn text(flag: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{flag} needs a UTF-8 value"))
}

fn run(args: Args) -> Result<(), String> {
    validate_key_seed(&args.key_seed)?;
    let mut nix = ProcessHost::new(args.nix_bin.join("nix"), args.nix_bin.join("nix-store"))
        .map_err(|error| format!("nix client: {error}"))?;

    let out = &create_protected_output(&args.output_dir)?;
    let roots_dir = out.join("roots");
    let stage = out.join("stage");
    fs::create_dir(&roots_dir)
        .and_then(|()| fs::create_dir(&stage))
        .map_err(|e| format!("create preflight directories: {e}"))?;

    let dry = preflight::dry_run(&mut nix, &roots_dir, &args.roots);
    dry.outcome
        .map_err(|error| format!("dry run: {error}{}", leaks(&dry.leaked_roots)))?;
    if !dry.leaked_roots.is_empty() {
        return Err(format!(
            "dry-run cleanup failed{}",
            leaks(&dry.leaked_roots)
        ));
    }

    // Both hosts run the same qualified binaries. The cache copy is called
    // from inside preflight while it still owns the GC roots.
    let mut copy_host = nix.clone();
    let mut gran = GranProcess::new(args.gran);
    let config = PublishConfig {
        writer_dir: args.writer_dir,
        release_dir: out.join("release"),
        volume: args.volume,
        key_seed: args.key_seed,
        publisher_key: args.publisher,
        connection: args.connection,
        trusted_public_keys: args.trusted_public_keys,
    };
    let mut publisher = GranPublisher::new(&mut copy_host, &mut gran, &config);
    let report =
        preflight::stage_and_publish(&mut nix, &roots_dir, &stage, &args.roots, &mut publisher);
    // Keep stdout before propagating any publication or verification failure.
    // An unresolved report can describe a publication that may have landed.
    if let Some(stdout) = publisher.publish_stdout() {
        fs::write(out.join("publish.stdout"), stdout).map_err(|e| {
            let publication = match &report.outcome {
                Ok(landed) => landed_summary(&landed.receipt),
                Err(error) => error.to_string(),
            };
            format!(
                "{publication}. Writing publish.stdout failed: {e}{}",
                leaks(&report.leaked_roots)
            )
        })?;
    }
    let release = publisher.into_landed_release();
    let landed = report
        .outcome
        .map_err(|error| format!("{error}{}", leaks(&report.leaked_roots)))?;
    let receipt = &landed.receipt;
    let release = release.ok_or("missing release check for landed publication")?;
    let cleanup = verify_on_host(&mut gran, out, receipt, &landed.plan, &release, &config)
        .map_err(|error| {
            format!(
                "{} but mounted verification failed: {error}{}",
                landed_summary(receipt),
                leaks(&report.leaked_roots)
            )
        })?;
    if let Some(error) = cleanup {
        return Err(format!(
            "{} and was verified on a pinned mount, but cleanup failed: {error}{}",
            landed_summary(receipt),
            leaks(&report.leaked_roots)
        ));
    }

    let json = report_json(
        &landed.plan,
        receipt,
        release.manifest_root(),
        &config.publisher_key,
        &report.leaked_roots,
    );
    let temp = out.join("report.json.tmp");
    fs::write(&temp, json.to_pretty())
        .and_then(|()| fs::rename(temp, out.join("report.json")))
        .map_err(|e| {
            format!(
                "{} but report write failed: {e}{}",
                landed_summary(receipt),
                leaks(&report.leaked_roots)
            )
        })?;
    if !report.leaked_roots.is_empty() {
        return Err(format!(
            "release landed and was verified on a pinned mount, but cleanup failed{}",
            leaks(&report.leaked_roots)
        ));
    }
    Ok(())
}

const LINUX_REQUIRED: &str =
    "granary-artifact-nix-release requires Linux for pinned mount verification";

#[cfg(target_os = "linux")]
use granary_artifact_distribution::nix_release::gran_publish::verify_mounted_release as verify_on_host;

#[cfg(not(target_os = "linux"))]
fn verify_on_host(
    _: &mut GranProcess,
    _: &Path,
    _: &PublicationReceipt,
    _: &ClosurePlan,
    _: &LandedRelease,
    _: &PublishConfig,
) -> Result<Option<String>, String> {
    Err(LINUX_REQUIRED.into())
}

fn landed_summary(receipt: &PublicationReceipt) -> String {
    format!(
        "landed {} seq={} root={}",
        receipt.volume, receipt.seq, receipt.root
    )
}

/// Create the output directory where only this user or root can rename
/// anything on its path, and return the path every later step uses.
///
/// The verifier and cleanup address the output tree by pathname, so the
/// stated threat model (a hostile process with the publisher's own UID is
/// out of scope) holds only if no other user can rename the directory or
/// an ancestor. The parent is canonicalized first and every directory from
/// it up to `/` must be owned by this effective UID or root and must not be
/// group- or world-writable unless sticky, as `/tmp` is. The directory is
/// then created under that canonical parent and must be a directory owned
/// by this effective UID; the canonical path is used from then on, so a
/// symlink in the argument cannot redirect later steps. This assumes local
/// Linux filesystems in one mount namespace and does not inspect POSIX ACLs
/// beyond the group mode bits or the provenance of bind mounts.
fn create_protected_output(requested: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;

    let name = requested
        .file_name()
        .ok_or("--output-dir must end in a directory name")?;
    let parent = match requested.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|e| format!("resolve output parent: {e}"))?;
    let publisher = nix::unistd::geteuid().as_raw();
    check_protected_ancestors(&parent, publisher)?;
    let out = parent.join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .map_err(|e| format!("create fresh output directory: {e}"))?;
    let meta = fs::symlink_metadata(&out).map_err(|e| format!("inspect output directory: {e}"))?;
    if !meta.is_dir() || meta.uid() != publisher {
        return Err("the new output directory is not a directory owned by this user".into());
    }
    Ok(out)
}

/// Refuse `dir` or any of its ancestors that another user could rename
/// entries in: owned by neither `publisher` nor root, or group- or
/// world-writable without the sticky bit.
fn check_protected_ancestors(dir: &Path, publisher: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let mut current = Some(dir);
    while let Some(dir) = current {
        let meta =
            fs::symlink_metadata(dir).map_err(|e| format!("inspect {}: {e}", dir.display()))?;
        let owner_ok = meta.uid() == publisher || meta.uid() == 0;
        let others_can_rename = meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if !meta.is_dir() || !owner_ok || others_can_rename {
            return Err(format!(
                "output directory ancestor {} must be owned by this user or root and not \
                 writable by others unless sticky",
                dir.display()
            ));
        }
        current = dir.parent();
    }
    Ok(())
}

fn leaks(leaked: &[LeakedRoot]) -> String {
    if leaked.is_empty() {
        return String::new();
    }
    format!(
        ". {} leaked GC root link(s) or directories: {:?}",
        leaked.len(),
        leaked
            .iter()
            .take(granary_bench::nix_closure::MAX_DIAGNOSTICS)
            .collect::<Vec<_>>()
    )
}

fn report_json(
    plan: &ClosurePlan,
    receipt: &PublicationReceipt,
    manifest_root: GrainId,
    publisher: &str,
    leaked: &[LeakedRoot],
) -> Json {
    fn obj<const N: usize>(items: [(&str, Json); N]) -> Json {
        Json::Obj(
            items
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    }

    let descriptor = receipt.descriptor.to_string();
    let root = receipt.root.to_string();
    obj([
        ("descriptor_id", Json::s(&descriptor)),
        ("object_count", Json::UInt(plan.objects().len() as u64)),
        ("total_nar_bytes", Json::UInt(plan.total_nar_bytes())),
        ("volume", Json::s(&receipt.volume)),
        ("seq", Json::UInt(receipt.seq)),
        ("root", Json::s(&root)),
        ("manifest_root", Json::s(manifest_root.to_string())),
        ("publisher", Json::s(publisher)),
        (
            "verification",
            obj([
                (
                    "root_identity",
                    Json::s(
                        "One publisher-key verified mount observed the landed volume, sequence, signed root and manifest root.",
                    ),
                ),
                (
                    "served_tree",
                    Json::s(
                        "The mounted tree matched the checked paths and types. Every file byte a client can be served from that root was checked by length and SHA-256, and the descriptor was compared byte for byte.",
                    ),
                ),
            ]),
        ),
        (
            "leaked_roots",
            Json::Arr(
                leaked
                    .iter()
                    .map(|entry| {
                        obj([
                            ("link", Json::s(entry.link.to_string_lossy())),
                            ("why", Json::s(&entry.why)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "receipt_fields",
            obj([
                ("volume", Json::s(&receipt.volume)),
                ("sequence", Json::UInt(receipt.seq)),
                ("publisher", Json::s(publisher)),
                ("root", Json::s(root)),
                ("evidence", Json::s(descriptor)),
            ]),
        ),
    ])
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !cfg!(target_os = "linux") {
        eprintln!("granary-artifact-nix-release: {LINUX_REQUIRED}");
        return ExitCode::FAILURE;
    }
    match Args::parse(args).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("granary-artifact-nix-release: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
