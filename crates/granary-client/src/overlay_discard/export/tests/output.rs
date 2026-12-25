// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Where an export writes, when it counts as complete, and what it refuses.

use super::*;
use granary_core::{overlay_ownership as o, testkit::ownership_fixture};

const DONE: OverlayExport = OverlayExport {
    stage_count: 1,
    history_count: 1,
    findings: false,
};

fn destination(refusal: PrivateArchiveRefusal) -> Result<OverlayExport, Error> {
    Err(Error::Destination(PrivateArchiveError::Refused(refusal)))
}

fn mode(path: &Path) -> u32 {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    metadata.mode() & 0o7777
}

#[test]
fn modes_do_not_depend_on_the_umask() {
    // The umask belongs to the process, so each one is set in a child.
    const CHILD: &str = "GRANARY_OVERLAY_EXPORT_UMASK";
    const NAME: &str = "overlay_discard::export::tests::output::modes_do_not_depend_on_the_umask";
    let Some(mask) = std::env::var_os(CHILD) else {
        let passed = format!("test {NAME} ... ok");
        for mask in ["777", "0"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, mask)
                .output()
                .unwrap();
            assert!(output.status.success(), "{mask}: {output:?}");
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            assert!(
                stdout.lines().any(|line| line == "running 1 test")
                    && stdout.lines().any(|line| line == passed)
                    && stdout.contains("test result: ok. 1 passed; 0 failed;"),
                "{mask}: child did not run {NAME}: {stdout}"
            );
        }
        return;
    };
    let mask = mode_t::from_str_radix(mask.to_str().unwrap(), 8).unwrap();
    let work = one_file();
    work.seal();
    let previous = umask(Mode::from_bits_truncate(mask));
    let result = export_overlay(&work.root, SCOPE, &work.volume, &work.output());
    umask(previous);
    assert_eq!(result, Ok(DONE));
    let out = work.output();
    let content = out.join("by-id");
    let modes = [
        &out,
        &content,
        &out.join(MANIFEST),
        &content.join("0000000000000001"),
    ]
    .map(|path| mode(path));
    assert_eq!(modes, [0o700, 0o700, 0o600, 0o600]);
}

#[test]
fn an_existing_output_is_refused_and_not_changed() {
    let work = one_file();
    work.seal();
    create_directory(&work.output(), 0o700);
    put(&work.output().join("mine"), b"keep");
    let before = snapshot(&work.outside);
    assert_eq!(
        work.export(),
        destination(PrivateArchiveRefusal::OutputAlreadyExists)
    );
    assert_eq!(snapshot(&work.outside), before);
}

#[test]
fn the_output_must_lie_in_a_private_folder_outside_the_store() {
    let work = one_file();
    work.seal();
    let open = work.root.with_file_name("open");
    create_directory(&open, 0o755);
    let alias = work.root.with_file_name("alias");
    #[expect(
        clippy::disallowed_methods,
        reason = "plant a link in the test-owned scratch tree"
    )]
    std::os::unix::fs::symlink(&work.root, &alias).unwrap();
    for (output, refusal) in [
        (
            open.join("out"),
            PrivateArchiveRefusal::OutputParentMustBeInvokingUidAnd0700,
        ),
        (
            work.root.join("out"),
            PrivateArchiveRefusal::OutputInsideSourceTree,
        ),
        (
            work.root.join("overlay/out"),
            PrivateArchiveRefusal::OutputInsideSourceTree,
        ),
        (
            alias.join("out"),
            PrivateArchiveRefusal::OutputPathContainsSymlinkOrNonDirectory,
        ),
        (
            work.outside.join("absent/out"),
            PrivateArchiveRefusal::OutputPathUnavailable,
        ),
        (
            PathBuf::from("relative"),
            PrivateArchiveRefusal::InvalidOutputPath,
        ),
    ] {
        let result = work.export_with(&output, &mut |_, _| Ok(()));
        assert_eq!(result, destination(refusal), "{}", output.display());
    }
    let mut identities = Vec::new();
    let mut read =
        |store: &Store, selection: &Selection, initial: &Evidence, _: &VerifySelection<'_>| {
            let selected = Selected {
                store,
                selection,
                initial,
                scope: hex(&SCOPE),
                volume: &work.volume,
            };
            identities = selected.sources().unwrap().1;
        };
    run_selected(
        &work.root,
        SCOPE,
        &work.volume,
        Action::Export(&mut read),
        &mut |_, _| Err(DURABILITY),
        |_, _, _| Err(std::io::Error::other("an export moves nothing")),
    )
    .unwrap();
    for folder in [
        work.root.clone(),
        work.root.join("overlay"),
        work.root.join("overlay").join(hex(&SCOPE)),
        work.area.clone(),
    ] {
        let id = fsguard::testutil::directory_identity(&folder);
        assert!(identities.contains(&id), "{}", folder.display());
    }
}

#[test]
fn a_failure_at_any_step_never_reports_an_export() {
    let work = one_file();
    work.seal();
    let mut steps = Vec::new();
    let all = work.outside.join("all");
    let result = work.export_with(&all, &mut |label, done| {
        steps.push((label.to_owned(), done));
        Ok(())
    });
    assert_eq!(result, Ok(DONE));
    let done: Vec<_> = steps
        .iter()
        .filter_map(|(label, done)| done.then_some(label.as_str()))
        .collect();
    assert_eq!(
        done,
        [
            "write", "file", "by-id", "output", "write", "file", "rename", "output", "parent",
        ],
        "each kind of step is reached in order: {steps:?}"
    );
    let renamed = steps
        .iter()
        .position(|step| step == &("rename".to_owned(), true))
        .unwrap();
    for failed in 0..steps.len() {
        let output = work.outside.join(format!("failed-{failed}"));
        let mut count = 0;
        let result = work.export_with(&output, &mut |_, _| {
            count += 1;
            if count == failed + 1 {
                Err(DURABILITY)
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err(Error::Output), "step {failed}");
        let folder = fsguard::open_directory(&output).unwrap();
        let complete = disk::names(&folder).unwrap().contains(&MANIFEST.into());
        assert_eq!(complete, failed >= renamed, "step {failed}");
    }
}

#[test]
fn corruption_after_sync_refuses_both_payload_and_manifest() {
    use std::os::unix::fs::FileExt as _;

    let work = one_file();
    work.seal();
    for (target, relative) in [(1, "by-id/0000000000000001"), (2, MANIFEST_NEXT)] {
        let output = work.outside.join(format!("corrupt-{target}"));
        let mut files = 0;
        let result = work.export_with(&output, &mut |label, done| {
            if (label, done) == ("file", true) {
                files += 1;
                if files == target {
                    let path = output.join(relative);
                    let parent = fsguard::open_directory(path.parent().unwrap()).unwrap();
                    let file = at::regular_write(&parent, path.file_name().unwrap(), &path, false)
                        .unwrap();
                    file.write_all_at(b"!", 0).unwrap();
                }
            }
            Ok(())
        });
        assert_eq!(files, target);
        assert_eq!(result, Err(Error::Output), "{relative}");
        let folder = fsguard::open_directory(&output).unwrap();
        assert!(!disk::names(&folder).unwrap().contains(&MANIFEST.into()));
    }
}

#[test]
fn a_write_size_overflow_is_refused_before_writing() {
    let work = Work::new();
    let directory = fsguard::open_directory(&work.outside).unwrap();
    let mut file = NewFile::create(&directory, "overflow").unwrap();
    file.size = u64::MAX;
    let mut calls = 0;
    assert_eq!(
        file.write(
            &mut |_, _| {
                calls += 1;
                Ok(())
            },
            b"x"
        ),
        Err(Error::Output)
    );
    assert_eq!(calls, 0);
    assert_eq!(file.file.metadata().unwrap().len(), 0);
    assert_eq!(file.size, u64::MAX);
}

#[test]
fn a_staging_io_error_during_replay_gives_no_manifest() {
    use std::os::unix::fs::FileExt as _;

    let mut work = one_file();
    work.records.push(truncate(1, 3));
    work.seal();
    let path = work.staging(1);
    let directory = fsguard::open_directory(path.parent().unwrap()).unwrap();
    let file = at::regular_write(&directory, path.file_name().unwrap(), &path, false).unwrap();
    let header = j::STAGING_HEADER_LEN as u64;
    let mut cut = false;
    let result = export_with(
        &work.root,
        work.scope,
        &work.volume,
        &work.output(),
        &mut |label, done| {
            if (label, done) == ("file", true) && !cut {
                // The staged bytes have been copied. Make the next positional read short.
                file.set_len(header).unwrap();
                cut = true;
            }
            if (label, done) == ("by-id", true) {
                // A later inventory would see the original bytes again.
                file.write_all_at(b"ab", header).unwrap();
            }
            Ok(())
        },
    );
    file.write_all_at(b"ab", header).unwrap();
    assert!(cut);
    assert_eq!(result, Err(Error::Source));
    let folder = fsguard::open_directory(&work.output()).unwrap();
    assert_eq!(disk::names(&folder).unwrap(), ["by-id"]);
}

#[test]
fn a_store_that_changes_during_the_export_gives_no_manifest() {
    let work = one_file();
    work.seal();
    let mut changed = false;
    let result = export_with(
        &work.root,
        SCOPE,
        &work.volume,
        &work.output(),
        &mut |label, done| {
            if (label, done) == ("by-id", true) {
                work.staged(2, MarkState::Absent, b"late");
                changed = true;
            }
            Ok(())
        },
    );
    assert!(changed);
    assert_eq!(result, Err(Error::Source));
    let folder = fsguard::open_directory(&work.output()).unwrap();
    assert_eq!(disk::names(&folder).unwrap(), ["by-id"]);
}

#[test]
fn rebinding_the_source_before_manifest_rename_refuses_completion() {
    use crate::overlay_discard::tests::replace_root;

    for depth in 0..=3 {
        for relocate_children in [false, true] {
            let work = one_file();
            work.seal();
            let victim = work.area.ancestors().nth(3 - depth).unwrap();
            let replacement = work.outside.join("replacement");
            create_directory(&replacement, 0o700);
            let staged = work.staging(1);
            let before = snapshot(&staged);
            let mut rebound = false;
            let result = export_with(
                &work.root,
                work.scope,
                &work.volume,
                &work.output(),
                &mut |label, done| {
                    if (label, done) == ("rename", false) {
                        let parked = replace_root(victim, &replacement);
                        if relocate_children {
                            let from = fsguard::open_directory(&parked).unwrap();
                            let to = fsguard::open_directory(victim).unwrap();
                            for leaf in disk::names(&from).unwrap() {
                                nix::fcntl::renameat(
                                    &from,
                                    leaf.as_os_str(),
                                    &to,
                                    leaf.as_os_str(),
                                )
                                .unwrap();
                            }
                            assert_eq!(snapshot(&staged), before);
                        } else {
                            // The pinned parents still lead to all the original children.
                            let saved = parked.join(staged.strip_prefix(victim).unwrap());
                            assert_eq!(snapshot(&saved), before);
                        }
                        rebound = true;
                    }
                    Ok(())
                },
            );
            assert!(rebound);
            assert_eq!(result, Err(Error::Source), "{depth}, {relocate_children}");
            let folder = fsguard::open_directory(&work.output()).unwrap();
            assert!(!disk::names(&folder).unwrap().contains(&MANIFEST.into()));
        }
    }
}

#[test]
fn an_oversized_journal_is_refused_without_reading_its_body() {
    use crate::overlay_discard::inventory::JOURNAL_READS;

    let work = one_file();
    work.seal();
    let before = JOURNAL_READS.get();
    assert_eq!(work.export(), Ok(DONE));
    assert!(JOURNAL_READS.get() > before);

    let work = one_file();
    work.seal();
    let path = work.area.join("journal");
    let dir = fsguard::open_directory(&work.area).unwrap();
    let file = at::regular_write(&dir, OsStr::new("journal"), &path, false).unwrap();
    // Extend the logical length without writing a large body.
    file.set_len(j::JOURNAL_MAX as u64 + 1).unwrap();
    let before = JOURNAL_READS.get();
    let result = work.export();
    assert_eq!(JOURNAL_READS.get(), before);
    assert_eq!(result, Err(Error::Selection(Refusal::JournalTooLarge)));
    let folder = fsguard::open_directory(&work.outside).unwrap();
    assert!(disk::names(&folder).unwrap().is_empty());
}

#[test]
fn a_store_without_local_work_is_refused_before_anything_is_written() {
    let mut work = Work::new();
    work.records = vec![Record::IntentRegistered {
        generation: 1,
        prepared_root: GrainId::of(b"registered"),
        cause: j::IntentCause::DirectorySync,
    }];
    work.seal();
    assert_eq!(work.export(), Err(Error::NothingToExport));
    let folder = fsguard::open_directory(&work.outside).unwrap();
    assert_eq!(disk::names(&folder).unwrap().len(), 0);
}

#[test]
fn a_torn_journal_end_is_exported_with_a_finding() {
    let mut work = one_file();
    work.tail = vec![1];
    let copied = work.copied(true);
    assert_eq!(copied.rows[0].last().unwrap(), "torn");
    assert_eq!(copied.findings(1), "ok");
    assert_eq!(copied.rows("end"), ["1 1 findings"]);
}

/// Returns the fixture scope digest and encoded ownership for the volume.
fn ownership(volume: &VolumeName) -> (String, Vec<u8>) {
    let carrier = o::Carrier {
        volume: volume.clone(),
        writer: WRITER,
        ..ownership_fixture()
    };
    let scope = carrier.scope.digest().unwrap();
    (scope, o::encode(&carrier).unwrap())
}

#[test]
fn an_unusable_journal_header_is_refused_with_usable_and_damaged_ownership() {
    let usable = |volume: &VolumeName| ownership(volume).1;
    let damaged = |_: &VolumeName| b"not an ownership record".to_vec();
    let foreign = Err(Error::Selection(FOREIGN));
    for (carrier, expected) in [
        (
            &usable as &dyn Fn(&VolumeName) -> Vec<u8>,
            Err(Error::Journal),
        ),
        (&damaged, foreign),
    ] {
        let (scope, _) = ownership(&VolumeName::from_bytes(b"vol").unwrap());
        let work = Work::in_scope(&scope);
        work.staged(1, MarkState::Absent, b"ab");
        put(&work.area.join("writer"), &work.writer().encode().unwrap());
        let mut journal = work.header.encode().unwrap();
        journal[20] ^= 1;
        put(&work.area.join("journal"), &journal);
        put(&work.area.join("ownership"), &carrier(&work.volume));
        let result = work.export();
        assert_eq!(result, expected);
        let folder = fsguard::open_directory(&work.outside).unwrap();
        assert_eq!(disk::names(&folder).unwrap().len(), 0);
    }
}

#[test]
fn a_damaged_journal_and_another_writer_are_refused() {
    let mut damaged = one_file();
    let content = damaged.content(b"ab");
    damaged.records.push(synced(1, content, 2, 1));
    let mut journal = j::encode_journal(&damaged.header, &damaged.records).unwrap();
    // A synced record behind the damage proves that it is not a torn end.
    let first = j::encode_journal(&damaged.header, &damaged.records[..1]).unwrap();
    journal[first.len() + 45] ^= 1;
    damaged.records.clear();
    damaged.tail = journal.split_off(j::JOURNAL_HEADER_LEN);
    damaged.seal();
    assert_eq!(damaged.export(), Err(Error::Journal));

    let mut above = one_file();
    let content = above.content(b"ab");
    above.records.push(synced(1, content, 2, CEILING + 1));
    above.seal();
    assert_eq!(above.export(), Err(Error::Journal));

    let mut foreign = one_file();
    foreign.header.writer = [9; 16];
    foreign.seal();
    assert_eq!(foreign.export(), Err(Error::Selection(FOREIGN)));
}

#[test]
fn a_store_the_export_cannot_select_is_refused() {
    let refused = |reason| Err(Error::Selection(reason));
    let folder = |work: &Work, path: &Path| {
        let mut io = OverlayDisk::new(&work.root, nix::unistd::geteuid().as_raw());
        io.create_directory(path).unwrap();
    };

    let work = one_file();
    work.seal();
    let held = Store::open(&work.root).unwrap();
    assert_eq!(work.export(), refused(Refusal::Busy));
    drop(held);
    assert_eq!(work.export(), Ok(DONE));

    let work = one_file();
    work.seal();
    let other = work.root.join("overlay").join(hex(&[3; 32]));
    folder(&work, &other);
    folder(&work, &other.join("vol"));
    assert_eq!(work.export(), refused(Refusal::AmbiguousCustody));

    let work = one_file();
    work.seal();
    folder(&work, &work.area.join("unmerged"));
    assert_eq!(work.export(), Ok(DONE));
    put(&work.area.join("unmerged/0000000000000001.path.next"), b"");
    let result = work.export_with(&work.outside.join("second"), &mut |_, _| Ok(()));
    assert_eq!(result, Err(Error::Unmerged));
}

#[test]
fn an_archived_store_is_exported_until_it_changes() {
    let mut work = one_file();
    work.seal();
    let discard = |tuple| crate::discard_overlay(&work.root, SCOPE, &work.volume, tuple);
    let name = discard(None).unwrap().name;
    let tuple = (name.writer, name.incarnation);
    let intent = work.area.with_file_name(name.leaf(true));
    put(&intent, b"");
    assert_eq!(work.export(), Err(Error::Selection(Refusal::Pending)));
    discard(Some(tuple)).unwrap();
    assert_eq!(work.export(), Ok(DONE));
    work.area = work.area.with_file_name(name.leaf(false));
    work.staged(2, MarkState::Absent, b"late");
    let result = work.export_with(&work.outside.join("second"), &mut |_, _| Ok(()));
    assert_eq!(result, Err(Error::Selection(CHANGED)));
}

#[test]
fn a_file_that_is_only_noted_counts_as_local_work_for_the_export_alone() {
    let publication = |work: &Work| {
        let folder = work.root.join("publications");
        let mut io = OverlayDisk::new(&work.root, nix::unistd::geteuid().as_raw());
        io.create_directory(&folder).unwrap();
        io.create_directory(&folder.join(hex(&SCOPE))).unwrap();
        folder.join(hex(&SCOPE)).join("vol.sub")
    };
    let ownership = |work: &Work| work.area.join("ownership");
    for (file, noted) in [
        (&ownership as &dyn Fn(&Work) -> PathBuf, "ownership"),
        (&publication, "publications/vol.sub"),
    ] {
        let work = Work::new();
        work.seal();
        assert_eq!(work.export(), Err(Error::NothingToExport));
        put(&file(&work), b"damaged");
        let discard = crate::discard_overlay(&work.root, SCOPE, &work.volume, None);
        assert_eq!(discard.unwrap_err().reason(), FOREIGN, "{noted}");
        let copied = work.copied_as_is(true);
        assert_eq!(copied.rows("unusable"), [noted]);
        assert_eq!(copied.rows("end"), ["0 0 findings"]);
    }
}

#[test]
fn interrupted_reads_are_retried_when_checking_written_files() {
    struct Interrupted<'a> {
        chunks: &'a [Result<&'a [u8], std::io::ErrorKind>],
    }

    impl std::io::Read for Interrupted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((head, tail)) = self.chunks.split_first() else {
                return Ok(0);
            };
            self.chunks = tail;
            match head {
                Ok(bytes) => {
                    let mut slice = *bytes;
                    std::io::Read::read(&mut slice, buf)
                }
                Err(kind) => Err(std::io::Error::from(*kind)),
            }
        }
    }

    let reader = Interrupted {
        chunks: &[
            Err(std::io::ErrorKind::Interrupted),
            Ok(b"a"),
            Err(std::io::ErrorKind::Interrupted),
            Ok(b"b"),
        ],
    };
    assert_eq!(hash_reader(reader), Ok(*GrainId::of(b"ab").digest()));
    let broken = Interrupted {
        chunks: &[Err(std::io::ErrorKind::Other)],
    };
    assert_eq!(hash_reader(broken), Err(Error::Output));
}
