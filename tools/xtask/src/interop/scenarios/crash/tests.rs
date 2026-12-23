#![expect(
    clippy::missing_errors_doc,
    reason = "test functions return `Result` only so the harness reports propagated fixture failures; no caller branches on them"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test functions report failed assertions by panicking into the harness; they have no caller-facing panic contract"
)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "assertion failures belong to the test harness while fallible fixture setup propagates through `?`"
)]

use super::*;

use super::super::journal_fixtures::journal_fixture_directory;

#[test]
fn identical_counts_cannot_hide_a_different_flush_target() {
    let filesystem = StorageEffect::Flush {
        target: ext4_core::StorageTarget::Filesystem,
    };
    let journal = StorageEffect::Flush {
        target: ext4_core::StorageTarget::ExternalJournal,
    };
    let cut = EffectCut {
        effect: 2,
        persistence: CrashPersistence::DurableOnly,
    };
    let run = EffectBoundaryRun {
        effects: vec![filesystem, filesystem],
        completed: false,
        commit: MutationCommit::Pending,
    };
    assert!(require_stopped_effect("recovery", &[journal, filesystem], cut, run).is_err());
}

#[test]
fn only_failed_cuts_retain_their_images_and_cut_label() -> TaskResult<()> {
    let root = crate::process::repository_root()?;
    let task = "fault-evidence-contract";
    let directory = create_task_directory(&root, task)?;
    let operation = (|| -> TaskResult<()> {
        let filesystem = directory.join("filesystem.img");
        let journal = directory.join("external-journal.img");
        fs::write(&filesystem, b"filesystem bytes")?;
        fs::write(&journal, b"journal bytes")?;
        let images = [filesystem.as_path(), journal.as_path()];
        preserve_failed_cut(Ok(()), &directory, "successful-cut", &images)?;
        assert!(!directory.join("fault-evidence").exists());

        let label = "recovery-effect-7-durable";
        let result: TaskResult<()> = Err(io::Error::other("recovery error").into());
        let kept = preserve_failed_cut(result, &directory, label, &images);
        assert!(kept.is_err_and(|error| error.to_string() == "recovery error"));
        let evidence = directory.join("fault-evidence").join(label);
        assert_eq!(
            fs::read(evidence.join("filesystem.img"))?,
            b"filesystem bytes"
        );
        assert_eq!(
            fs::read(evidence.join("external-journal.img"))?,
            b"journal bytes"
        );
        assert_eq!(
            fs::read_to_string(evidence.join("failure.txt"))?,
            format!("{label}\nrecovery error\n")
        );
        Ok(())
    })();
    combine_verification_and_cleanup(operation, remove_task_directory(&root, &directory, task))
}

#[test]
fn fault_matrix_covers_sector_prefixes_and_reordered_writes() -> TaskResult<()> {
    use ext4_core::StorageTarget::{ExternalJournal, Filesystem};
    let effects = [
        StorageEffect::Write {
            target: Filesystem,
            bytes: 512,
        },
        StorageEffect::Write {
            target: Filesystem,
            bytes: 1024,
        },
        StorageEffect::Flush {
            target: ExternalJournal,
        },
        StorageEffect::Flush { target: Filesystem },
    ];
    let cuts = enumerate_effect_cuts(&effects)?;
    for prefix in [512, 1024] {
        for others in [PendingPersistence::Lost, PendingPersistence::Complete] {
            assert!(cuts.contains(&EffectCut {
                effect: 2,
                persistence: CrashPersistence::Write {
                    target: Filesystem,
                    from_end: 0,
                    prefix,
                    others,
                }
            }));
        }
    }
    assert!(cuts.contains(&EffectCut {
        effect: 3,
        persistence: CrashPersistence::Write {
            target: Filesystem,
            from_end: 1,
            prefix: 512,
            others: PendingPersistence::Lost,
        }
    }));
    assert_eq!(cuts.iter().filter(|cut| cut.effect == 4).count(), 1);
    assert!(
        enumerate_effect_cuts(&[StorageEffect::Write {
            target: Filesystem,
            bytes: 513
        }])
        .is_err()
    );
    Ok(())
}
#[test]
fn commit_flush_crashes_require_the_durable_successor() -> TaskResult<()> {
    let root = crate::process::repository_root()?;
    let directory = create_task_directory(&root, "commit-crash-contract")?;
    let operation = (|| -> TaskResult<()> {
        let fixtures = journal_fixture_directory(&root);
        let filesystem = directory.join("filesystem.img");
        let journal = directory.join("journal.img");
        let execute = |cut| -> TaskResult<EffectBoundaryRun> {
            fs::copy(
                fixtures.join("external-4k-v3-64.filesystem.img"),
                &filesystem,
            )?;
            fs::copy(fixtures.join("external-4k-v3-64.journal.img"), &journal)?;
            let mut storage = CrashStorageAdapter::open_external(&filesystem, &journal)?;
            let completed = mount_external_core(&mut storage)?;
            let (prepared, mut coordinator, ticket) =
                prepare_volume_label_commit(&mut storage, completed, b"durable-cut")?;
            run_prepared_mutation_until_boundary(
                &mut storage,
                &mut coordinator,
                ticket,
                prepared,
                cut,
            )
        };
        let probe = execute(None)?;
        let barriers: Vec<_> = probe
            .effects
            .iter()
            .enumerate()
            .filter_map(|(index, effect)| {
                matches!(
                    effect,
                    StorageEffect::Flush {
                        target: ext4_core::StorageTarget::ExternalJournal
                    }
                )
                .then(|| index.checked_add(1))
                .flatten()
            })
            .collect();
        let payload_barrier = *barriers
            .first()
            .ok_or_else(|| io::Error::other("missing payload barrier"))?;
        let commit_barrier = *barriers
            .get(1)
            .ok_or_else(|| io::Error::other("missing commit barrier"))?;
        let before = execute(Some(EffectCut {
            effect: payload_barrier,
            persistence: CrashPersistence::DurableOnly,
        }))?;
        assert_eq!(before.commit, MutationCommit::Pending);
        before.commit.require_endpoint(MutationEndpoint::Old)?;
        for effect in [
            commit_barrier,
            commit_barrier
                .checked_add(1)
                .ok_or_else(|| io::Error::other("cut overflow"))?,
        ] {
            let cut = EffectCut {
                effect,
                persistence: CrashPersistence::DurableOnly,
            };
            let commit =
                require_stopped_effect("commit flush", &probe.effects, cut, execute(Some(cut))?)?;
            assert_eq!(commit, MutationCommit::Durable);
            assert!(commit.require_endpoint(MutationEndpoint::Old).is_err());
            commit.require_endpoint(MutationEndpoint::New)?;
            verify_primary_recovery_marker(&filesystem, true)?;
            drive_external_core_mount_and_clean_close(&filesystem, &journal)?;
            verify_volume_label(&filesystem, b"durable-cut")?;
        }
        Ok(())
    })();
    combine_verification_and_cleanup(
        operation,
        remove_task_directory(&root, &directory, "commit-crash-contract"),
    )
}

/// A journal flush cannot make filesystem writes durable. A later filesystem write can survive
/// while an earlier completed write on that same device is lost.
#[test]
fn crash_storage_keeps_device_durability_independent() {
    let root = std::env::temp_dir();
    let filesystem = root.join(format!(
        "ext4win-crash-adapter-{}-filesystem.img",
        std::process::id()
    ));
    let journal = root.join(format!(
        "ext4win-crash-adapter-{}-journal.img",
        std::process::id()
    ));
    let result = (|| -> TaskResult<()> {
        fs::write(&filesystem, [0xA1_u8; 1536])?;
        fs::write(&journal, [0xB2_u8; 1024])?;
        let mut storage = CrashStorageAdapter::open_external(&filesystem, &journal)?;
        storage.write_all(ext4_core::StorageTarget::Filesystem, 0, &[0xC3_u8; 512])?;
        storage.write_all(
            ext4_core::StorageTarget::ExternalJournal,
            0,
            &[0xD4_u8; 512],
        )?;
        storage.flush(ext4_core::StorageTarget::ExternalJournal)?;
        storage.write_all(ext4_core::StorageTarget::Filesystem, 512, &[0xE5_u8; 1024])?;
        storage.write_all(
            ext4_core::StorageTarget::ExternalJournal,
            512,
            &[0xF6_u8; 512],
        )?;
        storage.materialize(CrashPersistence::Write {
            target: ext4_core::StorageTarget::Filesystem,
            from_end: 0,
            prefix: 512,
            others: PendingPersistence::Lost,
        })?;

        let filesystem_bytes = fs::read(&filesystem)?;
        let journal_bytes = fs::read(&journal)?;
        assert_eq!(filesystem_bytes.get(..512), Some([0xA1_u8; 512].as_slice()));
        assert_eq!(
            filesystem_bytes.get(512..1024),
            Some([0xE5_u8; 512].as_slice())
        );
        assert_eq!(
            filesystem_bytes.get(1024..),
            Some([0xA1_u8; 512].as_slice())
        );
        assert_eq!(journal_bytes.get(..512), Some([0xD4_u8; 512].as_slice()));
        assert_eq!(journal_bytes.get(512..), Some([0xB2_u8; 512].as_slice()));
        storage.materialize(CrashPersistence::Write {
            target: ext4_core::StorageTarget::Filesystem,
            from_end: 1,
            prefix: 0,
            others: PendingPersistence::Complete,
        })?;
        let filesystem_bytes = fs::read(&filesystem)?;
        let journal_bytes = fs::read(&journal)?;
        assert_eq!(filesystem_bytes.get(..512), Some([0xA1_u8; 512].as_slice()));
        assert_eq!(
            filesystem_bytes.get(512..),
            Some([0xE5_u8; 1024].as_slice())
        );
        assert_eq!(journal_bytes.get(512..), Some([0xF6_u8; 512].as_slice()));
        assert!(
            storage
                .materialize(CrashPersistence::Write {
                    target: ext4_core::StorageTarget::Filesystem,
                    from_end: 0,
                    prefix: 1,
                    others: PendingPersistence::Lost
                })
                .is_err()
        );
        Ok(())
    })();
    let filesystem_cleanup = fs::remove_file(&filesystem);
    let journal_cleanup = fs::remove_file(&journal);
    assert!(
        result.is_ok(),
        "crash adapter verification failed: {result:?}"
    );
    assert!(
        filesystem_cleanup.is_ok(),
        "filesystem fixture cleanup failed: {filesystem_cleanup:?}"
    );
    assert!(
        journal_cleanup.is_ok(),
        "journal fixture cleanup failed: {journal_cleanup:?}"
    );
}
