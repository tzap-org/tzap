use std::fs;
use std::path::Path;

use tzap_core::format::{
    ArchiveEntryStage, BlockKind, FormatError, OperationOutcome, BLOCK_RECORD_FRAMING_LEN, CRITICAL_RECOVERY_LOCATOR_LEN, VOLUME_HEADER_LEN, VOLUME_TRAILER_LEN,
};
use tzap_core::wire::{BlockRecord, CriticalRecoveryLocator, VolumeHeader, VolumeTrailer};
use tzap_core::writer::{write_archive, write_archive_unencrypted, write_archive_with_dictionary, RegularFile, WriterOptions};
use tzap_core::{
    open_seekable_archive, open_seekable_archive_volumes, write_archive_with_root_auth, MasterKey, ReaderOptions, RestorePolicy, RootAuthWriterConfig,
    SafeExtractionOptions, SalvageArchive, SalvageError, SeekableOpenStage,
};

fn key() -> MasterKey {
    MasterKey::from_raw_key(&[0x5a; 32]).unwrap()
}

fn writer_options() -> WriterOptions {
    WriterOptions {
        block_size: 4096,
        chunk_size: 4096,
        envelope_target_size: 8192,
        stripe_width: 1,
        volume_loss_tolerance: 0,
        jobs: 1,
        ..WriterOptions::default()
    }
}

fn restore_content() -> SafeExtractionOptions {
    SafeExtractionOptions { restore_policy: RestorePolicy::Content, ..SafeExtractionOptions::default() }
}

fn noise(len: usize, mut state: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

fn assert_files(root: &Path, expected: &[(&str, &[u8])]) {
    let mut actual = fs::read_dir(root).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();
    actual.sort();
    let mut paths = expected.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(actual, paths);
    for &(name, bytes) in expected {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

fn records(volume: &[u8], block_size: usize) -> Vec<(usize, BlockRecord)> {
    let header = VolumeHeader::parse(&volume[..VOLUME_HEADER_LEN]).unwrap();
    let locator = CriticalRecoveryLocator::parse(&volume[volume.len() - CRITICAL_RECOVERY_LOCATOR_LEN..]).unwrap();
    let trailer_start = locator.volume_trailer_offset as usize;
    let trailer = VolumeTrailer::parse(&volume[trailer_start..trailer_start + VOLUME_TRAILER_LEN]).unwrap();
    let record_size = block_size + BLOCK_RECORD_FRAMING_LEN;
    let start = header.crypto_header_offset as usize + header.crypto_header_length as usize;
    (0..trailer.block_count as usize)
        .map(|slot| {
            let offset = start + slot * record_size;
            (offset, BlockRecord::parse(&volume[offset..offset + record_size], block_size).unwrap())
        })
        .collect()
}

#[test]
fn salvage_uses_surviving_volumes_even_beyond_tolerance() {
    let small = noise(1500, 17);
    let large = noise(100_000, 42);
    let files = [RegularFile::new("small.bin", &small), RegularFile::new("large.bin", &large)];
    let root = tempfile::tempdir().unwrap();

    for (tolerance, block_size, lost, expected) in [
        (0, 16_384, [4, 5], vec![("small.bin", small.as_slice())]),
        (1, 4096, [4, 5], vec![("small.bin", small.as_slice())]),
        (2, 4096, [4, 5], vec![("small.bin", small.as_slice()), ("large.bin", large.as_slice())]),
    ] {
        let options = WriterOptions { stripe_width: 6, volume_loss_tolerance: tolerance, block_size, envelope_target_size: 32768, ..writer_options() };
        let archive = write_archive(&files, &key(), options).unwrap();
        let remaining: Vec<_> = archive.volumes.iter().enumerate().filter(|(index, _)| !lost.contains(index)).map(|(_, bytes)| bytes.clone()).collect();
        let strict = open_seekable_archive_volumes(remaining, &key());
        if tolerance == 2 {
            strict.unwrap().verify().unwrap();
        } else {
            assert!(matches!(strict, Err(FormatError::InvalidArchive("missing volume count exceeds volume_loss_tolerance"))));
        }

        let inputs =
            archive.volumes.into_iter().enumerate().map(|(index, volume)| if lost.contains(&index) { b"unusable volume".to_vec() } else { volume }).collect();
        let salvage = SalvageArchive::open(inputs, &key(), ReaderOptions::default()).unwrap();
        let volumes = salvage.volume_report();
        assert_eq!(volumes.missing_volume_indexes, [4, 5]);
        assert_eq!(volumes.exceeds_tolerance(), tolerance < 2);
        assert_eq!(volumes.rejected.iter().map(|rejection| rejection.input_index).collect::<Vec<_>>(), lost);
        let dest = root.path().join(format!("out-{tolerance}"));
        let report = salvage.extract_to(&dest, &[], restore_content()).unwrap();
        assert_files(&dest, &expected);
        assert_eq!(report.restored_requested_entries, expected.len());
        if tolerance < 2 {
            assert_eq!(report.extraction.operation_outcome, OperationOutcome::Partial);
            assert_eq!(report.extraction.entry_outcomes.len(), 1);
            let failed = &report.extraction.entry_outcomes[0];
            assert_eq!(failed.archive_path, "large.bin");
            assert_eq!(failed.stage, ArchiveEntryStage::DecodeEntry);
            assert_eq!(failed.format_error, Some(FormatError::FecTooFewAvailableShards));
        } else {
            assert_eq!(report.extraction.operation_outcome, OperationOutcome::Complete);
        }
    }
}

#[test]
fn salvage_reconstructs_index_root_from_parity_on_surviving_volume() {
    let data = b"small file with a striped index root";
    let options = WriterOptions { stripe_width: 6, bit_rot_buffer_pct: 5, ..writer_options() };
    let archive = write_archive(&[RegularFile::new("sample.txt", data)], &key(), options).unwrap();
    let index_root_data_volume =
        archive.volumes.iter().position(|bytes| records(bytes, 4096).iter().any(|(_, record)| record.kind == BlockKind::IndexRootData)).unwrap();
    // Each object of this tiny archive occupies a data slot and a parity slot
    // on consecutive volumes. Losing two nonconsecutive volumes erases the
    // primary index root while keeping at least one shard for each object.
    let lost = [index_root_data_volume, (index_root_data_volume + 2) % archive.volumes.len()];
    let mut survivors = archive.volumes.into_iter().enumerate().filter_map(|(index, bytes)| (!lost.contains(&index)).then_some(bytes)).collect::<Vec<_>>();
    survivors.reverse();
    let salvage = SalvageArchive::open(survivors, &key(), ReaderOptions::default()).unwrap();
    assert!(salvage.volume_report().exceeds_tolerance());
    let dest = tempfile::tempdir().unwrap();
    let report = salvage.extract_to(dest.path(), &[], restore_content()).unwrap();
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Complete);
    assert_files(dest.path(), &[("sample.txt", data)]);
}

#[test]
fn salvage_recovers_headers_index_and_dictionary_before_releasing_files() {
    let payload = b"index and dictionary recovery sample".repeat(200);
    let archive = write_archive_with_dictionary(
        &[RegularFile::new("sample.bin", &payload)],
        &key(),
        WriterOptions { bit_rot_buffer_pct: 5, ..writer_options() },
        b"index and dictionary recovery sample",
    )
    .unwrap();
    let slots = records(&archive.bytes, 4096);
    let root = tempfile::tempdir().unwrap();
    let mut damaged = archive.bytes.clone();
    damaged[0] ^= 1;
    for kind in [BlockKind::IndexRootData, BlockKind::IndexShardData, BlockKind::DictionaryData] {
        let (offset, _) = slots.iter().find(|(_, record)| record.kind == kind).unwrap();
        damaged[offset + 16] ^= 1;
    }
    let opened = SalvageArchive::open(vec![damaged], &key(), ReaderOptions::default()).unwrap();
    opened.extract_to(root.path(), &[], restore_content()).unwrap();
    assert_files(root.path(), &[("sample.bin", &payload)]);

    for (data, parity) in [
        (BlockKind::IndexRootData, BlockKind::IndexRootParity),
        (BlockKind::IndexShardData, BlockKind::IndexShardParity),
        (BlockKind::DictionaryData, BlockKind::DictionaryParity),
    ] {
        let mut damaged = archive.bytes.clone();
        for (offset, record) in &slots {
            if record.kind == data || record.kind == parity {
                damaged[offset + 16] ^= 1;
            }
        }
        let dest = root.path().join(format!("{data:?}"));
        let result = SalvageArchive::open(vec![vec![0], damaged], &key(), ReaderOptions::default());
        if data == BlockKind::IndexShardData {
            let cause = result.unwrap().extract_to(&dest, &[], restore_content()).unwrap_err();
            assert!(matches!(cause, SalvageError::IndexShards(FormatError::FecTooFewAvailableShards)));
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.volumes.rejected.len(), 1);
            assert_eq!(error.volumes.rejected[0].input_index, 0);
            assert_eq!(error.cause.cause, FormatError::FecTooFewAvailableShards);
            let expected = if data == BlockKind::IndexRootData { SeekableOpenStage::IndexRoot } else { SeekableOpenStage::Dictionary };
            assert_eq!(error.cause.stage, expected);
        }
        assert!(!dest.exists());
    }
}

#[test]
fn salvage_repairs_payload_rot_within_budget_and_keeps_independent_files_when_over_budget() {
    let damaged = noise(96 * 1024, 81);
    let healthy = b"independent file survives payload damage";
    let archive = write_archive(
        &[RegularFile::new("damaged.bin", &damaged), RegularFile::new("healthy.txt", healthy)],
        &key(),
        WriterOptions { bit_rot_buffer_pct: 5, ..writer_options() },
    )
    .unwrap();
    let payload_slots =
        records(&archive.bytes, 4096).into_iter().filter_map(|(offset, record)| (record.kind == BlockKind::PayloadData).then_some(offset)).collect::<Vec<_>>();
    assert!(payload_slots.len() >= 2, "fixture must contain multiple payload data blocks");

    let mut one_erasure = archive.bytes.clone();
    one_erasure[payload_slots[0] + 16] ^= 0x55;
    let salvage = SalvageArchive::open(vec![one_erasure], &key(), ReaderOptions::default()).unwrap();
    let recovered_dest = tempfile::tempdir().unwrap();
    let recovered = salvage.extract_to(recovered_dest.path(), &[], restore_content()).unwrap();
    assert_eq!(recovered.extraction.operation_outcome, OperationOutcome::Complete);
    assert_eq!(recovered.restored_requested_entries, 2);
    assert_files(recovered_dest.path(), &[("damaged.bin", &damaged), ("healthy.txt", healthy)]);

    let mut over_budget = archive.bytes;
    for offset in &payload_slots[..2] {
        over_budget[*offset + 16] ^= 0x55;
    }
    let salvage = SalvageArchive::open(vec![over_budget], &key(), ReaderOptions::default()).unwrap();
    let partial_dest = tempfile::tempdir().unwrap();
    let partial = salvage.extract_to(partial_dest.path(), &[], restore_content()).unwrap();
    assert_eq!(partial.extraction.operation_outcome, OperationOutcome::Partial);
    assert_eq!(partial.restored_requested_entries, 1);
    assert_eq!(partial.extraction.entry_outcomes.len(), 1);
    assert_eq!(partial.extraction.entry_outcomes[0].archive_path, "damaged.bin");
    assert_eq!(partial.extraction.entry_outcomes[0].format_error, Some(FormatError::FecTooFewAvailableShards));
    assert_files(partial_dest.path(), &[("healthy.txt", healthy)]);

    let selected_dest = tempfile::tempdir().unwrap();
    let selected = salvage.extract_to(selected_dest.path(), &["healthy.txt".to_owned()], restore_content()).unwrap();
    assert_eq!(selected.extraction.operation_outcome, OperationOutcome::Complete);
    assert_eq!(selected.restored_requested_entries, 1);
    assert!(selected.extraction.entry_outcomes.is_empty());
    assert_files(selected_dest.path(), &[("healthy.txt", healthy)]);

    let mixed_dest = tempfile::tempdir().unwrap();
    let mixed = salvage.extract_to(mixed_dest.path(), &["damaged.bin".to_owned(), "healthy.txt".to_owned()], restore_content()).unwrap();
    assert_eq!(mixed.extraction.operation_outcome, OperationOutcome::Partial);
    assert_eq!(mixed.restored_requested_entries, 1);
    assert_eq!(mixed.extraction.entry_outcomes.len(), 1);
    assert_eq!(mixed.extraction.entry_outcomes[0].archive_path, "damaged.bin");
    assert_files(mixed_dest.path(), &[("healthy.txt", healthy)]);
}

#[test]
fn salvage_combines_missing_volume_and_surviving_payload_rot() {
    let payload = noise(100_000, 912);
    let options = WriterOptions { stripe_width: 6, volume_loss_tolerance: 2, bit_rot_buffer_pct: 5, envelope_target_size: 32768, ..writer_options() };
    let archive = write_archive(&[RegularFile::new("payload.bin", &payload)], &key(), options).unwrap();
    assert!(archive.volumes.len() > 2, "fixture must span several volumes");
    let lost_volume = 4;
    assert!(lost_volume < archive.volumes.len());
    let mut survivors = Vec::new();
    let mut damaged_survivor = None;
    for (index, mut volume) in archive.volumes.into_iter().enumerate() {
        if index == lost_volume {
            continue;
        }
        if damaged_survivor.is_none() {
            if let Some((offset, _)) = records(&volume, 4096).into_iter().find(|(_, record)| record.kind == BlockKind::PayloadData) {
                volume[offset + 16] ^= 0x55;
                damaged_survivor = Some(index);
            }
        }
        survivors.push(volume);
    }
    assert_ne!(damaged_survivor, Some(lost_volume));
    let strict = open_seekable_archive_volumes(survivors.clone(), &key());
    strict.unwrap().verify().unwrap();

    let salvage = SalvageArchive::open(survivors, &key(), ReaderOptions::default()).unwrap();
    assert_eq!(salvage.volume_report().missing_volume_indexes, [lost_volume as u32]);
    let dest = tempfile::tempdir().unwrap();
    let report = salvage.extract_to(dest.path(), &[], restore_content()).unwrap();
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Complete);
    assert_eq!(report.restored_requested_entries, 1);
    assert_files(dest.path(), &[("payload.bin", &payload)]);
}

#[test]
fn salvage_tolerates_parity_rot_but_rejects_data_and_parity_rot_together() {
    let payload = noise(48 * 1024, 313);
    let archive = write_archive(&[RegularFile::new("payload.bin", &payload)], &key(), WriterOptions { bit_rot_buffer_pct: 5, ..writer_options() }).unwrap();
    let slots = records(&archive.bytes, 4096);
    let (data_offset, parity_offset) = slots
        .windows(2)
        .find_map(|pair| (pair[0].1.kind == BlockKind::PayloadData && pair[1].1.kind == BlockKind::PayloadParity).then_some((pair[0].0, pair[1].0)))
        .expect("fixture needs adjacent payload data and parity");

    let mut parity_rot = archive.bytes.clone();
    parity_rot[parity_offset + 16] ^= 0x55;
    let salvage = SalvageArchive::open(vec![parity_rot], &key(), ReaderOptions::default()).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let report = salvage.extract_to(dest.path(), &[], restore_content()).unwrap();
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Complete);
    assert_files(dest.path(), &[("payload.bin", &payload)]);

    let mut two_erasures = archive.bytes;
    two_erasures[data_offset + 16] ^= 0x55;
    two_erasures[parity_offset + 16] ^= 0x55;
    let salvage = SalvageArchive::open(vec![two_erasures], &key(), ReaderOptions::default()).unwrap();
    let failed_dest = tempfile::tempdir().unwrap();
    let report = salvage.extract_to(failed_dest.path(), &[], restore_content()).unwrap();
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Failed);
    assert_eq!(report.restored_requested_entries, 0);
    assert_eq!(report.extraction.entry_outcomes[0].format_error, Some(FormatError::FecTooFewAvailableShards));
    assert_files(failed_dest.path(), &[]);
}

#[test]
fn salvage_extracts_authenticated_entries_without_claiming_root_auth_verification() {
    let payload = b"payload is authenticated independently of RootAuth";
    let archive = write_archive_with_root_auth(
        &[RegularFile::new("signed.txt", payload)],
        &key(),
        writer_options(),
        RootAuthWriterConfig { authenticator_id: 0x7777, signer_identity_type: 1, signer_identity: b"test signer", authenticator_value_length: 32 },
        |request| Ok(request.archive_root.to_vec()),
    )
    .unwrap();

    let opened = open_seekable_archive(archive.bytes.clone(), &key()).unwrap();
    assert_eq!(opened.verify_root_auth_with(|_, _| Ok(false)).unwrap_err(), FormatError::InvalidArchive("root-auth authenticator verification failed"));

    let salvage = SalvageArchive::open(vec![archive.bytes], &key(), ReaderOptions::default()).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let report = salvage.extract_to(dest.path(), &[], restore_content()).unwrap();
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Complete);
    assert_files(dest.path(), &[("signed.txt", payload)]);
}

#[test]
fn salvage_checks_authentication_before_publishing_a_late_damaged_file() {
    let good = b"independent healthy content";
    let broken = noise(128 * 1024, 42);
    let archive = write_archive(
        &[RegularFile::new("healthy.txt", good), RegularFile::new("broken.bin", &broken)],
        &key(),
        WriterOptions { bit_rot_buffer_pct: 5, ..writer_options() },
    )
    .unwrap();
    let slots = records(&archive.bytes, 4096);
    let late_envelope_parity = slots
        .iter()
        .enumerate()
        .filter(|(_, (_, record))| record.kind == BlockKind::PayloadParity)
        .map(|(index, _)| index)
        .rev()
        .nth(2)
        .expect("fixture must span several payload envelopes");
    let (data_offset, _) = &slots[late_envelope_parity - 1];
    assert_eq!(slots[late_envelope_parity - 1].1.kind, BlockKind::PayloadData);
    let root = tempfile::tempdir().unwrap();
    let retained = b"existing destination contents";

    for tamper_parity in [false, true] {
        let mut damaged = archive.bytes.clone();
        let (offset, original) = if tamper_parity {
            damaged[data_offset + 16] ^= 1; // Force the reader to use the damaged parity.
            &slots[late_envelope_parity]
        } else {
            &slots[late_envelope_parity - 1]
        };
        let mut record = original.clone();
        record.payload[0] ^= 0x55;
        let record_with_valid_crc = record.to_bytes();
        damaged[*offset..offset + record_with_valid_crc.len()].copy_from_slice(&record_with_valid_crc);
        let salvage = SalvageArchive::open(vec![damaged], &key(), ReaderOptions::default()).unwrap();
        let dest = root.path().join(format!("parity-{tamper_parity}"));
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("broken.bin"), retained).unwrap();
        let options = SafeExtractionOptions { overwrite_existing: true, ..restore_content() };

        let report = salvage.extract_to(&dest, &[], options).unwrap();
        assert_eq!(report.restored_requested_entries, 1);
        assert_eq!(report.extraction.entry_outcomes.len(), 1);
        assert_eq!(report.extraction.entry_outcomes[0].archive_path, "broken.bin");
        assert_eq!(report.extraction.entry_outcomes[0].format_error, Some(FormatError::AeadFailure));
        assert_files(&dest, &[("healthy.txt", good), ("broken.bin", retained)]);

        let empty_dest = dest.join("select-broken");
        let report = salvage.extract_to(&empty_dest, &["broken.bin".to_owned()], options).unwrap();
        assert_eq!(report.restored_requested_entries, 0);
        assert_eq!(report.extraction.operation_outcome, OperationOutcome::Failed);
        assert_files(&empty_dest, &[]);
    }
}

#[test]
fn salvage_rejects_wrong_keys_conflicting_volumes_and_plaintext() {
    let opts = WriterOptions { stripe_width: 2, ..writer_options() };
    let files = [RegularFile::new("sample.txt", b"archive payload")];
    let archive = write_archive(&files, &key(), opts).unwrap();
    let other = write_archive(&files, &key(), opts).unwrap();
    let wrong = MasterKey::from_raw_key(&[0x11; 32]).unwrap();
    let plaintext = write_archive_unencrypted(&files, writer_options()).unwrap();
    for (volumes, key, expected) in [
        (vec![vec![0], archive.volumes[0].clone()], wrong, FormatError::HmacMismatch { structure: "CryptoHeader" }),
        (vec![archive.volumes[0].clone(), other.volumes[1].clone()], key(), FormatError::InvalidArchive("mixed archive or session IDs in volume set")),
        (vec![archive.volumes[0].clone(), archive.volumes[0].clone()], key(), FormatError::InvalidArchive("duplicate authenticated volume index")),
        (plaintext.volumes, key(), FormatError::ReaderUnsupported("salvage requires an encrypted archive")),
    ] {
        let error = SalvageArchive::open(volumes, &key, ReaderOptions::default()).unwrap_err();
        assert_eq!(error.cause.stage, SeekableOpenStage::VolumeSet);
        assert_eq!(error.cause.cause, expected);
    }
}

#[test]
fn salvage_skips_a_foreign_autodiscovered_sibling_even_if_its_volume_index_matches() {
    let options = WriterOptions { stripe_width: 2, ..writer_options() };
    let archive = write_archive(&[RegularFile::new("sample.txt", b"selected archive")], &key(), options).unwrap();
    let foreign = write_archive(&[RegularFile::new("foreign.txt", b"foreign archive")], &key(), options).unwrap();
    let readers = vec![archive.volumes[0].clone(), foreign.volumes[0].clone(), archive.volumes[1].clone()];
    let key = key();
    let opened = SalvageArchive::open_with_key(
        tzap_core::reader::SeekableVolumeInputs::from_discovery(readers),
        tzap_core::reader::SeekableArchiveKey::MasterKey(&key),
        ReaderOptions::default(),
    )
    .unwrap();
    assert_eq!(opened.volume_report().rejected[0].input_index, 1);
    assert_eq!(opened.volume_report().rejected[0].cause, FormatError::InvalidArchive("mixed archive or session IDs in volume set"));
    let destination = tempfile::tempdir().unwrap();
    opened.extract_to(destination.path(), &[], restore_content()).unwrap();
    assert_files(destination.path(), &[("sample.txt", b"selected archive")]);
}

#[test]
fn salvage_skips_exact_discovered_copies_but_rejects_conflicting_duplicates() {
    use tzap_core::reader::{SeekableArchiveKey, SeekableVolumeInputs};

    let master_key = key();
    let archive = write_archive(
        &[RegularFile::new("sample.txt", b"payload in a duplicated volume set")],
        &master_key,
        WriterOptions { stripe_width: 2, ..writer_options() },
    )
    .unwrap();
    let readers = vec![archive.volumes[0].clone(), archive.volumes[0].clone(), archive.volumes[1].clone()];
    let opened =
        SalvageArchive::open_with_key(SeekableVolumeInputs::from_discovery(readers), SeekableArchiveKey::MasterKey(&master_key), ReaderOptions::default())
            .unwrap();
    let report = opened.volume_report();
    assert_eq!(report.rejected[0].input_index, 1);
    assert_eq!(report.rejected[0].cause, FormatError::InvalidArchive("duplicate copy of an authenticated volume"));
    assert_eq!(report.accepted.len(), 2);
    let destination = tempfile::tempdir().unwrap();
    opened.extract_to(destination.path(), &[], restore_content()).unwrap();
    assert_files(destination.path(), &[("sample.txt", b"payload in a duplicated volume set")]);

    let mut divergent = archive.volumes[0].clone();
    let (offset, _) = records(&divergent, 4096).into_iter().find(|(_, record)| record.kind == BlockKind::PayloadData).unwrap();
    divergent[offset + 16] ^= 1;
    let readers = vec![archive.volumes[0].clone(), divergent, archive.volumes[1].clone()];
    let error =
        SalvageArchive::open_with_key(SeekableVolumeInputs::from_discovery(readers), SeekableArchiveKey::MasterKey(&master_key), ReaderOptions::default())
            .unwrap_err();
    assert_eq!(error.cause.cause, FormatError::InvalidArchive("duplicate authenticated volume index"));
}

#[cfg(unix)]
#[test]
fn salvage_reports_destination_retry_for_a_conflicting_symlink() {
    let archive = write_archive(&[RegularFile::new("nested/sample.txt", b"payload")], &key(), writer_options()).unwrap();
    let opened = SalvageArchive::open(archive.volumes, &key(), ReaderOptions::default()).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let blocked = workspace.path().join("blocked");
    fs::create_dir(&blocked).unwrap();
    let link = blocked.join("nested");
    std::os::unix::fs::symlink(workspace.path().join("missing"), &link).unwrap();

    let failed = opened.extract_to(&blocked, &[], restore_content()).unwrap();
    assert_eq!(failed.extraction.operation_outcome, OperationOutcome::Failed);
    assert!(failed.has_destination_failure());
    assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());

    let clean = workspace.path().join("clean");
    let recovered = opened.extract_to(&clean, &[], restore_content()).unwrap();
    assert_eq!(recovered.extraction.operation_outcome, OperationOutcome::Complete);
    assert!(!recovered.has_destination_failure());
    assert_eq!(fs::read(clean.join("nested/sample.txt")).unwrap(), b"payload");
}

#[cfg(not(any(windows, target_os = "linux")))]
#[test]
fn salvage_keeps_restoring_after_a_member_is_refused_by_policy() {
    use std::io::{Cursor, Read};
    use tzap_core::format::ArchiveWriteError;
    use tzap_core::writer::{write_archive_sources_to_sink, MemoryArchiveSink, RegularFileSource};
    use tzap_core::{ArchiveTimestamp, KdfParams, SparseExtent};

    struct Source {
        path: &'static str,
        size: u64,
        bytes: &'static [u8],
        sparse: Option<&'static [SparseExtent]>,
    }

    impl RegularFileSource for Source {
        fn archive_path(&self) -> &str {
            self.path
        }

        fn file_data_size(&self) -> u64 {
            self.size
        }

        fn sparse_extents(&self) -> Option<&[SparseExtent]> {
            self.sparse
        }

        fn mode(&self) -> u32 {
            0o644
        }

        fn mtime(&self) -> ArchiveTimestamp {
            ArchiveTimestamp::UNIX_EPOCH
        }

        fn open(&self) -> Result<Box<dyn Read + '_>, ArchiveWriteError> {
            Ok(Box::new(Cursor::new(self.bytes)))
        }
    }

    let sources = [
        Source { path: "healthy.txt", size: 3, bytes: b"abc", sparse: None },
        Source { path: "sparse.bin", size: 12, bytes: b"xyz", sparse: Some(&[SparseExtent { offset: 2, length: 3 }]) },
    ];
    let mut archive = MemoryArchiveSink::default();
    write_archive_sources_to_sink(&sources, &key(), writer_options(), None, &KdfParams::Raw, None, None, &mut archive).unwrap();
    let salvage = SalvageArchive::open(archive.volumes, &key(), ReaderOptions::default()).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let options = SafeExtractionOptions::default();

    let report = salvage.extract_to(dest.path(), &[], options).unwrap();
    assert_eq!(report.restored_requested_entries, 1);
    assert_eq!(report.extraction.operation_outcome, OperationOutcome::Partial);
    let [skipped] = report.extraction.entry_outcomes.as_slice() else {
        panic!("expected exactly one refused entry");
    };
    assert_eq!(skipped.archive_path, "sparse.bin");
    assert_eq!(skipped.stage, ArchiveEntryStage::RestoreMetadata);
    assert!(matches!(skipped.format_error, Some(FormatError::ReaderUnsupported(_))));
    assert_files(dest.path(), &[("healthy.txt", b"abc")]);

    let unauthorized = SafeExtractionOptions { restore_policy: RestorePolicy::System, ..options };
    assert!(matches!(
        salvage.extract_to(&dest.path().join("unauthorized"), &[], unauthorized),
        Err(SalvageError::Archive(FormatError::ReaderUnsupported("system restore policy requires explicit caller authorization")))
    ));
    assert!(!dest.path().join("unauthorized").exists());
}
