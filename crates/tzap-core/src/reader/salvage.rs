use std::fs;
use std::path::Path;

use thiserror::Error;

use super::{
    parse_seekable_read_at_volume, parse_seekable_read_at_volume_with_recipient_wrap_resolver, seekable_key_resolver, ArchiveReadAt, ExtractedFilesReport,
    IndexedRestoreMode, OpenedArchive, ReaderOptions, RecipientWrapCandidateMasterKey, RecipientWrapRecordContext, SeekableArchiveKey, SeekableOpenError,
    SeekableVolumeInputs, SeekableVolumeMode, VolumeOpenReport,
};
use crate::crypto::MasterKey;
use crate::format::{FormatError, OperationOutcome};
use crate::tar_model::{validate_restore_options, SafeExtractionOptions};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SalvageError {
    #[error("salvage failed")]
    Archive(#[from] FormatError),
    #[error("failed to recover the file index shards")]
    IndexShards(#[source] FormatError),
}

/// A failed salvage open and the volume diagnostics collected before it failed.
#[derive(Debug, Error)]
#[error("failed to open archive for salvage")]
pub struct SalvageOpenError {
    #[source]
    pub cause: SeekableOpenError,
    pub volumes: Box<VolumeOpenReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageExtractionReport {
    pub extraction: ExtractedFilesReport,
    /// Count of restored entries in the requested selection, excluding any
    /// hardlink dependencies added on its behalf. For extract-all, counts all
    /// restored entries.
    pub restored_requested_entries: usize,
}

impl SalvageExtractionReport {
    /// Whether a destination collision or output error blocked an entry.
    pub fn has_destination_failure(&self) -> bool {
        use crate::format::{ArchiveEntryDisposition, ArchiveEntryStage};
        self.extraction.entry_outcomes.iter().any(|entry| {
            entry.stage == ArchiveEntryStage::Destination
                && matches!(entry.disposition, ArchiveEntryDisposition::Skipped | ArchiveEntryDisposition::FailedEntry)
        })
    }
}

/// Filesystem salvage of an encrypted, seekable archive.
///
/// Salvage can attempt recovery beyond the archive's volume-loss tolerance.
/// Each required metadata object and each restored payload still has to pass
/// the existing integrity checks. Opening for salvage does not verify the
/// complete archive or its RootAuth signature.
#[derive(Debug)]
pub struct SalvageArchive {
    opened: OpenedArchive,
    volumes: VolumeOpenReport,
}

impl SalvageArchive {
    /// Open using a master key. Supply the available volume readers in any
    /// order. Unusable readers are reported and omitted. Conflicting accepted
    /// archive members and duplicate authenticated volume indexes are errors.
    pub fn open<R: ArchiveReadAt>(readers: Vec<R>, master_key: &MasterKey, options: ReaderOptions) -> Result<Self, SalvageOpenError> {
        Self::open_with_key(readers, SeekableArchiveKey::MasterKey(master_key), options)
    }

    /// Open with a raw master key or a passphrase. Passphrase parameters can
    /// come from either the physical header or recovered terminal metadata.
    pub fn open_with_key<R: ArchiveReadAt>(
        inputs: impl Into<SeekableVolumeInputs<R>>,
        key: SeekableArchiveKey<'_>,
        options: ReaderOptions,
    ) -> Result<Self, SalvageOpenError> {
        let mut resolve_key = seekable_key_resolver(key);
        Self::open_with_parser(inputs.into(), options, |reader, len| parse_seekable_read_at_volume(reader, len, &mut resolve_key, options))
    }

    /// Open a RecipientWrap archive using the caller's key resolver.
    pub fn open_with_recipient_wrap_resolver<R, F>(
        inputs: impl Into<SeekableVolumeInputs<R>>,
        mut resolver: F,
        options: ReaderOptions,
    ) -> Result<Self, SalvageOpenError>
    where
        R: ArchiveReadAt,
        F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
    {
        Self::open_with_parser(inputs.into(), options, |reader, len| {
            parse_seekable_read_at_volume_with_recipient_wrap_resolver(reader, len, &mut resolver, options)
        })
    }

    fn open_with_parser<R: ArchiveReadAt>(
        inputs: SeekableVolumeInputs<R>,
        options: ReaderOptions,
        parse: impl FnMut(std::sync::Arc<dyn ArchiveReadAt>, u64) -> Result<super::ParsedSeekableReadAtVolume, FormatError>,
    ) -> Result<Self, SalvageOpenError> {
        let mut volumes = VolumeOpenReport::default();
        match OpenedArchive::open_seekable_volume_set(inputs, options, None, SeekableVolumeMode::Salvage, &mut volumes, parse) {
            Ok(opened) => Ok(Self { opened, volumes }),
            Err(cause) => Err(SalvageOpenError { cause, volumes: Box::new(volumes) }),
        }
    }

    pub fn volume_report(&self) -> &VolumeOpenReport {
        &self.volumes
    }

    /// Restore all entries if `paths` is empty, or restore the selected paths
    /// and their required hardlink targets. All file index shards must validate
    /// before any entries are published. A failed entry is reported in the
    /// returned extraction report, including when zero requested entries survive.
    /// The operation is failed if every requested entry fails or is skipped.
    pub fn extract_to(&self, root: &Path, paths: &[String], options: SafeExtractionOptions) -> Result<SalvageExtractionReport, SalvageError> {
        validate_restore_options(options)?;
        let shards = self.opened.load_all_index_shards().map_err(SalvageError::IndexShards)?;
        fs::create_dir_all(root).map_err(|_| FormatError::FilesystemExtractionFailed("failed to create salvage destination"))?;
        let jobs = self.opened.options.jobs;
        let (mut extraction, restored_requested_entries) = if paths.is_empty() {
            let report = self.opened.extract_indexed_files_with_shards(&shards, root, options, jobs, IndexedRestoreMode::Salvage)?;
            let count = report.restored.len();
            (report, count)
        } else {
            self.opened.prepare_selected_file_extraction_with_shards(paths, shards, IndexedRestoreMode::Salvage)?.restore(root, options, jobs)?
        };
        if restored_requested_entries == 0 && !extraction.entry_outcomes.is_empty() {
            extraction.operation_outcome = OperationOutcome::Failed;
        }
        Ok(SalvageExtractionReport { extraction, restored_requested_entries })
    }
}
