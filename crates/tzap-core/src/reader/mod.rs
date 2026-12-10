use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::compression::validate_exact_zstd_frame;
use crate::crypto::{MasterKey, Subkeys};
use crate::entry_metadata::ArchiveTimestamp;
use crate::fec::{encode_parity_gf16, repair_data_gf16};
use crate::format::{
    AeadAlgo, ArchiveEntryDisposition, ArchiveEntryOutcome, ArchiveEntryStage, BlockKind, ExtractError, FormatError, KdfAlgo, VolumeFormatRevision,
    CRYPTO_HEADER_HMAC_LEN, MANIFEST_FOOTER_LEN, MASTER_KEY_LEN, READER_MAX_ENVELOPE_TARGET_SIZE, VOLUME_HEADER_LEN, VOLUME_TRAILER_LEN,
};
use crate::metadata::{
    normalize_lookup_file_path, DirectoryHintShardEntry, DirectoryHintTable, EnvelopeEntry, FileEntry, FrameEntry, IndexRoot, IndexShard, MetadataLimits,
    ShardEntry,
};
use crate::non_seekable_reader::{StreamedEnvelopeSummary, StreamedFrameSummary, StreamedPayloadSummary};
use crate::root_auth::{
    archive_root_for_revision, critical_metadata_digest, data_block_merkle_leaf_hash_for_revision, data_block_merkle_root_from_leaf_hashes_for_revision,
    fec_layout_digest_for_revision, index_digest_for_revision, root_auth_descriptor_digest_for_revision, signer_identity_digest, ArchiveRootInputs,
    CriticalMetadataDigestInputs, FecLayoutObjectRow,
};
#[cfg(windows)]
use crate::tar_model::replay_windows_descendant_metadata;
use crate::tar_model::{
    inspect_streaming_tar_member_group, metadata_verification_report, parse_tar_member_group, plan_owned_member_restore, restore_phase,
    restore_regular_file_metadata_to_open_file, restore_streaming_tar_member_group, stream_regular_tar_member_group_to_writer,
    validate_next_owned_restore_member, validate_owned_hardlink_target, validate_owned_restore_plan, ExpectedMember, MetadataDiagnostic,
    MetadataVerificationReport, NoopTarStreamObserver, OwnedTarMember, SafeExtractionOptions, StreamedEntryRestore, StreamingMemberExpectation, TarEntryKind,
    TarMemberGroupReader, TarStreamFilesystemRestoreObserver, TarStreamObserver, TarStreamSummaryValidator, ValidatingRestoreObserver,
};
use crate::wire::{BlockRecord, CriticalMetadataImage, CryptoHeader, CryptoHeaderFixed, ManifestFooter, RootAuthFooterV1, VolumeHeader, VolumeTrailer};

pub mod cmra;
mod salvage;
pub mod sidecar;
pub mod validation;
pub mod volume;

#[cfg(test)]
mod tests;

pub(crate) use cmra::*;
pub use salvage::{SalvageArchive, SalvageError, SalvageExtractionReport, SalvageOpenError};
pub(crate) use sidecar::*;
pub(crate) use validation::*;
pub use volume::public_no_key_inspect_footer;
pub use volume::public_no_key_verify_readers_with_options;
pub use volume::public_no_key_verify_volumes_with_options;
pub(crate) use volume::*;
pub use volume::{
    validate_volume_set_member_metadata, OpenedVolume, PublicNoKeyFooterInspection, PublicNoKeyFooterStatus, RejectedVolume, SeekableArchiveKey,
    SeekableOpenError, SeekableOpenStage, VolumeOpenReport,
};
#[derive(Clone, Copy, PartialEq, Eq)]
enum SeekableVolumeMode {
    Ordinary,
    Salvage,
}

/// Seekable volume readers supplied explicitly or found beside a primary volume.
pub struct SeekableVolumeInputs<R> {
    readers: Vec<R>,
    discovered: bool,
}

impl<R> SeekableVolumeInputs<R> {
    /// The first reader is the volume selected by the caller. Its physical or
    /// terminal header must identify the archive if that volume cannot be opened.
    pub fn from_discovery(readers: Vec<R>) -> Self {
        Self { readers, discovered: true }
    }
}

impl<R> From<Vec<R>> for SeekableVolumeInputs<R> {
    fn from(readers: Vec<R>) -> Self {
        Self { readers, discovered: false }
    }
}

pub(crate) const TRAILER_HMAC_COVERED_LEN: usize = 96;
pub(crate) const MANIFEST_HMAC_COVERED_LEN: usize = 104;
pub(crate) const SIDECAR_HMAC_COVERED_LEN: usize = 92;
pub(crate) const DEFAULT_MAX_VERIFY_TAR_SIZE: usize = 128 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_TRAILING_GARBAGE_SCAN: usize = 1024 * 1024;
pub(crate) const DEFAULT_MAX_TOTAL_EXTRACTION_SIZE: u64 = 100 * 1024 * 1024 * 1024;
pub(crate) const DIRECTORY_HINT_REQUIRED_FILE_COUNT: u64 = 100_000;

pub(crate) fn default_jobs() -> usize {
    std::thread::available_parallelism().map(|jobs| jobs.get()).unwrap_or(1)
}

pub trait ArchiveReadAt: Send + Sync + 'static {
    fn len(&self) -> Result<u64, FormatError>;
    fn is_empty(&self) -> Result<bool, FormatError> {
        Ok(self.len()? == 0)
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), FormatError>;
}

pub type RecipientWrapCandidateMasterKey = [u8; MASTER_KEY_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientWrapArchiveIdentity {
    pub archive_uuid: [u8; 16],
    pub session_id: [u8; 16],
    pub format_version: u16,
    pub volume_format_rev: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct RecipientWrapRecordContext<'a> {
    pub archive_identity: RecipientWrapArchiveIdentity,
    pub record: &'a crate::wire::RecipientRecordV1,
}

impl ArchiveReadAt for File {
    fn len(&self) -> Result<u64, FormatError> {
        self.metadata().map(|metadata| metadata.len()).map_err(|_| FormatError::InvalidArchive("archive read metadata failed"))
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
        file_read_exact_at(self, offset, buf)
    }
}

#[cfg(unix)]
pub(crate) fn file_read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
    use std::os::unix::fs::FileExt;

    file_read_exact_at_with(offset, buf, |chunk, offset| file.read_at(chunk, offset))
}

#[cfg(windows)]
pub(crate) fn file_read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
    use std::os::windows::fs::FileExt;

    file_read_exact_at_with(offset, buf, |chunk, offset| file.seek_read(chunk, offset))
}

#[cfg(any(unix, windows))]
pub(crate) fn file_read_exact_at_with<F>(mut offset: u64, mut buf: &mut [u8], mut read_at: F) -> Result<(), FormatError>
where
    F: FnMut(&mut [u8], u64) -> std::io::Result<usize>,
{
    while !buf.is_empty() {
        let read = read_at(buf, offset).map_err(|_| FormatError::InvalidArchive("archive read failed"))?;
        if read == 0 {
            return Err(FormatError::InvalidArchive("archive read failed"));
        }
        offset = checked_u64_add(offset, read as u64, "archive read offset overflow")?;
        let rest = std::mem::take(&mut buf).split_at_mut(read).1;
        buf = rest;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn file_read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
    let mut file = file.try_clone().map_err(|_| FormatError::InvalidArchive("archive read clone failed"))?;
    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(offset)).map_err(|_| FormatError::InvalidArchive("archive read seek failed"))?;
    file.read_exact(buf).map_err(|_| FormatError::InvalidArchive("archive read failed"))
}

impl ArchiveReadAt for Vec<u8> {
    fn len(&self) -> Result<u64, FormatError> {
        u64::try_from(self.len()).map_err(|_| FormatError::InvalidArchive("archive length overflow"))
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
        let offset = to_usize(offset, "archive")?;
        let end = checked_add(offset, buf.len(), "archive")?;
        let source = self.get(offset..end).ok_or(FormatError::InvalidLength { structure: "archive", expected: end, actual: self.len() })?;
        buf.copy_from_slice(source);
        Ok(())
    }
}

impl<T: ArchiveReadAt + ?Sized> ArchiveReadAt for Arc<T> {
    fn len(&self) -> Result<u64, FormatError> {
        (**self).len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), FormatError> {
        (**self).read_exact_at(offset, buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderOptions {
    pub max_trailing_garbage_scan: usize,
    pub max_verify_tar_size: usize,
    pub max_total_extraction_size: u64,
    pub jobs: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        Self {
            max_trailing_garbage_scan: DEFAULT_MAX_TRAILING_GARBAGE_SCAN,
            max_verify_tar_size: DEFAULT_MAX_VERIFY_TAR_SIZE,
            max_total_extraction_size: DEFAULT_MAX_TOTAL_EXTRACTION_SIZE,
            jobs: default_jobs(),
        }
    }
}

pub(crate) fn validate_reader_options(options: ReaderOptions) -> Result<(), FormatError> {
    if options.jobs == 0 {
        return Err(FormatError::ReaderUnsupported("jobs must be at least 1"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub path: String,
    pub file_data_size: u64,
    pub kind: TarEntryKind,
    pub mode: u32,
    pub mtime: ArchiveTimestamp,
    pub diagnostics: Vec<MetadataDiagnostic>,
    pub link_target: Option<String>,
    pub created: Option<ArchiveTimestamp>,
    pub accessed: Option<ArchiveTimestamp>,
    pub attributes: Option<u32>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub uname: Option<String>,
    pub gname: Option<String>,
}

pub(crate) fn pax_timestamp(records: &crate::entry_metadata::PaxRecords, key: &str) -> Option<ArchiveTimestamp> {
    let bytes = records.get(key)?;
    let (sec, nsec) = crate::entry_metadata::parse_timestamp(bytes).ok()?;
    Some(ArchiveTimestamp::new(sec, nsec))
}

pub(crate) fn exposed_file_attributes(records: &crate::entry_metadata::PaxRecords, portable_attributes: Option<u32>) -> Option<u32> {
    for key in ["TZAP.macos.st-flags", "TZAP.windows.file-attributes"] {
        let Some(value) = records.get(key) else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(value) else {
            continue;
        };
        if let Ok(attributes) = u32::from_str_radix(value, 16) {
            return Some(attributes);
        }
    }
    portable_attributes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveIndexEntry {
    pub path: String,
    pub name: String,
    pub file_data_size: u64,
    pub flags: u32,
    pub path_hash: [u8; 8],
    pub tar_member_group_size: u64,
    pub first_frame_index: u64,
    pub frame_count: u32,
    pub offset_in_first_frame_plaintext: u32,
    pub layout: ArchiveIndexEntryLayout,
    pub kind: TarEntryKind,
    pub mtime: ArchiveTimestamp,
    pub created: Option<ArchiveTimestamp>,
    pub accessed: Option<ArchiveTimestamp>,
    pub mode: u32,
    pub attributes: Option<u32>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub uname: Option<String>,
    pub gname: Option<String>,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveIndexEntryLayout {
    pub compressed_size: u64,
    pub decompressed_frame_size: u64,
    pub envelope_count: u32,
    pub first_envelope_index: Option<u64>,
    pub last_envelope_index: Option<u64>,
    pub first_payload_block_index: Option<u64>,
    pub payload_data_block_count: u64,
    pub payload_parity_block_count: u64,
    pub payload_encrypted_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedArchiveMember {
    pub path: String,
    pub kind: TarEntryKind,
    pub data: Vec<u8>,
    pub link_target: Option<String>,
    pub reparse_placeholder: bool,
    pub diagnostics: Vec<MetadataDiagnostic>,
}

/// Receives logical regular-file bytes while the archive reader extracts data.
///
/// Callbacks report uncompressed member payload bytes after they are accepted by
/// the destination writer. Each selected file is capped by its authenticated
/// `file_data_size`.
pub trait ArchiveExtractProgressSink {
    /// Reports newly extracted payload bytes for one archive member.
    fn file_bytes_extracted(&mut self, archive_path: &str, bytes: u64);
}

impl<F> ArchiveExtractProgressSink for F
where
    F: FnMut(&str, u64),
{
    fn file_bytes_extracted(&mut self, archive_path: &str, bytes: u64) {
        self(archive_path, bytes);
    }
}

#[derive(Clone)]
pub struct OpenedArchive {
    options: ReaderOptions,
    observed_archive_bytes: u64,
    observed_volume_count: u32,
    subkeys: Subkeys,
    blocks: BTreeMap<u64, BlockRecord>,
    lazy_blocks: Option<Arc<SeekableBlockSource>>,
    crypto_header_bytes: Vec<u8>,
    pub volume_header: VolumeHeader,
    pub crypto_header: CryptoHeaderFixed,
    pub manifest_footer: ManifestFooter,
    pub volume_trailer: Option<VolumeTrailer>,
    pub root_auth_footer: Option<RootAuthFooterV1>,
    pub index_root: IndexRoot,
    payload_dictionary: Option<Vec<u8>>,
}

impl std::fmt::Debug for OpenedArchive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("OpenedArchive").field("key_material", &"[REDACTED]").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ArchiveContentVerification<'a> {
    archive: &'a OpenedArchive,
    mode: ContentVerificationMode,
    metadata_report: Option<MetadataVerificationReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedFilesReport {
    pub restored: Vec<(String, Vec<MetadataDiagnostic>)>,
    pub entry_outcomes: Vec<ArchiveEntryOutcome>,
    pub operation_outcome: crate::format::OperationOutcome,
}

impl ExtractedFilesReport {
    fn from_outcomes(restored: Vec<(String, Vec<MetadataDiagnostic>)>, entry_outcomes: Vec<ArchiveEntryOutcome>) -> Self {
        // An entry excluded by the chosen restore policy was handled as requested.
        let partial = entry_outcomes.iter().any(|entry| entry.disposition != ArchiveEntryDisposition::Skipped || entry.format_error.is_some());
        let operation_outcome = if partial { crate::format::OperationOutcome::Partial } else { crate::format::OperationOutcome::Complete };
        Self { restored, entry_outcomes, operation_outcome }
    }

    /// The first entry-level error, if any. Deliberate policy skips are
    /// available in `entry_outcomes` without a format error.
    pub fn first_entry_error(&self) -> Option<FormatError> {
        self.entry_outcomes.iter().find_map(|entry| entry.format_error)
    }
}

impl ArchiveContentVerification<'_> {
    /// Per-entry revision-45 capture, profile, restore-capability, and fidelity
    /// results. Fast verification returns `None` when payload semantics were
    /// deliberately deferred.
    pub fn metadata_report(&self) -> Option<&MetadataVerificationReport> {
        self.metadata_report.as_ref()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentVerificationMode {
    Full,
    Fast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRepairPatch {
    pub volume_index: u32,
    pub block_index: u64,
    pub record_offset: u64,
    pub record_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRepairMetadataPatch {
    pub volume_index: u32,
    pub region_type: u16,
    pub offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveRepairVolumeReport {
    pub volume_index: u32,
    pub reconstructed: bool,
    pub repaired_block_record_count: usize,
    pub repaired_metadata_region_count: usize,
    pub output_length: u64,
}

/// A reusable snapshot of all repairs recoverable from an opened archive.
/// Compute it once, then write any number of fixed volume copies from it.
pub struct ArchiveRepairPlan<'a> {
    archive: &'a OpenedArchive,
    block_patches: Vec<ArchiveRepairPatch>,
    metadata_patches: Vec<ArchiveRepairMetadataPatch>,
    volume_indexes: Vec<u32>,
    total_block_count: u64,
}

impl ArchiveRepairPlan<'_> {
    pub fn block_patches(&self) -> &[ArchiveRepairPatch] {
        &self.block_patches
    }

    pub fn metadata_patches(&self) -> &[ArchiveRepairMetadataPatch] {
        &self.metadata_patches
    }

    pub fn volume_indexes(&self) -> &[u32] {
        &self.volume_indexes
    }

    pub fn is_empty(&self) -> bool {
        self.volume_indexes.is_empty()
    }

    /// Writes one planned volume to an empty seekable sink.
    /// Reopen and verify the complete candidate volume set before treating it as fixed.
    pub fn write_repaired_volume<W: Write + Seek>(&self, volume_index: u32, output: &mut W) -> Result<ArchiveRepairVolumeReport, ArchiveRepairOutputError> {
        self.archive.write_repaired_volume_from_plan(self, volume_index, output)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveRepairOutputError {
    #[error("archive repair validation failed: {0}")]
    Format(#[from] FormatError),
    #[error("archive repair output failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAuthDiagnostic {
    RootAuthContentVerified,
    RootAuthDeferredFullArchiveScanRequired,
    AuthenticatedMetadataNotRootSigned,
    RecoveryMarginNotRootAuthenticated,
    ReplicatedGlobalCopyUncheckedDueToVolumeLoss,
    RecoveryMarginChecked,
    RecoveryMarginFailed,
    RecoveryMarginUnchecked,
}

impl RootAuthDiagnostic {
    pub const fn label(self) -> &'static str {
        match self {
            Self::RootAuthContentVerified => "root_auth_content_verified",
            Self::RootAuthDeferredFullArchiveScanRequired => "root_auth_deferred_full_archive_scan_required",
            Self::AuthenticatedMetadataNotRootSigned => "authenticated_metadata_not_root_signed",
            Self::RecoveryMarginNotRootAuthenticated => "recovery_margin_not_root_authenticated",
            Self::ReplicatedGlobalCopyUncheckedDueToVolumeLoss => "replicated_global_copy_unchecked_due_to_volume_loss",
            Self::RecoveryMarginChecked => "recovery_margin_checked",
            Self::RecoveryMarginFailed => "recovery_margin_failed",
            Self::RecoveryMarginUnchecked => "recovery_margin_unchecked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicNoKeyDiagnostic {
    PublicDataBlockCommitmentVerified,
    PublicPhysicalCompletenessUnverified,
    PublicRecoveryMarginUnchecked,
}

impl PublicNoKeyDiagnostic {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PublicDataBlockCommitmentVerified => "public_data_block_commitment_verified",
            Self::PublicPhysicalCompletenessUnverified => "public_physical_completeness_unverified",
            Self::PublicRecoveryMarginUnchecked => "public_recovery_margin_unchecked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootAuthVerification {
    pub format_version: u16,
    pub volume_format_rev: u16,
    pub archive_root: [u8; 32],
    pub authenticator_id: u16,
    pub signer_identity_type: u16,
    pub signer_identity_bytes: Vec<u8>,
    pub total_data_block_count: u64,
    pub diagnostics: Vec<RootAuthDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicNoKeyVerification {
    pub format_version: u16,
    pub volume_format_rev: u16,
    pub archive_root: [u8; 32],
    pub authenticator_id: u16,
    pub signer_identity_type: u16,
    pub signer_identity_bytes: Vec<u8>,
    pub total_data_block_count: u64,
    pub diagnostics: Vec<PublicNoKeyDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RootAuthMaterial {
    critical_metadata_digest: [u8; 32],
    index_digest: [u8; 32],
    fec_layout_digest: [u8; 32],
    data_block_merkle_root: [u8; 32],
    signer_identity_digest: [u8; 32],
    archive_root: [u8; 32],
    total_data_block_count: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ObjectExtent {
    first_block_index: u64,
    data_block_count: u32,
    parity_block_count: u32,
    encrypted_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParityReadPolicy {
    Always,
    RepairOnly,
}

pub(crate) struct StreamedArchiveOpenParts {
    pub(crate) options: ReaderOptions,
    pub(crate) observed_archive_bytes: u64,
    pub(crate) subkeys: Subkeys,
    pub(crate) blocks: BTreeMap<u64, BlockRecord>,
    pub(crate) crypto_header_bytes: Vec<u8>,
    pub(crate) volume_header: VolumeHeader,
    pub(crate) crypto_header: CryptoHeaderFixed,
    pub(crate) manifest_footer: ManifestFooter,
    pub(crate) volume_trailer: VolumeTrailer,
    pub(crate) root_auth_footer: Option<RootAuthFooterV1>,
}

#[derive(Clone, Copy)]
pub(crate) struct WinningIndexEntry {
    start: u64,
    file_data_size: u64,
    shard_index: usize,
    file_index: usize,
}

struct IndexedFileSelection {
    requested: BTreeSet<String>,
    entries: Vec<(String, WinningIndexEntry)>,
    missing_paths: Vec<String>,
    entry_outcomes: Vec<ArchiveEntryOutcome>,
}

/// A resolved filesystem extraction selection and the index shards it uses.
pub struct SelectedFileExtraction<'a> {
    archive: &'a OpenedArchive,
    shards: Vec<IndexShard>,
    selection: IndexedFileSelection,
    mode: IndexedRestoreMode,
}

impl SelectedFileExtraction<'_> {
    /// Requested names absent from the archive's final view, in request order.
    pub fn missing_paths(&self) -> &[String] {
        &self.selection.missing_paths
    }

    /// Restore the selection and its hardlink dependencies to an existing root.
    pub fn extract_to(self, root: &Path, options: SafeExtractionOptions, jobs: usize) -> Result<ExtractedFilesReport, FormatError> {
        self.restore(root, options, jobs).map(|(report, _)| report)
    }

    fn restore(self, root: &Path, options: SafeExtractionOptions, jobs: usize) -> Result<(ExtractedFilesReport, usize), FormatError> {
        if jobs == 0 {
            return Err(FormatError::ReaderUnsupported("jobs must be at least 1"));
        }
        if self.mode == IndexedRestoreMode::Ordinary && !self.missing_paths().is_empty() {
            return Err(FormatError::ReaderUnsupported("selected archive path is absent from the final index"));
        }
        let mut report = self.archive.extract_winning_index_entries_to(&self.shards, self.selection.entries, root, options, jobs, self.mode)?.report;
        if !self.selection.entry_outcomes.is_empty() {
            report.entry_outcomes.extend(self.selection.entry_outcomes);
            report = ExtractedFilesReport::from_outcomes(report.restored, report.entry_outcomes);
        }
        let restored_requested_entries = report.restored.iter().filter(|(path, _)| self.selection.requested.contains(path)).count();
        Ok((report, restored_requested_entries))
    }
}

struct IndexedRestoreResult {
    report: ExtractedFilesReport,
    policy_skips: Vec<(String, Vec<MetadataDiagnostic>)>,
}

impl IndexedRestoreResult {
    fn new(
        restored: Vec<(String, Vec<MetadataDiagnostic>)>,
        entry_outcomes: Vec<ArchiveEntryOutcome>,
        policy_skips: Vec<(String, Vec<MetadataDiagnostic>)>,
    ) -> Self {
        Self { report: ExtractedFilesReport::from_outcomes(restored, entry_outcomes), policy_skips }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexedRestoreMode {
    Ordinary,
    Salvage,
}

pub(crate) struct LocatedIndexFile {
    shard: IndexShard,
    file_index: usize,
    start: u64,
}

pub(crate) struct ExtractProgressWriter<'a, W> {
    inner: &'a mut W,
    archive_path: &'a str,
    file_data_size: u64,
    reported_bytes: u64,
    progress: &'a mut dyn ArchiveExtractProgressSink,
}

impl<'a, W> ExtractProgressWriter<'a, W> {
    fn new(inner: &'a mut W, archive_path: &'a str, file_data_size: u64, progress: &'a mut dyn ArchiveExtractProgressSink) -> Self {
        Self { inner, archive_path, file_data_size, reported_bytes: 0, progress }
    }

    fn report(&mut self, bytes: u64) {
        if bytes == 0 || self.file_data_size == 0 {
            return;
        }
        let capped_next = self.reported_bytes.saturating_add(bytes).min(self.file_data_size);
        let delta = capped_next.saturating_sub(self.reported_bytes);
        if delta == 0 {
            return;
        }
        self.reported_bytes = capped_next;
        self.progress.file_bytes_extracted(self.archive_path, delta);
    }
}

impl<W: Write> Write for ExtractProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.report(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct DecodedTarMemberGroupReader<'a> {
    archive: &'a OpenedArchive,
    shard: &'a IndexShard,
    file: &'a FileEntry,
    scratch: &'a mut PayloadReadScratch,
    next_frame_offset: u64,
    current_frame: Vec<u8>,
    current_frame_offset: usize,
    remaining_group_bytes: u64,
}

/// Reusable per-worker decode state for the payload path.
///
/// Payload envelopes default to `DEFAULT_ENVELOPE_TARGET_SIZE` of plaintext, so a
/// single envelope routinely holds hundreds of small members. Decoding one member
/// at a time with per-call state made every member re-read, re-repair, re-decrypt
/// and re-decompress the whole envelope it lives in. Callers that walk members in
/// tar order thread one scratch across the whole walk instead, which turns that
/// back into one envelope load per envelope. The scratch also carries the zstd
/// context, which is otherwise rebuilt for every frame.
pub(crate) struct PayloadReadScratch {
    /// `None` whenever `envelope_plaintext` does not hold a fully loaded envelope.
    /// The parity policy is part of the key because a `RepairOnly` load must never
    /// be served to an `Always` caller: the two differ in whether parity blocks are
    /// read and checked, so they are not interchangeable results.
    envelope_key: Option<(u64, ParityReadPolicy)>,
    envelope_plaintext: Vec<u8>,
    decompressor: zstd::bulk::Decompressor<'static>,
}

impl PayloadReadScratch {
    fn new(archive: &OpenedArchive) -> Result<Self, FormatError> {
        Ok(Self { envelope_key: None, envelope_plaintext: Vec::new(), decompressor: archive.new_payload_decompressor()? })
    }

    /// Decode one payload frame, loading its envelope only when it is not the one
    /// already held.
    ///
    /// The envelope lookup and the decompression live in one method body on
    /// purpose: that is what lets the borrow checker split the shared borrow of
    /// `envelope_plaintext` from the unique borrow of `decompressor`.
    fn decode_frame(
        &mut self,
        archive: &OpenedArchive,
        envelope: &EnvelopeEntry,
        frame: &FrameEntry,
        parity_policy: ParityReadPolicy,
    ) -> Result<Vec<u8>, FormatError> {
        if self.envelope_key != Some((envelope.envelope_index, parity_policy)) {
            // Clear the key before the load so a failure cannot leave the previous
            // envelope's plaintext associated with this envelope's index.
            self.envelope_key = None;
            self.envelope_plaintext = archive.load_payload_envelope(envelope, parity_policy)?;
            self.envelope_key = Some((envelope.envelope_index, parity_policy));
        }
        let compressed = slice(&self.envelope_plaintext, frame.offset_in_envelope as usize, frame.compressed_size as usize, "FrameEntry")?;
        archive.decompress_payload_frame_with(&mut self.decompressor, compressed, frame.decompressed_size)
    }
}

// Matching authenticated headers do not prove that the payload bytes agree.
// Compare only on the duplicate path and bound the memory used by the probe.
fn is_exact_volume_copy(existing: &dyn ArchiveReadAt, candidate: &dyn ArchiveReadAt, len: u64) -> bool {
    if existing.len() != Ok(len) {
        return false;
    }
    let mut left = [0u8; 16 * 1024];
    let mut right = [0u8; 16 * 1024];
    let mut offset = 0;
    while offset < len {
        let count = (len - offset).min(left.len() as u64) as usize;
        let left = &mut left[..count];
        let right = &mut right[..count];
        if existing.read_exact_at(offset, left).is_err() || candidate.read_exact_at(offset, right).is_err() || left != right {
            return false;
        }
        offset += count as u64;
    }
    true
}

pub(crate) struct SeekableVolumeSource {
    reader: Arc<dyn ArchiveReadAt>,
    volume_index: u32,
    block_records_start: u64,
    block_count: u64,
    record_len: u64,
    block_size: usize,
    critical_metadata_image: crate::wire::CriticalMetadataImage,
}

impl std::fmt::Debug for SeekableVolumeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeekableVolumeSource")
            .field("volume_index", &self.volume_index)
            .field("block_records_start", &self.block_records_start)
            .field("block_count", &self.block_count)
            .field("record_len", &self.record_len)
            .field("block_size", &self.block_size)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct SeekableBlockSource {
    stripe_width: u32,
    volumes: Vec<Option<SeekableVolumeSource>>,
}

pub(crate) trait BlockProvider {
    fn block(&self, block_index: u64) -> Result<Option<BlockRecord>, FormatError>;
}

pub(crate) struct OpenedBlockProvider<'a> {
    memory_blocks: &'a BTreeMap<u64, BlockRecord>,
    lazy_blocks: Option<&'a SeekableBlockSource>,
}

impl SeekableBlockSource {
    fn record_location(&self, block_index: u64) -> Result<(u32, u64), FormatError> {
        if self.stripe_width == 0 {
            return Err(FormatError::ZeroStripeWidth);
        }
        let volume_index =
            u32::try_from(block_index % self.stripe_width as u64).map_err(|_| FormatError::InvalidArchive("BlockRecord volume index overflow"))?;
        let slot = block_index / self.stripe_width as u64;
        if let Some(volume) = self.volumes.get(volume_index as usize).and_then(Option::as_ref) {
            if slot >= volume.block_count {
                return Err(FormatError::InvalidArchive("BlockRecord global coverage has a gap"));
            }
            return Ok((volume_index, volume.record_offset(slot)?));
        }
        let template = self.volumes.iter().flatten().next().ok_or(FormatError::InvalidArchive("no source volume available for repair"))?;
        Ok((volume_index, template.record_offset(slot)?))
    }

    fn block(&self, block_index: u64) -> Result<Option<BlockRecord>, FormatError> {
        if self.stripe_width == 0 {
            return Err(FormatError::ZeroStripeWidth);
        }
        let volume_index =
            u32::try_from(block_index % self.stripe_width as u64).map_err(|_| FormatError::InvalidArchive("BlockRecord volume index overflow"))?;
        let Some(volume) = self.volumes.get(volume_index as usize).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let slot = block_index / self.stripe_width as u64;
        if slot >= volume.block_count {
            return Ok(None);
        }
        match volume.read_slot(slot, block_index) {
            Ok(record) => Ok(Some(record)),
            Err(err) if block_record_error_is_recoverable_erasure(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn is_complete_volume_set(&self) -> bool {
        self.volumes.iter().all(Option::is_some)
    }

    fn total_block_count(&self) -> Result<u64, FormatError> {
        self.volumes
            .iter()
            .map(|volume| volume.as_ref().map(|volume| volume.block_count).ok_or(FormatError::InvalidArchive("missing volume in complete set")))
            .try_fold(0u64, |sum, count| checked_u64_add(sum, count?, "BlockRecord count overflow"))
    }
}

impl SeekableVolumeSource {
    fn record_offset(&self, slot: u64) -> Result<u64, FormatError> {
        self.block_records_start
            .checked_add(checked_u64_mul(slot, self.record_len, "BlockRecord offset overflow")?)
            .ok_or(FormatError::InvalidArchive("BlockRecord offset overflow"))
    }

    fn read_slot(&self, slot: u64, expected_block_index: u64) -> Result<BlockRecord, FormatError> {
        let record_offset = self.record_offset(slot)?;
        let raw = read_at_vec_unchecked(
            self.reader.as_ref(),
            record_offset,
            usize::try_from(self.record_len).map_err(|_| FormatError::InvalidArchive("BlockRecord length overflow"))?,
        )?;
        let record = BlockRecord::parse(&raw, self.block_size)?;
        if record.block_index != expected_block_index {
            return Err(FormatError::InvalidArchive("BlockRecord index does not match volume position"));
        }
        Ok(record)
    }
}

impl BlockProvider for BTreeMap<u64, BlockRecord> {
    fn block(&self, block_index: u64) -> Result<Option<BlockRecord>, FormatError> {
        Ok(self.get(&block_index).cloned())
    }
}

impl BlockProvider for OpenedBlockProvider<'_> {
    fn block(&self, block_index: u64) -> Result<Option<BlockRecord>, FormatError> {
        if let Some(record) = self.memory_blocks.get(&block_index) {
            return Ok(Some(record.clone()));
        }
        match self.lazy_blocks {
            Some(source) => source.block(block_index),
            None => Ok(None),
        }
    }
}

pub(crate) fn subkeys_for_open(
    master_key: Option<&MasterKey>,
    aead_algo: AeadAlgo,
    archive_uuid: &[u8; 16],
    session_id: &[u8; 16],
) -> Result<Subkeys, FormatError> {
    if aead_algo.is_encrypted() {
        Subkeys::derive(master_key.ok_or(FormatError::KeyMaterialMismatch)?, archive_uuid, session_id)
    } else {
        Ok(Subkeys::unencrypted_placeholder())
    }
}

type DirectoryHintMap = BTreeMap<Vec<u8>, BTreeSet<u32>>;
pub type ExtractedRegularFile = (Vec<u8>, Vec<MetadataDiagnostic>);
pub(crate) const FAST_FULL_EXTRACT_UNIQUE_PATHS_UNSUPPORTED: &str = "fast full extract requires unique archive paths";

pub(crate) fn parse_volume_format_dispatch(volume_header: &VolumeHeader) -> Result<VolumeFormatRevision, FormatError> {
    let revision = volume_header.parse_volume_format_revision()?;
    match revision {
        VolumeFormatRevision::V45 => Ok(revision),
    }
}

#[derive(Debug)]
pub(crate) struct PayloadIndexTables {
    shards: Vec<IndexShard>,
    file_count: u64,
    frames: BTreeMap<u64, FrameEntry>,
    envelopes: BTreeMap<u64, EnvelopeEntry>,
}

pub fn open_archive(bytes: &[u8], master_key: &MasterKey) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_with_options(bytes, master_key, ReaderOptions::default())
}

pub fn open_archive_with_recipient_wrap_resolver<F>(bytes: &[u8], resolver: F) -> Result<OpenedArchive, FormatError>
where
    F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
{
    OpenedArchive::open_with_recipient_wrap_resolver_options(bytes, resolver, ReaderOptions::default())
}

pub fn open_archive_unencrypted(bytes: &[u8]) -> Result<OpenedArchive, FormatError> {
    require_unencrypted_volume_profile(bytes)?;
    let placeholder = MasterKey::from_raw_key(&[0; 32])?;
    OpenedArchive::open_with_options(bytes, &placeholder, ReaderOptions::default())
}

pub fn open_archive_volumes(volumes: &[&[u8]], master_key: &MasterKey) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_volumes_with_options(volumes, master_key, ReaderOptions::default())
}

pub fn open_archive_volumes_unencrypted(volumes: &[&[u8]]) -> Result<OpenedArchive, FormatError> {
    for volume in volumes {
        require_unencrypted_volume_profile(volume)?;
    }
    let placeholder = MasterKey::from_raw_key(&[0; 32])?;
    OpenedArchive::open_volumes_with_options(volumes, &placeholder, ReaderOptions::default())
}

pub fn open_archive_with_bootstrap_sidecar(bytes: &[u8], bootstrap_sidecar: &[u8], master_key: &MasterKey) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_with_bootstrap_sidecar_options(bytes, bootstrap_sidecar, master_key, ReaderOptions::default())
}

pub(crate) fn require_unencrypted_volume_profile(bytes: &[u8]) -> Result<(), FormatError> {
    if bytes.len() < VOLUME_HEADER_LEN {
        return Err(FormatError::InvalidLength { structure: "archive", expected: VOLUME_HEADER_LEN, actual: bytes.len() });
    }
    let volume_header = VolumeHeader::parse(slice(bytes, 0, VOLUME_HEADER_LEN, "archive")?)?;
    parse_volume_format_dispatch(&volume_header)?;
    let crypto_start = volume_header.crypto_header_offset as usize;
    let crypto_len = volume_header.crypto_header_length as usize;
    let crypto_bytes = slice(bytes, crypto_start, crypto_len, "CryptoHeader")?;
    let crypto_header = CryptoHeader::parse(crypto_bytes, volume_header.crypto_header_length)?;
    if crypto_header.fixed.aead_algo == AeadAlgo::None && crypto_header.fixed.kdf_algo == KdfAlgo::None {
        Ok(())
    } else {
        Err(FormatError::KeyMaterialMismatch)
    }
}

pub fn open_seekable_archive<R: ArchiveReadAt>(reader: R, master_key: &MasterKey) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_seekable_volumes_with_options(vec![reader], master_key, ReaderOptions::default())
}

pub fn open_seekable_archive_volumes<R: ArchiveReadAt>(readers: Vec<R>, master_key: &MasterKey) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_seekable_volumes_with_options(readers, master_key, ReaderOptions::default())
}

pub fn open_seekable_archive_with_bootstrap_sidecar<R: ArchiveReadAt>(
    reader: R,
    bootstrap_sidecar: &[u8],
    master_key: &MasterKey,
) -> Result<OpenedArchive, FormatError> {
    open_seekable_archive_with_bootstrap_sidecar_options(reader, bootstrap_sidecar, master_key, ReaderOptions::default())
}

pub fn open_seekable_archive_with_bootstrap_sidecar_options<R: ArchiveReadAt>(
    reader: R,
    bootstrap_sidecar: &[u8],
    master_key: &MasterKey,
    options: ReaderOptions,
) -> Result<OpenedArchive, FormatError> {
    OpenedArchive::open_seekable_inputs(vec![reader], SeekableArchiveKey::MasterKey(master_key), Some(bootstrap_sidecar), options).map(|(opened, _)| opened)
}

pub fn open_seekable_archive_with_recipient_wrap_resolver_options<R, F>(reader: R, resolver: F, options: ReaderOptions) -> Result<OpenedArchive, FormatError>
where
    R: ArchiveReadAt,
    F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
{
    OpenedArchive::open_seekable_with_recipient_wrap_resolver_options(reader, resolver, options)
}

pub fn open_seekable_archive_volumes_with_recipient_wrap_resolver_options<R, F>(
    readers: Vec<R>,
    resolver: F,
    options: ReaderOptions,
) -> Result<OpenedArchive, FormatError>
where
    R: ArchiveReadAt,
    F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
{
    OpenedArchive::open_seekable_volumes_with_recipient_wrap_resolver_options(readers, resolver, options)
}

pub fn open_non_seekable_archive(bytes: &[u8], master_key: &MasterKey, bootstrap_sidecar: Option<&[u8]>) -> Result<OpenedArchive, FormatError> {
    match bootstrap_sidecar {
        Some(sidecar) => OpenedArchive::open_with_bootstrap_sidecar_options_for_mode(
            bytes,
            sidecar,
            master_key,
            ReaderOptions::default(),
            BootstrapSidecarUse::NonSeekableRandomAccess,
        ),
        None => Err(FormatError::ReaderUnsupported("non-seekable random access requires a bootstrap sidecar")),
    }
}

pub fn public_no_key_verify_archive_with<F>(bytes: &[u8], verifier: F) -> Result<PublicNoKeyVerification, FormatError>
where
    F: FnMut(&RootAuthFooterV1, &[u8; 32]) -> Result<bool, FormatError>,
{
    public_no_key_verify_volumes_with_options(&[bytes], verifier, ReaderOptions::default())
}

pub fn public_no_key_verify_volumes_with<F>(volumes: &[&[u8]], verifier: F) -> Result<PublicNoKeyVerification, FormatError>
where
    F: FnMut(&RootAuthFooterV1, &[u8; 32]) -> Result<bool, FormatError>,
{
    public_no_key_verify_volumes_with_options(volumes, verifier, ReaderOptions::default())
}

pub fn public_no_key_verify_readers_with<F>(volumes: &[&dyn ArchiveReadAt], verifier: F) -> Result<PublicNoKeyVerification, FormatError>
where
    F: FnMut(&RootAuthFooterV1, &[u8; 32]) -> Result<bool, FormatError>,
{
    public_no_key_verify_readers_with_options(volumes, verifier, ReaderOptions::default())
}

/// Decode a single-volume, dictionary-free non-seekable archive image into tar
/// bytes after authenticating its terminal ManifestFooter and VolumeTrailer.
///
/// This is a whole-buffer helper, not a live provisional-output API.
/// Callers receive no decoded bytes if terminal authentication fails.
pub fn sequential_extract_tar_stream(bytes: &[u8], master_key: &MasterKey) -> Result<Vec<u8>, FormatError> {
    sequential_extract_tar_stream_with_options(bytes, master_key, ReaderOptions::default())
}

fn build_cmra_and_locators(input: crate::writer::envelope::CmraBuildInput<'_>) -> Result<Vec<(u16, u64, Vec<u8>)>, FormatError> {
    use crate::writer::envelope::build_v45_cmra_and_locators;

    let cmra_offset = input.cmra_offset;
    let built = build_v45_cmra_and_locators(input)?;
    let cmra_end = checked_u64_add(cmra_offset, built.cmra.bytes.len() as u64, "CMRA end")?;
    let final_locator_offset = checked_u64_add(cmra_end, built.mirror_locator.len() as u64, "final locator")?;
    Ok(vec![(7, cmra_offset, built.cmra.bytes), (8, cmra_end, built.mirror_locator.to_vec()), (9, final_locator_offset, built.final_locator.to_vec())])
}

fn region_matches_at(reader: &dyn ArchiveReadAt, input_length: u64, offset: u64, expected: &[u8]) -> Result<bool, FormatError> {
    let expected_end = checked_u64_add(offset, expected.len() as u64, "repair metadata region")?;
    if expected_end > input_length {
        return Ok(false);
    }
    let mut observed = vec![0u8; expected.len()];
    reader.read_exact_at(offset, &mut observed)?;
    Ok(observed == expected)
}

fn writer_options_from_crypto_header(crypto_header: &CryptoHeaderFixed, closed_at_ns: i64) -> crate::writer::WriterOptions {
    crate::writer::WriterOptions {
        block_size: crypto_header.block_size,
        chunk_size: crypto_header.chunk_size,
        envelope_target_size: crypto_header.envelope_target_size,
        stripe_width: crypto_header.stripe_width,
        volume_loss_tolerance: crypto_header.volume_loss_tolerance,
        bit_rot_buffer_pct: crypto_header.bit_rot_buffer_pct,
        aead_algo: crypto_header.aead_algo,
        fec_data_shards: crypto_header.fec_data_shards,
        fec_parity_shards: crypto_header.fec_parity_shards,
        index_fec_data_shards: crypto_header.index_fec_data_shards,
        index_fec_parity_shards: crypto_header.index_fec_parity_shards,
        index_root_fec_data_shards: crypto_header.index_root_fec_data_shards,
        index_root_fec_parity_shards: crypto_header.index_root_fec_parity_shards,
        max_path_length: crypto_header.max_path_length,
        closed_at_ns,
        ..crate::writer::WriterOptions::default()
    }
}

fn rebuild_cmra_and_locators(image: &CriticalMetadataImage) -> Result<Vec<(u16, u64, Vec<u8>)>, FormatError> {
    use crate::writer::envelope::CmraBuildInput;

    let region = |region_type| image.region(region_type).ok_or(FormatError::InvalidArchive("missing critical metadata region"));
    let volume_header = region(1)?;
    let volume_header_bytes: &[u8; VOLUME_HEADER_LEN] = volume_header.bytes.as_slice().try_into().map_err(|_| FormatError::InvalidLength {
        structure: "VolumeHeader",
        expected: VOLUME_HEADER_LEN,
        actual: volume_header.bytes.len(),
    })?;
    let crypto_header_bytes = &region(2)?.bytes;
    let crypto_header = CryptoHeader::parse(crypto_header_bytes, image.crypto_header_length)?;
    let manifest_region = region(3)?;
    let manifest_footer: &[u8; MANIFEST_FOOTER_LEN] = manifest_region.bytes.as_slice().try_into().map_err(|_| FormatError::InvalidLength {
        structure: "ManifestFooter",
        expected: MANIFEST_FOOTER_LEN,
        actual: manifest_region.bytes.len(),
    })?;
    let trailer_region = region(5)?;
    let trailer: &[u8; VOLUME_TRAILER_LEN] = trailer_region.bytes.as_slice().try_into().map_err(|_| FormatError::InvalidLength {
        structure: "VolumeTrailer",
        expected: VOLUME_TRAILER_LEN,
        actual: trailer_region.bytes.len(),
    })?;
    let root_auth_footer = image.region(4).map(|footer| footer.bytes.as_slice());
    let key_wrap_table = image.region(6).map(|table| table.bytes.as_slice());
    let options = writer_options_from_crypto_header(&crypto_header.fixed, VolumeTrailer::parse(&trailer_region.bytes)?.closed_at_ns);
    let cmra_offset = image.body_bytes_before_cmra;
    build_cmra_and_locators(CmraBuildInput {
        volume_format_rev: image.volume_format_rev,
        volume_header_bytes,
        crypto_header: crypto_header_bytes,
        block_count: image.block_count,
        block_records_offset: image.block_records_offset,
        manifest_footer_offset: image.manifest_footer_offset,
        manifest_footer,
        root_auth_footer_offset: (image.root_auth_footer_length != 0).then_some(image.root_auth_footer_offset),
        root_auth_footer,
        key_wrap_table,
        trailer_offset: image.volume_trailer_offset,
        trailer,
        cmra_offset,
        options,
        archive_uuid: image.archive_uuid,
        session_id: image.session_id,
        volume_index: image.volume_index,
    })
}

fn extraction_filesystem_is_case_insensitive(root: &Path) -> Result<bool, FormatError> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let mut parent = root;
        while !parent.is_dir() {
            parent = parent.parent().ok_or(FormatError::FilesystemExtractionFailed("failed to inspect destination filesystem"))?;
        }
        let parent = parent.canonicalize().map_err(|_| FormatError::FilesystemExtractionFailed("failed to inspect destination filesystem"))?;
        let probe = tempfile::tempdir_in(&parent).map_err(|_| FormatError::FilesystemExtractionFailed("failed to inspect destination filesystem"))?;
        let lowercase = probe.path().join("tzapCaseProbe");
        File::create(&lowercase).map_err(|_| FormatError::FilesystemExtractionFailed("failed to inspect destination filesystem"))?;
        Ok(probe.path().join("TZAPCASEPROBE").exists())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = root;
        Ok(false)
    }
}

impl OpenedArchive {
    fn block_provider(&self) -> OpenedBlockProvider<'_> {
        OpenedBlockProvider { memory_blocks: &self.blocks, lazy_blocks: self.lazy_blocks.as_deref() }
    }

    pub fn observed_archive_bytes(&self) -> u64 {
        self.observed_archive_bytes
    }

    fn missing_volume_count(&self) -> u32 {
        self.crypto_header.stripe_width.saturating_sub(self.observed_volume_count)
    }

    fn root_auth_success_diagnostics(&self) -> Vec<RootAuthDiagnostic> {
        let mut diagnostics = vec![
            RootAuthDiagnostic::RootAuthContentVerified,
            RootAuthDiagnostic::AuthenticatedMetadataNotRootSigned,
            RootAuthDiagnostic::RecoveryMarginNotRootAuthenticated,
        ];
        if self.missing_volume_count() > 0 {
            diagnostics.push(RootAuthDiagnostic::ReplicatedGlobalCopyUncheckedDueToVolumeLoss);
        }
        diagnostics.push(RootAuthDiagnostic::RecoveryMarginUnchecked);
        diagnostics
    }

    pub fn open_with_options(bytes: &[u8], master_key: &MasterKey, options: ReaderOptions) -> Result<Self, FormatError> {
        Self::open_volumes_with_options(&[bytes], master_key, options)
    }

    pub fn open_with_recipient_wrap_resolver_options<F>(bytes: &[u8], mut resolver: F, options: ReaderOptions) -> Result<Self, FormatError>
    where
        F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
    {
        validate_reader_options(options)?;
        let observed_archive_bytes = observed_archive_size(std::iter::once(bytes.len() as u64))?;
        let parsed = parse_seekable_volume_with_recipient_wrap_resolver(bytes, &mut resolver, options)?;
        let ParsedSeekableVolume {
            volume_header,
            crypto_header,
            crypto_header_bytes,
            key_wrap_table_bytes: _,
            subkeys,
            manifest_footer,
            manifest_footer_error,
            root_auth_footer,
            root_auth_footer_bytes: _,
            volume_trailer,
            blocks,
            erased_block_indices,
        } = parsed;
        let manifest_footer = match manifest_footer {
            Some(footer) => footer,
            None => {
                return Err(manifest_footer_error.unwrap_or(FormatError::InvalidArchive("no verified ManifestFooter found")));
            }
        };
        let observed_volume_count = 1;
        let missing_volume_count = crypto_header.stripe_width.checked_sub(observed_volume_count).ok_or(FormatError::InvalidArchive("volume count overflow"))?;
        if missing_volume_count > crypto_header.volume_loss_tolerance as u32 {
            return Err(FormatError::InvalidArchive("missing volume count exceeds volume_loss_tolerance"));
        }
        if missing_volume_count == 0 {
            validate_complete_global_block_coverage(&blocks, &erased_block_indices)?;
        }

        let limits = metadata_limits(&crypto_header);
        let index_root_plaintext = load_metadata_object_from_parts(
            &blocks,
            ObjectLoadContext::index_root(
                &volume_header,
                &crypto_header,
                &subkeys,
                ObjectExtent {
                    first_block_index: manifest_footer.index_root_first_block,
                    data_block_count: manifest_footer.index_root_data_block_count,
                    parity_block_count: manifest_footer.index_root_parity_block_count,
                    encrypted_size: manifest_footer.index_root_encrypted_size,
                },
            ),
            manifest_footer.index_root_decompressed_size,
        )?;
        let index_root = IndexRoot::parse(&index_root_plaintext, crypto_header.has_dictionary != 0, limits)?;
        let payload_dictionary = load_archive_dictionary(&blocks, &subkeys, &volume_header, &crypto_header, &index_root)?;

        Ok(Self {
            options,
            observed_archive_bytes,
            observed_volume_count,
            subkeys,
            blocks,
            lazy_blocks: None,
            crypto_header_bytes,
            volume_header,
            crypto_header,
            manifest_footer,
            volume_trailer: Some(volume_trailer),
            root_auth_footer,
            index_root,
            payload_dictionary,
        })
    }

    pub fn open_seekable_with_recipient_wrap_resolver_options<R, F>(reader: R, resolver: F, options: ReaderOptions) -> Result<Self, FormatError>
    where
        R: ArchiveReadAt,
        F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
    {
        Self::open_seekable_volumes_with_recipient_wrap_resolver_options(vec![reader], resolver, options)
    }

    pub fn open_seekable_volumes_with_recipient_wrap_resolver_options<R, F>(readers: Vec<R>, resolver: F, options: ReaderOptions) -> Result<Self, FormatError>
    where
        R: ArchiveReadAt,
        F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
    {
        Self::open_seekable_inputs_with_recipient_wrap_resolver(readers, resolver, options).map(|(opened, _)| opened)
    }

    pub fn open_volumes_with_options(volumes: &[&[u8]], master_key: &MasterKey, options: ReaderOptions) -> Result<Self, FormatError> {
        validate_reader_options(options)?;
        if volumes.is_empty() {
            return Err(FormatError::InvalidArchive("no volumes supplied"));
        }

        let observed_archive_bytes = observed_archive_size(volumes.iter().map(|volume| volume.len() as u64))?;
        let mut first: Option<ParsedSeekableVolume> = None;
        let mut manifest_authority: Option<ManifestFooter> = None;
        let mut manifest_authority_volume_header: Option<VolumeHeader> = None;
        let mut manifest_authority_volume_trailer: Option<VolumeTrailer> = None;
        let mut root_auth_authority: Option<RootAuthFooterV1> = None;
        let mut root_auth_authority_bytes: Option<Vec<u8>> = None;
        let mut saw_root_auth_absent = false;
        let mut first_manifest_footer_error: Option<FormatError> = None;
        let mut seen_volume_indexes = BTreeSet::new();
        let mut blocks = BTreeMap::new();
        let mut erased_block_indices = BTreeSet::new();

        for volume_bytes in volumes {
            let mut parsed = parse_seekable_volume(volume_bytes, master_key, options)?;
            if !seen_volume_indexes.insert(parsed.volume_header.volume_index) {
                return Err(FormatError::InvalidArchive("duplicate authenticated volume index"));
            }

            if let Some(first) = &first {
                validate_volume_set_member(first, &parsed)?;
            }

            if let Some(footer) = &parsed.manifest_footer {
                if let Some(authority) = &manifest_authority {
                    if !manifest_bootstrap_fields_match(authority, footer) {
                        return Err(FormatError::InvalidArchive("ManifestFooter bootstrap fields differ"));
                    }
                } else {
                    manifest_authority = Some(footer.clone());
                    manifest_authority_volume_header = Some(parsed.volume_header.clone());
                    manifest_authority_volume_trailer = Some(parsed.volume_trailer.clone());
                }
            } else if first_manifest_footer_error.is_none() {
                first_manifest_footer_error = parsed.manifest_footer_error.take();
            }

            match (&parsed.root_auth_footer, &parsed.root_auth_footer_bytes) {
                (Some(footer), Some(bytes)) => {
                    if saw_root_auth_absent {
                        return Err(FormatError::InvalidArchive("root-auth footer presence differs across volumes"));
                    }
                    if let Some(authority_bytes) = &root_auth_authority_bytes {
                        if authority_bytes != bytes {
                            return Err(FormatError::InvalidArchive("RootAuthFooter copies differ"));
                        }
                    } else {
                        root_auth_authority = Some(footer.clone());
                        root_auth_authority_bytes = Some(bytes.clone());
                    }
                }
                (None, None) => {
                    if root_auth_authority_bytes.is_some() {
                        return Err(FormatError::InvalidArchive("root-auth footer presence differs across volumes"));
                    }
                    saw_root_auth_absent = true;
                }
                _ => {
                    return Err(FormatError::InvalidArchive("root-auth footer terminal state is inconsistent"));
                }
            }

            for (block_index, record) in &parsed.blocks {
                if blocks.insert(*block_index, record.clone()).is_some() {
                    return Err(FormatError::InvalidArchive("duplicate BlockRecord index"));
                }
            }
            for block_index in &parsed.erased_block_indices {
                erased_block_indices.insert(*block_index);
            }

            if first.is_none() {
                first = Some(parsed);
            }
        }

        let first = first.ok_or(FormatError::InvalidArchive("no volumes supplied"))?;
        let manifest_footer = manifest_authority.ok_or(match first_manifest_footer_error {
            Some(err) => err,
            None => FormatError::InvalidArchive("no verified ManifestFooter found"),
        })?;
        let authority_volume_header = manifest_authority_volume_header.ok_or(FormatError::InvalidArchive("no verified ManifestFooter found"))?;
        let authority_volume_trailer = manifest_authority_volume_trailer.ok_or(FormatError::InvalidArchive("no verified ManifestFooter found"))?;
        let observed_volume_count = u32::try_from(seen_volume_indexes.len()).map_err(|_| FormatError::InvalidArchive("volume count overflow"))?;
        let missing_volume_count =
            first.crypto_header.stripe_width.checked_sub(observed_volume_count).ok_or(FormatError::InvalidArchive("volume count overflow"))?;
        if missing_volume_count > first.crypto_header.volume_loss_tolerance as u32 {
            return Err(FormatError::InvalidArchive("missing volume count exceeds volume_loss_tolerance"));
        }
        if seen_volume_indexes.len() == first.crypto_header.stripe_width as usize {
            validate_complete_global_block_coverage(&blocks, &erased_block_indices)?;
        }

        let limits = metadata_limits(&first.crypto_header);
        let index_root_plaintext = load_metadata_object_from_parts(
            &blocks,
            ObjectLoadContext::index_root(
                &first.volume_header,
                &first.crypto_header,
                &first.subkeys,
                ObjectExtent {
                    first_block_index: manifest_footer.index_root_first_block,
                    data_block_count: manifest_footer.index_root_data_block_count,
                    parity_block_count: manifest_footer.index_root_parity_block_count,
                    encrypted_size: manifest_footer.index_root_encrypted_size,
                },
            ),
            manifest_footer.index_root_decompressed_size,
        )?;
        let index_root = IndexRoot::parse(&index_root_plaintext, first.crypto_header.has_dictionary != 0, limits)?;
        let payload_dictionary = load_archive_dictionary(&blocks, &first.subkeys, &first.volume_header, &first.crypto_header, &index_root)?;

        Ok(Self {
            options,
            observed_archive_bytes,
            observed_volume_count,
            subkeys: first.subkeys,
            blocks,
            lazy_blocks: None,
            crypto_header_bytes: first.crypto_header_bytes,
            volume_header: authority_volume_header,
            crypto_header: first.crypto_header,
            manifest_footer,
            volume_trailer: Some(authority_volume_trailer),
            root_auth_footer: root_auth_authority,
            index_root,
            payload_dictionary,
        })
    }

    pub fn open_seekable_volumes_with_options<R: ArchiveReadAt>(readers: Vec<R>, master_key: &MasterKey, options: ReaderOptions) -> Result<Self, FormatError> {
        Self::open_seekable_inputs(readers, SeekableArchiveKey::MasterKey(master_key), None, options).map(|(opened, _)| opened)
    }

    /// Open seekable readers with the given credentials. For discovered input,
    /// rejected readers are reported by input index. The accepted volume set
    /// still has to satisfy its loss tolerance and all set-level validation.
    pub fn open_seekable_inputs<R: ArchiveReadAt>(
        inputs: impl Into<SeekableVolumeInputs<R>>,
        key: SeekableArchiveKey<'_>,
        bootstrap_sidecar: Option<&[u8]>,
        options: ReaderOptions,
    ) -> Result<(Self, VolumeOpenReport), FormatError> {
        let mut resolve_key = seekable_key_resolver(key);
        Self::open_regular_seekable_inputs(inputs.into(), options, bootstrap_sidecar, |reader, len| {
            parse_seekable_read_at_volume(reader, len, &mut resolve_key, options)
        })
    }

    /// Open explicit or discovered seekable inputs using a RecipientWrap resolver.
    pub fn open_seekable_inputs_with_recipient_wrap_resolver<R, F>(
        inputs: impl Into<SeekableVolumeInputs<R>>,
        mut resolver: F,
        options: ReaderOptions,
    ) -> Result<(Self, VolumeOpenReport), FormatError>
    where
        R: ArchiveReadAt,
        F: FnMut(RecipientWrapRecordContext<'_>) -> Result<Vec<RecipientWrapCandidateMasterKey>, FormatError>,
    {
        Self::open_regular_seekable_inputs(inputs.into(), options, None, |reader, len| {
            parse_seekable_read_at_volume_with_recipient_wrap_resolver(reader, len, &mut resolver, options)
        })
    }

    fn open_regular_seekable_inputs<R: ArchiveReadAt>(
        inputs: SeekableVolumeInputs<R>,
        options: ReaderOptions,
        bootstrap_sidecar: Option<&[u8]>,
        parse: impl FnMut(Arc<dyn ArchiveReadAt>, u64) -> Result<ParsedSeekableReadAtVolume, FormatError>,
    ) -> Result<(Self, VolumeOpenReport), FormatError> {
        let mut volumes = VolumeOpenReport::default();
        let opened = Self::open_seekable_volume_set(inputs, options, bootstrap_sidecar, SeekableVolumeMode::Ordinary, &mut volumes, parse)
            .map_err(|error| error.cause)?;
        Ok((opened, volumes))
    }

    fn open_seekable_volume_set<R: ArchiveReadAt>(
        inputs: SeekableVolumeInputs<R>,
        options: ReaderOptions,
        bootstrap_sidecar: Option<&[u8]>,
        mode: SeekableVolumeMode,
        report: &mut VolumeOpenReport,
        mut parse: impl FnMut(Arc<dyn ArchiveReadAt>, u64) -> Result<ParsedSeekableReadAtVolume, FormatError>,
    ) -> Result<Self, SeekableOpenError> {
        validate_reader_options(options)?;
        let SeekableVolumeInputs { readers, discovered } = inputs;
        if readers.is_empty() {
            return Err(FormatError::InvalidArchive("no volumes supplied").into());
        }
        if bootstrap_sidecar.is_some() && readers.len() > 1 {
            return Err(FormatError::ReaderUnsupported("multi-volume inputs with bootstrap sidecar are not supported").into());
        }

        let mut observed_archive_bytes = bootstrap_sidecar.map_or(0, |sidecar| sidecar.len() as u64);
        let mut first: Option<ParsedSeekableReadAtVolume> = None;
        let mut manifest_authority: Option<(ManifestFooter, VolumeHeader, VolumeTrailer)> = None;
        let mut root_auth_authority: Option<RootAuthFooterV1> = None;
        let mut root_auth_authority_bytes: Option<Vec<u8>> = None;
        let mut saw_root_auth_absent = false;
        let mut first_manifest_footer_error: Option<FormatError> = None;
        let mut lazy_volume_slots: Vec<Option<SeekableVolumeSource>> = Vec::new();
        let mut rejected_primary: Option<(VolumeHeader, FormatError)> = None;
        let mut sibling_key_failure = None;

        for (input_index, reader) in readers.into_iter().enumerate() {
            let reader = Arc::new(reader) as Arc<dyn ArchiveReadAt>;
            let input = reader.len().and_then(|len| {
                let parsed = parse(reader.clone(), len)?;
                let discovery_identity = rejected_primary
                    .as_ref()
                    .map(|(header, _)| header)
                    .or_else(|| first.as_ref().map(|volume: &ParsedSeekableReadAtVolume| &volume.volume_header));
                if discovered {
                    if let Some(identity) = discovery_identity {
                        validate_volume_set_identity(identity, &parsed.volume_header)?;
                    }
                }
                Ok((len, parsed))
            });
            let (len, mut parsed) = match input {
                Ok(input) => input,
                Err(cause) if discovered || mode == SeekableVolumeMode::Salvage => {
                    report.rejected.push(RejectedVolume { input_index, cause });
                    if discovered && input_index == 0 {
                        // A header hint can constrain discovery without
                        // authorizing the primary as part of the volume set.
                        let header = discovery_header_hint(reader.as_ref()).ok_or(FormatError::UnidentifiedDiscoveryPrimary)?;
                        rejected_primary = Some((header, cause));
                    } else if sibling_key_failure.is_none()
                        && matches!(
                            crate::recovery::classify_recovery_error(&cause),
                            crate::recovery::RecoveryErrorKind::PasswordRequired
                                | crate::recovery::RecoveryErrorKind::RecipientKeyRequired
                                | crate::recovery::RecoveryErrorKind::HeaderAuthentication
                                | crate::recovery::RecoveryErrorKind::KeySourceMismatch
                        )
                        && rejected_primary.as_ref().is_some_and(|(primary, _)| {
                            discovery_header_hint(reader.as_ref()).is_some_and(|header| validate_volume_set_identity(primary, &header).is_ok())
                        })
                    {
                        // A matching sibling can identify a credential failure
                        // even when the selected volume could not read its crypto header.
                        sibling_key_failure = Some(cause);
                    }
                    continue;
                }
                Err(cause) => return Err(cause.into()),
            };
            if mode == SeekableVolumeMode::Salvage
                && !crate::recovery::salvage_eligibility(parsed.crypto_header.aead_algo, parsed.crypto_header.kdf_algo, crate::recovery::SalvageKeySupport::All)
                    .can_attempt()
            {
                return Err(FormatError::ReaderUnsupported("salvage requires an encrypted archive").into());
            }
            if bootstrap_sidecar.is_some() {
                validate_bootstrap_single_volume_input(&parsed.volume_header, &parsed.crypto_header)?;
            }
            let volume_index = parsed.volume_header.volume_index as usize;
            if let Some(existing) = lazy_volume_slots.get(volume_index).and_then(Option::as_ref) {
                if discovered && is_exact_volume_copy(existing.reader.as_ref(), parsed.reader.as_ref(), len) {
                    report.rejected.push(RejectedVolume { input_index, cause: FormatError::InvalidArchive("duplicate copy of an authenticated volume") });
                    continue;
                }
                return Err(FormatError::InvalidArchive("duplicate authenticated volume index").into());
            }
            observed_archive_bytes = observed_archive_size([observed_archive_bytes, len])?;

            if let Some(first) = &first {
                validate_volume_set_member_metadata(
                    &first.volume_header,
                    &first.crypto_header,
                    &first.crypto_header_bytes,
                    &parsed.volume_header,
                    &parsed.crypto_header,
                    &parsed.crypto_header_bytes,
                )?;
                validate_key_wrap_table_bytes_match(&first.key_wrap_table_bytes, &parsed.key_wrap_table_bytes)?;
            } else {
                lazy_volume_slots.resize_with(parsed.crypto_header.stripe_width as usize, || None);
            }

            if let Some(footer) = &parsed.manifest_footer {
                if let Some((authority, _, _)) = &manifest_authority {
                    if !manifest_bootstrap_fields_match(authority, footer) {
                        return Err(FormatError::InvalidArchive("ManifestFooter bootstrap fields differ").into());
                    }
                } else {
                    manifest_authority = Some((footer.clone(), parsed.volume_header.clone(), parsed.volume_trailer.clone()));
                }
            } else if first_manifest_footer_error.is_none() {
                first_manifest_footer_error = parsed.manifest_footer_error.take();
            }

            match (&parsed.root_auth_footer, &parsed.root_auth_footer_bytes) {
                (Some(footer), Some(bytes)) => {
                    if saw_root_auth_absent {
                        return Err(FormatError::InvalidArchive("root-auth footer presence differs across volumes").into());
                    }
                    if let Some(authority_bytes) = &root_auth_authority_bytes {
                        if authority_bytes != bytes {
                            return Err(FormatError::InvalidArchive("RootAuthFooter copies differ").into());
                        }
                    } else {
                        root_auth_authority = Some(footer.clone());
                        root_auth_authority_bytes = Some(bytes.clone());
                    }
                }
                (None, None) => {
                    if root_auth_authority_bytes.is_some() {
                        return Err(FormatError::InvalidArchive("root-auth footer presence differs across volumes").into());
                    }
                    saw_root_auth_absent = true;
                }
                _ => {
                    return Err(FormatError::InvalidArchive("root-auth footer terminal state is inconsistent").into());
                }
            }

            let record_len = block_record_len(parsed.crypto_header.block_size as usize)?;
            let source = SeekableVolumeSource {
                reader: parsed.reader.clone(),
                volume_index: parsed.volume_header.volume_index,
                block_records_start: parsed.block_records_start,
                block_count: parsed.volume_trailer.block_count,
                record_len,
                block_size: parsed.crypto_header.block_size as usize,
                critical_metadata_image: parsed.critical_metadata_image.clone(),
            };
            let slot = lazy_volume_slots.get_mut(volume_index).ok_or(FormatError::InvalidArchive("authenticated volume index is out of range"))?;
            *slot = Some(source);
            report.accepted.push(OpenedVolume { input_index, volume_index: parsed.volume_header.volume_index });

            if first.is_none() {
                first = Some(parsed);
            }
        }

        let first = first.ok_or_else(|| {
            sibling_key_failure
                .or_else(|| rejected_primary.map(|(_, cause)| cause))
                .or_else(|| report.open_failure())
                .unwrap_or(FormatError::InvalidArchive("no volumes supplied"))
        })?;
        report.volume_loss_tolerance = first.crypto_header.volume_loss_tolerance;
        report.missing_volume_indexes = lazy_volume_slots.iter().enumerate().filter_map(|(index, source)| source.is_none().then_some(index as u32)).collect();
        let (manifest_footer, authority_volume_header, authority_volume_trailer) =
            manifest_authority.ok_or(first_manifest_footer_error.unwrap_or(FormatError::InvalidArchive("no verified ManifestFooter found")))?;
        if mode != SeekableVolumeMode::Salvage && report.exceeds_tolerance() {
            return Err(FormatError::InvalidArchive("missing volume count exceeds volume_loss_tolerance").into());
        }
        let observed_volume_count = report.accepted.len() as u32;

        let mut blocks = BTreeMap::new();
        let sidecar = if let Some(bytes) = bootstrap_sidecar {
            let sidecar = parse_bootstrap_sidecar(bytes, &first.volume_header, &first.crypto_header, &first.subkeys)?;
            sidecar.require_sections_for(BootstrapSidecarUse::SeekableAssist, &first.crypto_header)?;
            if let Some(sidecar_manifest) = &sidecar.manifest_footer {
                if !manifest_bootstrap_fields_match(&manifest_footer, sidecar_manifest) {
                    return Err(FormatError::InvalidArchive("bootstrap sidecar conflicts with terminal ManifestFooter").into());
                }
            }
            Some((bytes, sidecar))
        } else {
            None
        };

        if let Some((sidecar_bytes, sidecar)) = &sidecar {
            if let Some((offset, length)) = sidecar.index_root_records_section {
                let index_root_records = parse_sidecar_block_records(
                    sidecar_bytes,
                    first.crypto_header.block_size as usize,
                    SidecarBlockRecordsSection {
                        offset,
                        length,
                        extent: index_root_extent_from_manifest(&manifest_footer),
                        data_kind: BlockKind::IndexRootData,
                        parity_kind: BlockKind::IndexRootParity,
                        structure: "IndexRoot",
                    },
                )?;
                insert_sidecar_records(&mut blocks, index_root_records)?;
            }
        }

        let lazy_source = Arc::new(SeekableBlockSource { stripe_width: first.crypto_header.stripe_width, volumes: lazy_volume_slots });
        let block_provider = OpenedBlockProvider { memory_blocks: &blocks, lazy_blocks: Some(lazy_source.as_ref()) };
        let limits = metadata_limits(&first.crypto_header);
        let index_root = load_metadata_object_from_parts(
            &block_provider,
            ObjectLoadContext::index_root(&first.volume_header, &first.crypto_header, &first.subkeys, index_root_extent_from_manifest(&manifest_footer)),
            manifest_footer.index_root_decompressed_size,
        )
        .and_then(|plaintext| IndexRoot::parse(&plaintext, first.crypto_header.has_dictionary != 0, limits))
        .map_err(|cause| SeekableOpenError { stage: SeekableOpenStage::IndexRoot, cause })?;
        if first.crypto_header.has_dictionary != 0 {
            if let Some((sidecar_bytes, sidecar)) = &sidecar {
                if let Some((offset, length)) = sidecar.dictionary_records_section {
                    let dictionary_records = parse_sidecar_block_records(
                        sidecar_bytes,
                        first.crypto_header.block_size as usize,
                        SidecarBlockRecordsSection {
                            offset,
                            length,
                            extent: dictionary_extent_from_index_root(&index_root)?,
                            data_kind: BlockKind::DictionaryData,
                            parity_kind: BlockKind::DictionaryParity,
                            structure: "Dictionary",
                        },
                    )?;
                    insert_sidecar_records(&mut blocks, dictionary_records)?;
                }
            }
        }
        let block_provider = OpenedBlockProvider { memory_blocks: &blocks, lazy_blocks: Some(lazy_source.as_ref()) };
        let payload_dictionary = load_archive_dictionary(&block_provider, &first.subkeys, &first.volume_header, &first.crypto_header, &index_root)
            .map_err(|cause| SeekableOpenError { stage: SeekableOpenStage::Dictionary, cause })?;

        Ok(Self {
            options,
            observed_archive_bytes,
            observed_volume_count,
            subkeys: first.subkeys,
            blocks,
            lazy_blocks: Some(lazy_source),
            crypto_header_bytes: first.crypto_header_bytes,
            volume_header: authority_volume_header,
            crypto_header: first.crypto_header,
            manifest_footer,
            volume_trailer: Some(authority_volume_trailer),
            root_auth_footer: root_auth_authority,
            index_root,
            payload_dictionary,
        })
    }

    pub fn open_with_bootstrap_sidecar_options(
        bytes: &[u8],
        bootstrap_sidecar: &[u8],
        master_key: &MasterKey,
        options: ReaderOptions,
    ) -> Result<Self, FormatError> {
        Self::open_with_bootstrap_sidecar_options_for_mode(bytes, bootstrap_sidecar, master_key, options, BootstrapSidecarUse::SeekableAssist)
    }

    fn open_with_bootstrap_sidecar_options_for_mode(
        bytes: &[u8],
        bootstrap_sidecar: &[u8],
        master_key: &MasterKey,
        options: ReaderOptions,
        sidecar_use: BootstrapSidecarUse,
    ) -> Result<Self, FormatError> {
        let observed_archive_bytes = observed_archive_size([bytes.len() as u64, bootstrap_sidecar.len() as u64])?;
        if bytes.len() < VOLUME_HEADER_LEN {
            return Err(FormatError::InvalidLength { structure: "archive", expected: VOLUME_HEADER_LEN, actual: bytes.len() });
        }

        let volume_header = VolumeHeader::parse(slice(bytes, 0, VOLUME_HEADER_LEN, "archive")?)?;
        parse_volume_format_dispatch(&volume_header)?;
        let crypto_start = volume_header.crypto_header_offset as usize;
        let crypto_len = volume_header.crypto_header_length as usize;
        let crypto_bytes = slice(bytes, crypto_start, crypto_len, "CryptoHeader")?;
        let parsed_crypto = CryptoHeader::parse(crypto_bytes, volume_header.crypto_header_length)?;
        let subkeys = authenticate_crypto_header(&volume_header, &parsed_crypto, master_key)?;
        validate_seekable_crypto_extensions(&parsed_crypto)?;
        validate_bootstrap_single_volume_input(&volume_header, &parsed_crypto.fixed)?;
        validate_crypto_class_parity_exactness(&parsed_crypto.fixed)?;

        let sidecar = parse_bootstrap_sidecar(bootstrap_sidecar, &volume_header, &parsed_crypto.fixed, &subkeys)?;
        sidecar.require_sections_for(sidecar_use, &parsed_crypto.fixed)?;
        let block_records_start = startup_block_records_start(&volume_header, &parsed_crypto.kdf_params, |start, length| {
            let start = to_usize(start, "KeyWrapTableV1")?;
            Ok(slice(bytes, start, length, "KeyWrapTableV1")?.to_vec())
        })?;

        let (mut blocks, terminal_offset, observed_block_count) =
            parse_stream_block_prefix(bytes, to_usize(block_records_start, "BlockRecord")?, parsed_crypto.fixed.block_size as usize, &volume_header)?;
        let terminal_material = match sidecar_use {
            BootstrapSidecarUse::SeekableAssist => Some(parse_terminal_material(
                bytes,
                terminal_offset,
                observed_block_count,
                KeyHoldingTerminalContext {
                    subkeys: &subkeys,
                    volume_header: &volume_header,
                    crypto_header: &parsed_crypto.fixed,
                    crypto_header_bytes: crypto_bytes,
                },
                options,
            )?),
            BootstrapSidecarUse::NonSeekableRandomAccess => parse_terminal_material(
                bytes,
                terminal_offset,
                observed_block_count,
                KeyHoldingTerminalContext {
                    subkeys: &subkeys,
                    volume_header: &volume_header,
                    crypto_header: &parsed_crypto.fixed,
                    crypto_header_bytes: crypto_bytes,
                },
                options,
            )
            .ok(),
        };
        let terminal_manifest = terminal_material.as_ref().map(|(manifest, _, _)| manifest);
        let manifest_authority = match sidecar_use {
            BootstrapSidecarUse::SeekableAssist => {
                let terminal_manifest = terminal_manifest.ok_or(FormatError::InvalidArchive("terminal ManifestFooter/VolumeTrailer is required"))?;
                if let Some(sidecar_manifest) = &sidecar.manifest_footer {
                    if !manifest_bootstrap_fields_match(terminal_manifest, sidecar_manifest) {
                        return Err(FormatError::InvalidArchive("bootstrap sidecar conflicts with terminal ManifestFooter"));
                    }
                }
                terminal_manifest.clone()
            }
            BootstrapSidecarUse::NonSeekableRandomAccess => {
                let sidecar_manifest = sidecar
                    .manifest_footer
                    .as_ref()
                    .ok_or(FormatError::ReaderUnsupported("non-seekable bootstrap sidecar requires ManifestFooter and IndexRoot sections"))?;
                if let Some(terminal_manifest) = terminal_manifest {
                    if !manifest_bootstrap_fields_match(terminal_manifest, sidecar_manifest) {
                        return Err(FormatError::InvalidArchive("bootstrap sidecar conflicts with terminal ManifestFooter"));
                    }
                }
                sidecar_manifest.clone()
            }
        };
        manifest_authority.validate_index_root_extent(parsed_crypto.fixed.block_size)?;

        if let Some((offset, length)) = sidecar.index_root_records_section {
            let index_root_records = parse_sidecar_block_records(
                bootstrap_sidecar,
                parsed_crypto.fixed.block_size as usize,
                SidecarBlockRecordsSection {
                    offset,
                    length,
                    extent: index_root_extent_from_manifest(&manifest_authority),
                    data_kind: BlockKind::IndexRootData,
                    parity_kind: BlockKind::IndexRootParity,
                    structure: "IndexRoot",
                },
            )?;
            insert_sidecar_records(&mut blocks, index_root_records)?;
        }

        let limits = metadata_limits(&parsed_crypto.fixed);
        let index_root_plaintext = load_metadata_object_from_parts(
            &blocks,
            ObjectLoadContext::index_root(&volume_header, &parsed_crypto.fixed, &subkeys, index_root_extent_from_manifest(&manifest_authority)),
            manifest_authority.index_root_decompressed_size,
        )?;
        let index_root = IndexRoot::parse(&index_root_plaintext, parsed_crypto.fixed.has_dictionary != 0, limits)?;
        if parsed_crypto.fixed.has_dictionary != 0 {
            if let Some((offset, length)) = sidecar.dictionary_records_section {
                let dictionary_records = parse_sidecar_block_records(
                    bootstrap_sidecar,
                    parsed_crypto.fixed.block_size as usize,
                    SidecarBlockRecordsSection {
                        offset,
                        length,
                        extent: dictionary_extent_from_index_root(&index_root)?,
                        data_kind: BlockKind::DictionaryData,
                        parity_kind: BlockKind::DictionaryParity,
                        structure: "dictionary",
                    },
                )?;
                insert_sidecar_records(&mut blocks, dictionary_records)?;
            }
        }
        let payload_dictionary = load_archive_dictionary(&blocks, &subkeys, &volume_header, &parsed_crypto.fixed, &index_root)?;

        Ok(Self {
            options,
            observed_archive_bytes,
            observed_volume_count: 1,
            subkeys,
            blocks,
            lazy_blocks: None,
            crypto_header_bytes: crypto_bytes.to_vec(),
            volume_header,
            crypto_header: parsed_crypto.fixed,
            manifest_footer: manifest_authority,
            volume_trailer: terminal_material.as_ref().map(|(_, trailer, _)| trailer.clone()),
            root_auth_footer: terminal_material.and_then(|(_, _, root_auth)| root_auth),
            index_root,
            payload_dictionary,
        })
    }

    /// Return path and payload-size entries from encrypted index metadata only.
    ///
    /// Unlike [`Self::list_files`], this does not decode tar member groups, so
    /// it does not read or decrypt payload envelopes after the index shards are
    /// available.
    pub fn list_index_entries(&self) -> Result<Vec<ArchiveIndexEntry>, FormatError> {
        let shards = self.load_all_index_shards()?;
        final_index_entry_winners(&shards)?
            .into_iter()
            .map(|(path, winner)| archive_index_entry_from_loaded_file_with_path(path, &shards[winner.shard_index], winner.file_index))
            .collect()
    }

    pub fn list_directory_contents(&self, path: &str) -> Result<Vec<ArchiveIndexEntry>, FormatError> {
        let normalized = crate::metadata::normalize_lookup_directory_path(path, self.crypto_header.max_path_length)?;
        let target_hash = crate::metadata::hash_prefix(&normalized);

        let mut locating_hint_shard = None;
        for shard_entry in &self.index_root.directory_hint_shards {
            if target_hash >= shard_entry.first_dir_hash && target_hash <= shard_entry.last_dir_hash {
                locating_hint_shard = Some(shard_entry);
                break;
            }
        }

        let mut shard_rows = Vec::new();
        if let Some(hint_shard) = locating_hint_shard {
            let table = self.load_directory_hint_table(hint_shard)?;
            if let Some(entry_index) = table.lookup_directory_index(&normalized) {
                if let Some(rows) = table.shard_rows_for_entry(entry_index) {
                    shard_rows.extend_from_slice(rows);
                }
            } else {
                return Ok(Vec::new());
            }
        } else if self.index_root.directory_hint_shards.is_empty() {
            shard_rows = (0..self.index_root.shards.len() as u32).collect();
        } else {
            return Ok(Vec::new());
        }

        let loaded_shards = parallel_map_ref(&shard_rows, self.options.jobs, |&row_index| match self.index_root.shards.get(row_index as usize) {
            Some(shard_entry) => self.load_index_shard(shard_entry).map(Some),
            None => Ok(None),
        })?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

        let winners = final_index_entry_winners(&loaded_shards)?;

        let mut results = Vec::new();
        let mut child_indices: HashMap<String, usize> = HashMap::new();

        let prefix_len = if normalized.is_empty() { 0 } else { normalized.len() + 1 };

        for (entry_path, winner) in winners {
            if crate::metadata::is_directory_ancestor(&normalized, entry_path.as_bytes()) {
                let suffix = &entry_path.as_bytes()[prefix_len..];

                let (child_path, is_implicit_dir) = if let Some(slash_idx) = suffix.iter().position(|&c| c == b'/') {
                    let mut child = if normalized.is_empty() {
                        Vec::new()
                    } else {
                        let mut p = normalized.clone();
                        p.push(b'/');
                        p
                    };
                    child.extend_from_slice(&suffix[..slash_idx]);
                    (String::from_utf8_lossy(&child).into_owned(), true)
                } else {
                    (entry_path.clone(), false)
                };

                match child_indices.entry(child_path.clone()) {
                    std::collections::hash_map::Entry::Vacant(vacant) => {
                        let idx = results.len();
                        vacant.insert(idx);
                        if is_implicit_dir {
                            let name = child_path.split('/').next_back().unwrap_or("").to_string();
                            results.push(ArchiveIndexEntry {
                                path: child_path,
                                name,
                                file_data_size: 0,
                                flags: 0,
                                path_hash: [0; 8],
                                tar_member_group_size: 0,
                                first_frame_index: 0,
                                frame_count: 0,
                                offset_in_first_frame_plaintext: 0,
                                layout: ArchiveIndexEntryLayout {
                                    compressed_size: 0,
                                    decompressed_frame_size: 0,
                                    envelope_count: 0,
                                    first_envelope_index: None,
                                    last_envelope_index: None,
                                    first_payload_block_index: None,
                                    payload_data_block_count: 0,
                                    payload_parity_block_count: 0,
                                    payload_encrypted_size: 0,
                                },
                                kind: crate::tar_model::TarEntryKind::Directory,
                                mtime: crate::entry_metadata::ArchiveTimestamp { seconds: 0, nanoseconds: 0 },
                                created: None,
                                accessed: None,
                                mode: 0o755,
                                attributes: None,
                                uid: None,
                                gid: None,
                                uname: None,
                                gname: None,
                                link_target: None,
                            });
                        } else {
                            let entry = archive_index_entry_from_loaded_file_with_path(entry_path, &loaded_shards[winner.shard_index], winner.file_index)?;
                            results.push(entry);
                        }
                    }
                    std::collections::hash_map::Entry::Occupied(occupied) => {
                        if !is_implicit_dir {
                            let idx = *occupied.get();
                            let entry = archive_index_entry_from_loaded_file_with_path(entry_path, &loaded_shards[winner.shard_index], winner.file_index)?;
                            results[idx] = entry;
                        }
                    }
                }
            }
        }

        Ok(results)
    }

    /// Look up one archive path using encrypted index metadata only.
    pub fn lookup_index_entry(&self, path: &str) -> Result<Option<ArchiveIndexEntry>, FormatError> {
        let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
        self.locate_index_file(&normalized)?.map(|located| archive_index_entry_from_loaded_file(&located.shard, located.file_index)).transpose()
    }

    /// Resolve many paths, loading each index shard at most once.
    ///
    /// `lookup_index_entry` reloads (fetches, decrypts, decompresses and parses)
    /// every candidate shard per call, so resolving N paths that way costs N shard
    /// loads. This loads the union of the candidate shards instead: one load per
    /// distinct shard the request actually reaches, which is never more than the
    /// whole shard set and is a single shard for the common one-path request.
    /// Per-path resolution matches `lookup_index_entry` exactly, including its
    /// rule that the highest `tar_member_group_start` wins a duplicated path.
    pub fn lookup_index_entries(&self, paths: &[String]) -> Result<Vec<(String, Option<ArchiveIndexEntry>)>, FormatError> {
        let limits = self.metadata_limits();
        let mut candidates_per_path = Vec::with_capacity(paths.len());
        let mut needed_rows = BTreeSet::new();
        for path in paths {
            let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
            let candidates = self.index_root.candidate_shards_for_path(&normalized, limits)?;
            needed_rows.extend(candidates.iter().copied());
            candidates_per_path.push((normalized, candidates));
        }

        let needed_rows = needed_rows.into_iter().collect::<Vec<_>>();
        let loaded = parallel_map_ref(&needed_rows, self.options.jobs, |row| {
            let locating = self.index_root.shards.get(*row).ok_or(FormatError::InvalidArchive("candidate shard row is out of bounds"))?;
            self.load_index_shard(locating)
        })?;
        let shards_by_row = needed_rows.into_iter().zip(loaded).collect::<BTreeMap<usize, IndexShard>>();

        let mut out = Vec::with_capacity(paths.len());
        for (path, (normalized, candidates)) in paths.iter().zip(candidates_per_path) {
            let mut winner: Option<(&IndexShard, usize, u64)> = None;
            for row_index in candidates {
                let shard = shards_by_row.get(&row_index).ok_or(FormatError::InvalidArchive("candidate shard row is out of bounds"))?;
                let Some(file_index) = shard.lookup_file_index(&normalized) else {
                    continue;
                };
                let start = shard.tar_member_group_start(file_index).ok_or(FormatError::InvalidArchive("FileEntry tar member start is missing"))?;
                if winner.map(|(_, _, existing)| start > existing).unwrap_or(true) {
                    winner = Some((shard, file_index, start));
                }
            }
            let entry = winner.map(|(shard, file_index, _)| archive_index_entry_from_loaded_file(shard, file_index)).transpose()?;
            out.push((path.clone(), entry));
        }
        Ok(out)
    }

    pub fn list_files(&self) -> Result<Vec<ArchiveEntry>, FormatError> {
        let shards = self.load_all_index_shards()?;
        let mut scratch = PayloadReadScratch::new(self)?;
        final_index_entry_winners(&shards)?
            .into_iter()
            .map(|(path, winner)| {
                let shard = &shards[winner.shard_index];
                let member = self.decode_loaded_owned_tar_member_with_scratch(shard, winner.file_index, false, &mut scratch)?;
                let v45 = member.v45_metadata.as_ref().ok_or(FormatError::InvalidArchive("revision-45 member metadata is missing"))?;
                let mtime = v45.portable_mirror.mtime;
                Ok(ArchiveEntry {
                    path,
                    file_data_size: winner.file_data_size,
                    kind: member.kind,
                    mode: member.mode,
                    mtime: ArchiveTimestamp::new(mtime.0, mtime.1),
                    diagnostics: member.diagnostics,
                    link_target: member.link_target.as_ref().map(|target| String::from_utf8_lossy(target).into_owned()),
                    created: pax_timestamp(&v45.primary_records, "LIBARCHIVE.creationtime"),
                    accessed: pax_timestamp(&v45.primary_records, "atime"),
                    attributes: exposed_file_attributes(&v45.primary_records, v45.portable_mirror.attributes),
                    uid: v45.portable_mirror.uid,
                    gid: v45.portable_mirror.gid,
                    uname: v45.portable_mirror.uname.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
                    gname: v45.portable_mirror.gname.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
                })
            })
            .collect()
    }

    /// Validate metadata restoration for the final archive entries without
    /// creating destination paths.
    pub fn plan_metadata_restore(&self, options: SafeExtractionOptions) -> Result<Vec<(String, Vec<MetadataDiagnostic>)>, FormatError> {
        let shards = self.load_all_index_shards()?;
        let mut scratch = PayloadReadScratch::new(self)?;
        let mut planned = Vec::new();
        for (path, winner) in final_index_entry_winners(&shards)? {
            let member = self.decode_loaded_owned_tar_member_with_scratch(&shards[winner.shard_index], winner.file_index, false, &mut scratch)?;
            planned.push((path, member));
        }
        let members: Vec<_> = planned.iter().map(|(_, member)| member).collect();
        validate_owned_restore_plan(&members, options, cfg!(windows))?;
        planned.into_iter().map(|(path, member)| Ok((path, plan_owned_member_restore(&member, options)?))).collect()
    }

    /// Return only the regular-file payload bytes for `path`.
    ///
    /// This is a payload-only convenience for callers that do not need tar
    /// metadata fidelity diagnostics. Use [`Self::extract_file_with_diagnostics`]
    /// or [`Self::extract_member`] when revision-45 metadata fidelity
    /// diagnostics must be reported to users.
    pub fn extract_file(&self, path: &str) -> Result<Option<Vec<u8>>, FormatError> {
        self.extract_member(path)?
            .map(|member| {
                if member.kind != TarEntryKind::Regular || member.reparse_placeholder {
                    return Err(FormatError::ReaderUnsupported("extract_file returns only regular file payloads"));
                }
                Ok(member.data)
            })
            .transpose()
    }

    /// Return regular-file payload bytes together with parsed tar metadata
    /// diagnostics for `path`.
    pub fn extract_file_with_diagnostics(&self, path: &str) -> Result<Option<ExtractedRegularFile>, FormatError> {
        self.extract_member(path)?
            .map(|member| {
                if member.kind != TarEntryKind::Regular || member.reparse_placeholder {
                    return Err(FormatError::ReaderUnsupported("extract_file_with_diagnostics returns only regular file payloads"));
                }
                Ok((member.data, member.diagnostics))
            })
            .transpose()
    }

    /// Stream regular-file payload bytes for `path` into `writer`.
    ///
    /// This keeps extraction memory bounded by the selected payload envelope,
    /// one decompressed frame, and small tar metadata buffers. It returns the
    /// same metadata diagnostics as [`Self::extract_file_with_diagnostics`].
    pub fn extract_file_to_writer<W: Write>(&self, path: &str, writer: &mut W) -> Result<Option<Vec<MetadataDiagnostic>>, ExtractError> {
        let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
        self.locate_index_file(&normalized)?.map(|located| self.stream_loaded_file_to_writer(&located.shard, located.file_index, writer)).transpose()
    }

    /// Stream regular-file payload bytes for `path` into `writer` while
    /// reporting extracted logical payload bytes.
    pub fn extract_file_to_writer_with_progress<W: Write>(
        &self,
        path: &str,
        writer: &mut W,
        progress: &mut dyn ArchiveExtractProgressSink,
    ) -> Result<Option<Vec<MetadataDiagnostic>>, ExtractError> {
        let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
        self.locate_index_file(&normalized)?
            .map(|located| self.stream_loaded_file_to_writer_with_progress(&located.shard, located.file_index, writer, progress))
            .transpose()
    }

    /// Apply the selected restore policy's regular-file metadata to an already
    /// materialized output file without rewriting its payload.
    pub fn restore_file_metadata_to_open_file(
        &self,
        path: &str,
        file: &File,
        options: SafeExtractionOptions,
    ) -> Result<Option<Vec<MetadataDiagnostic>>, FormatError> {
        let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
        let normalized_path = std::str::from_utf8(&normalized).map_err(|_| FormatError::UnsafeArchivePath)?.to_owned();
        let shards = self.load_all_index_shards()?;
        let winners = final_index_entry_winners(&shards)?;
        let Some(requested) = winners.get(&normalized_path).copied() else {
            return Ok(None);
        };
        let member = self.decode_loaded_owned_tar_member(&shards[requested.shard_index], requested.file_index, false)?;
        restore_regular_file_metadata_to_open_file(file, &member, options).map(Some)
    }

    pub fn extract_member(&self, path: &str) -> Result<Option<ExtractedArchiveMember>, FormatError> {
        let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
        self.locate_index_file(&normalized)?.map(|located| self.extract_loaded_member(&located.shard, located.file_index)).transpose()
    }

    pub fn extract_file_to(&self, path: &str, root: &std::path::Path, options: SafeExtractionOptions) -> Result<Option<Vec<MetadataDiagnostic>>, FormatError> {
        let shards = self.load_all_index_shards()?;
        let selection = self.select_index_entries(&shards, [path], IndexedRestoreMode::Ordinary)?;
        if !selection.missing_paths.is_empty() {
            return Ok(None);
        }
        let normalized_path = selection.requested.into_iter().next().expect("requested one path");
        let result = self.extract_winning_index_entries_to(&shards, selection.entries, root, options, 1, IndexedRestoreMode::Ordinary)?;
        if let Some(error) = result.report.first_entry_error() {
            return Err(error);
        }
        result
            .report
            .restored
            .into_iter()
            .chain(result.policy_skips)
            .find_map(|(entry_path, diagnostics)| (entry_path == normalized_path).then_some(diagnostics))
            .map(Some)
            .ok_or(FormatError::InvalidArchive("selected restore result is missing"))
    }

    pub fn extract_indexed_files_to(
        &self,
        root: &std::path::Path,
        options: SafeExtractionOptions,
        jobs: usize,
    ) -> Result<Vec<(String, Vec<MetadataDiagnostic>)>, FormatError> {
        let report = self.extract_indexed_files_report_to(root, options, jobs)?;
        if let Some(error) = report.first_entry_error() {
            return Err(error);
        }
        Ok(report.restored)
    }

    pub fn extract_indexed_files_report_to(
        &self,
        root: &std::path::Path,
        options: SafeExtractionOptions,
        jobs: usize,
    ) -> Result<ExtractedFilesReport, FormatError> {
        if jobs == 0 {
            return Err(FormatError::ReaderUnsupported("jobs must be at least 1"));
        }
        let shards = self.load_all_index_shards()?;
        self.extract_indexed_files_with_shards(&shards, root, options, jobs, IndexedRestoreMode::Ordinary)
    }

    fn extract_indexed_files_with_shards(
        &self,
        shards: &[IndexShard],
        root: &Path,
        options: SafeExtractionOptions,
        jobs: usize,
        mode: IndexedRestoreMode,
    ) -> Result<ExtractedFilesReport, FormatError> {
        let mut entries = final_index_entry_winners(shards)?.into_iter().collect::<Vec<_>>();
        entries.sort_by_key(|(_, entry)| entry.start);
        self.extract_winning_index_entries_to(shards, entries, root, options, jobs, mode).map(|result| result.report)
    }

    /// Restore a selected final-view path set after preflighting it as one graph.
    ///
    /// Canonical hardlink targets are included as restore dependencies. No
    /// selected destination is written until every selected member and added
    /// dependency passes metadata-policy and path-graph validation.
    pub fn extract_selected_files_to(
        &self,
        paths: &[String],
        root: &std::path::Path,
        options: SafeExtractionOptions,
        jobs: usize,
    ) -> Result<Vec<(String, Vec<MetadataDiagnostic>)>, FormatError> {
        let report = self.extract_selected_files_report_to(paths, root, options, jobs)?;
        if let Some(error) = report.first_entry_error() {
            return Err(error);
        }
        Ok(report.restored)
    }

    pub fn extract_selected_files_report_to(
        &self,
        paths: &[String],
        root: &std::path::Path,
        options: SafeExtractionOptions,
        jobs: usize,
    ) -> Result<ExtractedFilesReport, FormatError> {
        if jobs == 0 {
            return Err(FormatError::ReaderUnsupported("jobs must be at least 1"));
        }

        self.prepare_selected_file_extraction(paths)?.extract_to(root, options, jobs)
    }

    /// Resolve requested filesystem paths once for validation and extraction.
    pub fn prepare_selected_file_extraction(&self, paths: &[String]) -> Result<SelectedFileExtraction<'_>, FormatError> {
        self.prepare_selected_file_extraction_with_shards(paths, self.load_all_index_shards()?, IndexedRestoreMode::Ordinary)
    }

    fn prepare_selected_file_extraction_with_shards(
        &self,
        paths: &[String],
        shards: Vec<IndexShard>,
        mode: IndexedRestoreMode,
    ) -> Result<SelectedFileExtraction<'_>, FormatError> {
        let selection = self.select_index_entries(&shards, paths.iter().map(String::as_str), mode)?;
        Ok(SelectedFileExtraction { archive: self, shards, selection, mode })
    }

    fn select_index_entries<'a>(
        &self,
        shards: &[IndexShard],
        paths: impl IntoIterator<Item = &'a str>,
        mode: IndexedRestoreMode,
    ) -> Result<IndexedFileSelection, FormatError> {
        let winners = final_index_entry_winners(shards)?;
        let mut selected = BTreeMap::new();
        let mut missing_paths = Vec::new();
        for path in paths {
            let normalized = normalize_lookup_file_path(path, self.crypto_header.max_path_length)?;
            let normalized = String::from_utf8(normalized).map_err(|_| FormatError::UnsafeArchivePath)?;
            let Some(&entry) = winners.get(&normalized) else {
                missing_paths.push(path.to_owned());
                continue;
            };
            selected.insert(normalized, entry);
        }
        if mode == IndexedRestoreMode::Ordinary && !missing_paths.is_empty() {
            return Ok(IndexedFileSelection { requested: BTreeSet::new(), entries: Vec::new(), missing_paths, entry_outcomes: Vec::new() });
        }

        let mut entry_outcomes = missing_paths
            .iter()
            .map(|path| {
                ArchiveEntryOutcome::from_error(
                    path.clone(),
                    ArchiveEntryStage::SelectEntry,
                    ArchiveEntryDisposition::FailedEntry,
                    FormatError::ArchivePathNotFound,
                )
            })
            .collect::<Vec<_>>();
        let requested = selected.keys().cloned().collect::<BTreeSet<_>>();
        // Index metadata provides the canonical target without decoding payloads.
        let mut dependencies = BTreeMap::new();
        let mut entries = Vec::with_capacity(selected.len());
        for (path, entry) in selected {
            let index_entry = archive_index_entry_from_loaded_file(&shards[entry.shard_index], entry.file_index)?;
            if index_entry.kind == TarEntryKind::Hardlink {
                let target = index_entry.link_target.ok_or(FormatError::InvalidArchive("hardlink target is missing"))?;
                let Some(&target_entry) = winners.get(&target) else {
                    let error = FormatError::InvalidArchive("hardlink target is absent from the final index");
                    if mode == IndexedRestoreMode::Ordinary {
                        return Err(error);
                    }
                    entry_outcomes.push(ArchiveEntryOutcome::from_error(path, ArchiveEntryStage::SelectEntry, ArchiveEntryDisposition::FailedEntry, error));
                    continue;
                };
                if !requested.contains(&target) {
                    dependencies.insert(target, target_entry);
                }
            }
            entries.push((path, entry));
        }

        entries.extend(dependencies);
        entries.sort_by_key(|(_, entry)| entry.start);
        Ok(IndexedFileSelection { requested, entries, missing_paths, entry_outcomes })
    }

    pub fn verify(&self) -> Result<(), FormatError> {
        self.verify_content().map(|_| ())
    }

    pub fn verify_content(&self) -> Result<ArchiveContentVerification<'_>, FormatError> {
        self.verify_content_with_parity_policy(ParityReadPolicy::Always, ContentVerificationMode::Full)
    }

    pub fn verify_content_fast(&self) -> Result<ArchiveContentVerification<'_>, FormatError> {
        if self.fast_verify_defers_payload_semantics() {
            self.verify_payload_record_integrity_only()?;
            return Ok(ArchiveContentVerification { archive: self, mode: ContentVerificationMode::Fast, metadata_report: None });
        }
        self.verify_content_with_parity_policy(ParityReadPolicy::RepairOnly, ContentVerificationMode::Fast)
    }

    pub fn fast_verify_defers_payload_semantics(&self) -> bool {
        self.root_auth_footer.is_none()
            && self.crypto_header.has_dictionary == 0
            && !self.crypto_header.aead_algo.is_encrypted()
            && self.crypto_header.fec_parity_shards == 0
            && self.crypto_header.index_fec_parity_shards == 0
            && self.crypto_header.index_root_fec_parity_shards == 0
            && self.manifest_footer.index_root_parity_block_count == 0
    }

    fn verify_payload_record_integrity_only(&self) -> Result<(), FormatError> {
        let tables = self.load_payload_index_tables()?;
        let block_provider = self.block_provider();
        let block_size = self.crypto_header.block_size as u64;
        for envelope in tables.envelopes.values() {
            if envelope.parity_block_count != 0 {
                return Err(FormatError::InvalidArchive("fast payload record scan requires zero parity"));
            }
            let expected_encrypted_size = checked_u64_mul(envelope.data_block_count as u64, block_size, "payload envelope encrypted size")?;
            if envelope.encrypted_size as u64 != expected_encrypted_size {
                return Err(FormatError::InvalidArchive("payload envelope encrypted_size mismatch"));
            }
            for offset in 0..envelope.data_block_count {
                let block_index = checked_u64_add(envelope.first_block_index, offset as u64, "payload")?;
                let record = block_provider.block(block_index)?.ok_or(FormatError::InvalidArchive("payload data block is missing"))?;
                if record.kind != BlockKind::PayloadData {
                    return Err(FormatError::InvalidArchive("payload data block has unexpected kind"));
                }
                let should_be_last = offset + 1 == envelope.data_block_count;
                if record.is_last_data() != should_be_last {
                    return Err(FormatError::InvalidArchive("payload last-data flag is not on the final data block"));
                }
            }
        }
        Ok(())
    }

    fn verify_content_with_parity_policy(
        &self,
        parity_policy: ParityReadPolicy,
        mode: ContentVerificationMode,
    ) -> Result<ArchiveContentVerification<'_>, FormatError> {
        let tables = self.load_payload_index_tables()?;
        let streamed = self.scan_seekable_payload(&tables, u64::MAX, NoopTarStreamObserver, true, parity_policy)?;
        self.validate_streamed_payload_summary(&tables, &streamed, false, true)?;
        let metadata_report = metadata_verification_report(&streamed.tar.members)?;
        Ok(ArchiveContentVerification { archive: self, mode, metadata_report: Some(metadata_report) })
    }

    pub fn repair_patches(&self) -> Result<Vec<ArchiveRepairPatch>, FormatError> {
        self.collect_repair_patches_and_count().map(|(patches, _)| patches)
    }

    fn collect_repair_patches_and_count(&self) -> Result<(Vec<ArchiveRepairPatch>, u64), FormatError> {
        let lazy_source = self.lazy_blocks.as_ref().ok_or(FormatError::ReaderUnsupported("repair output requires seekable archive input"))?;

        let shards = self.load_all_index_shards()?;
        let rows = self.root_auth_fec_layout_rows(&shards)?;
        let total_block_count = rows.iter().filter(|row| row.present).try_fold(0u64, |maximum, row| {
            let object_end = row
                .first_block_index
                .checked_add(row.data_block_count as u64)
                .and_then(|value| value.checked_add(row.parity_block_count as u64))
                .ok_or(FormatError::InvalidArchive("repair BlockRecord extent overflow"))?;
            Ok::<u64, FormatError>(maximum.max(object_end))
        })?;
        let block_provider = self.block_provider();
        let mut patches = BTreeMap::<u64, ArchiveRepairPatch>::new();
        for row in rows.into_iter().filter(|row| row.present) {
            self.collect_repair_patches_for_object(&block_provider, lazy_source, row, &mut patches)?;
        }
        Ok((patches.into_values().collect(), total_block_count))
    }

    /// Returns byte-for-byte corrections for critical metadata regions recovered
    /// from the authenticated CMRA image. The input readers remain untouched.
    pub fn repair_metadata_patches(&self) -> Result<Vec<ArchiveRepairMetadataPatch>, FormatError> {
        self.collect_repair_metadata_patches()
    }

    fn collect_repair_metadata_patches(&self) -> Result<Vec<ArchiveRepairMetadataPatch>, FormatError> {
        let lazy_source = self.lazy_blocks.as_ref().ok_or(FormatError::ReaderUnsupported("repair output requires seekable archive input"))?;
        let mut patches = Vec::new();
        for source in lazy_source.volumes.iter().flatten() {
            let input_length = source.reader.len()?;
            for region in &source.critical_metadata_image.regions {
                if !region_matches_at(source.reader.as_ref(), input_length, region.offset, &region.bytes)? {
                    patches.push(ArchiveRepairMetadataPatch {
                        volume_index: source.volume_index,
                        region_type: region.region_type,
                        offset: region.offset,
                        bytes: region.bytes.clone(),
                    });
                }
            }
            for (region_type, offset, bytes) in rebuild_cmra_and_locators(&source.critical_metadata_image)? {
                if !region_matches_at(source.reader.as_ref(), input_length, offset, &bytes)? {
                    patches.push(ArchiveRepairMetadataPatch { volume_index: source.volume_index, region_type, offset, bytes });
                }
            }
        }
        Ok(patches)
    }

    /// Computes all recoverable block and critical-metadata patches once.
    /// Reuse the returned plan when writing multiple fixed volume copies.
    pub fn repair_plan(&self) -> Result<ArchiveRepairPlan<'_>, FormatError> {
        let lazy_source = self.lazy_blocks.as_ref().ok_or(FormatError::ReaderUnsupported("repair output requires seekable archive input"))?;
        let (block_patches, total_block_count) = self.collect_repair_patches_and_count()?;
        let metadata_patches = self.collect_repair_metadata_patches()?;
        let mut volume_indexes = BTreeSet::new();
        volume_indexes.extend(block_patches.iter().map(|patch| patch.volume_index));
        volume_indexes.extend(metadata_patches.iter().map(|patch| patch.volume_index));
        volume_indexes.extend(lazy_source.volumes.iter().enumerate().filter_map(|(index, source)| source.is_none().then_some(index as u32)));
        Ok(ArchiveRepairPlan { archive: self, block_patches, metadata_patches, volume_indexes: volume_indexes.into_iter().collect(), total_block_count })
    }

    /// Lists every volume that needs a fixed copy, including volumes that are
    /// absent but can be reconstructed within the archive's FEC budget.
    pub fn repair_volume_indexes(&self) -> Result<Vec<u32>, FormatError> {
        Ok(self.repair_plan()?.volume_indexes)
    }

    /// Writes one repaired volume to an empty seekable `output`, without modifying any source.
    /// Missing volumes are synthesized only when all BlockRecords can be
    /// reconstructed from authenticated surviving data and configured FEC.
    /// Reopen and verify the complete candidate volume set before treating it as fixed.
    pub fn write_repaired_volume<W: Write + Seek>(&self, volume_index: u32, output: &mut W) -> Result<ArchiveRepairVolumeReport, ArchiveRepairOutputError> {
        self.repair_plan()?.write_repaired_volume(volume_index, output)
    }

    fn write_repaired_volume_from_plan<W: Write + Seek>(
        &self,
        plan: &ArchiveRepairPlan<'_>,
        volume_index: u32,
        output: &mut W,
    ) -> Result<ArchiveRepairVolumeReport, ArchiveRepairOutputError> {
        let lazy_source = self.lazy_blocks.as_ref().ok_or(FormatError::ReaderUnsupported("repair output requires seekable archive input"))?;
        if !std::ptr::eq(plan.archive, self) {
            return Err(FormatError::InvalidArchive("repair plan belongs to a different opened archive").into());
        }
        if volume_index >= lazy_source.stripe_width {
            return Err(FormatError::VolumeIndexOutOfRange { volume_index, stripe_width: lazy_source.stripe_width }.into());
        }
        if output.seek(SeekFrom::End(0))? != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "repair output must be empty").into());
        }
        let volume_block_patches = plan.block_patches.iter().filter(|patch| patch.volume_index == volume_index).collect::<Vec<_>>();
        let volume_metadata_patches = plan.metadata_patches.iter().filter(|patch| patch.volume_index == volume_index).collect::<Vec<_>>();
        output.seek(SeekFrom::Start(0))?;

        if let Some(source) = lazy_source.volumes.get(volume_index as usize).and_then(Option::as_ref) {
            let input_length = source.reader.len()?;
            let mut output_length = input_length;
            let mut offset = 0u64;
            let mut buffer = vec![0u8; 1024 * 1024];
            while offset < input_length {
                let amount = usize::try_from((input_length - offset).min(buffer.len() as u64)).unwrap_or(buffer.len());
                source.reader.read_exact_at(offset, &mut buffer[..amount])?;
                output.write_all(&buffer[..amount])?;
                offset = checked_u64_add(offset, amount as u64, "repair copy offset")?;
            }
            for patch in &volume_block_patches {
                output.seek(SeekFrom::Start(patch.record_offset))?;
                output.write_all(&patch.record_bytes)?;
                output_length = output_length.max(checked_u64_add(patch.record_offset, patch.record_bytes.len() as u64, "repaired BlockRecord end")?);
            }
            for patch in &volume_metadata_patches {
                output.seek(SeekFrom::Start(patch.offset))?;
                output.write_all(&patch.bytes)?;
                output_length = output_length.max(checked_u64_add(patch.offset, patch.bytes.len() as u64, "repaired metadata region end")?);
            }
            output.flush()?;
            return Ok(ArchiveRepairVolumeReport {
                volume_index,
                reconstructed: false,
                repaired_block_record_count: volume_block_patches.len(),
                repaired_metadata_region_count: volume_metadata_patches.len(),
                output_length,
            });
        }

        let (output_length, repaired_count) = self.write_reconstructed_volume(volume_index, output, &plan.block_patches, plan.total_block_count)?;
        output.flush()?;
        Ok(ArchiveRepairVolumeReport {
            volume_index,
            reconstructed: true,
            repaired_block_record_count: repaired_count,
            repaired_metadata_region_count: 0,
            output_length,
        })
    }

    fn write_reconstructed_volume<W: Write + Seek>(
        &self,
        volume_index: u32,
        output: &mut W,
        block_patches: &[ArchiveRepairPatch],
        total_block_count: u64,
    ) -> Result<(u64, usize), ArchiveRepairOutputError> {
        use crate::writer::envelope::{build_manifest_footer, build_volume_trailer, CmraBuildInput, VolumeTrailerBuildInput};
        use crate::writer::ObjectExtent as WriterObjectExtent;

        let lazy_source = self.lazy_blocks.as_ref().ok_or(FormatError::ReaderUnsupported("repair output requires seekable archive input"))?;
        let template = lazy_source.volumes.iter().flatten().next().ok_or(FormatError::InvalidArchive("no source volume available for reconstruction"))?;
        if lazy_source
            .volumes
            .iter()
            .flatten()
            .any(|source| source.block_records_start != template.block_records_start || source.record_len != template.record_len)
        {
            return Err(FormatError::InvalidArchive("volume BlockRecord layouts differ").into());
        }

        if total_block_count == 0 {
            return Err(FormatError::InvalidArchive("repair archive has no BlockRecords").into());
        }
        let block_count =
            if total_block_count <= volume_index as u64 { 0 } else { (total_block_count - 1 - volume_index as u64) / lazy_source.stripe_width as u64 + 1 };

        let image = &template.critical_metadata_image;
        let region = |region_type| image.region(region_type).ok_or(FormatError::InvalidArchive("missing critical metadata region for volume reconstruction"));
        let mut volume_header = VolumeHeader::parse(&region(1)?.bytes)?;
        volume_header.volume_index = volume_index;
        let volume_header_bytes = volume_header.to_bytes();
        let crypto_header_bytes = &region(2)?.bytes;
        let key_wrap_table = image.region(6).map(|table| table.bytes.as_slice());
        let root_auth_footer = image.region(4).map(|footer| footer.bytes.as_slice());
        let root_auth_footer_length = root_auth_footer.map(|footer| footer.len() as u32);
        let block_records_start = template.block_records_start;
        let block_records_length = checked_u64_mul(block_count, template.record_len, "reconstructed volume BlockRecords")?;
        let manifest_footer_offset = checked_u64_add(block_records_start, block_records_length, "reconstructed ManifestFooter")?;
        let root_auth_footer_offset =
            root_auth_footer.map(|_| checked_u64_add(manifest_footer_offset, MANIFEST_FOOTER_LEN as u64, "reconstructed RootAuthFooter")).transpose()?;
        let trailer_offset =
            checked_u64_add(manifest_footer_offset, MANIFEST_FOOTER_LEN as u64 + root_auth_footer_length.unwrap_or(0) as u64, "reconstructed VolumeTrailer")?;
        let cmra_offset = checked_u64_add(trailer_offset, VOLUME_TRAILER_LEN as u64, "reconstructed CMRA")?;

        let index_root_extent = WriterObjectExtent {
            first_block_index: self.manifest_footer.index_root_first_block,
            data_block_count: self.manifest_footer.index_root_data_block_count,
            parity_block_count: self.manifest_footer.index_root_parity_block_count,
            encrypted_size: self.manifest_footer.index_root_encrypted_size,
        };
        let manifest_footer = build_manifest_footer(
            &self.subkeys,
            self.crypto_header.aead_algo,
            volume_header.volume_format_rev,
            volume_header.archive_uuid,
            volume_header.session_id,
            volume_index,
            self.crypto_header.stripe_width,
            &index_root_extent,
            self.manifest_footer.index_root_decompressed_size as usize,
        )?;
        let closed_at_ns = VolumeTrailer::parse(&region(5)?.bytes)?.closed_at_ns;
        let trailer = build_volume_trailer(VolumeTrailerBuildInput {
            subkeys: &self.subkeys,
            aead_algo: self.crypto_header.aead_algo,
            volume_format_rev: volume_header.volume_format_rev,
            archive_uuid: volume_header.archive_uuid,
            session_id: volume_header.session_id,
            volume_index,
            block_count,
            bytes_written: trailer_offset,
            manifest_footer_offset,
            closed_at_ns,
            root_auth_footer: root_auth_footer_offset.zip(root_auth_footer_length),
        })?;

        let options = writer_options_from_crypto_header(&self.crypto_header, closed_at_ns);
        let cmra_and_locators = build_cmra_and_locators(CmraBuildInput {
            volume_format_rev: volume_header.volume_format_rev,
            volume_header_bytes: &volume_header_bytes,
            crypto_header: crypto_header_bytes,
            block_count,
            block_records_offset: block_records_start,
            manifest_footer_offset,
            manifest_footer: &manifest_footer,
            root_auth_footer_offset,
            root_auth_footer,
            key_wrap_table,
            trailer_offset,
            trailer: &trailer,
            cmra_offset,
            options,
            archive_uuid: volume_header.archive_uuid,
            session_id: volume_header.session_id,
            volume_index,
        })?;

        output.write_all(&volume_header_bytes)?;
        output.write_all(crypto_header_bytes)?;
        if let Some(table) = key_wrap_table {
            output.write_all(table)?;
        }
        let block_provider = self.block_provider();
        let patched_blocks = block_patches.iter().map(|patch| (patch.block_index, &patch.record_bytes)).collect::<BTreeMap<_, _>>();
        let mut repaired_count = 0;
        for slot in 0..block_count {
            let block_index = checked_u64_add(
                volume_index as u64,
                checked_u64_mul(slot, lazy_source.stripe_width as u64, "reconstructed BlockRecord index")?,
                "reconstructed BlockRecord index",
            )?;
            if let Some(record_bytes) = patched_blocks.get(&block_index) {
                output.write_all(record_bytes)?;
                repaired_count += 1;
            } else if let Some(record) = block_provider.block(block_index)? {
                output.write_all(&record.to_bytes())?;
            } else {
                return Err(FormatError::InvalidArchive("missing-volume BlockRecord exceeds available recovery data").into());
            }
        }
        output.write_all(&manifest_footer)?;
        if let Some(footer) = root_auth_footer {
            output.write_all(footer)?;
        }
        output.write_all(&trailer)?;
        for (_, _, bytes) in cmra_and_locators {
            output.write_all(&bytes)?;
        }
        let output_length = output.stream_position()?;
        Ok((output_length, repaired_count))
    }

    pub fn extract_all_to(&self, root: &std::path::Path, options: SafeExtractionOptions) -> Result<Vec<(String, Vec<MetadataDiagnostic>)>, FormatError> {
        let tables = self.load_payload_index_tables()?;
        if final_index_entry_winners(&tables.shards)?.len() as u64 != tables.file_count {
            return Err(FormatError::ReaderUnsupported(FAST_FULL_EXTRACT_UNIQUE_PATHS_UNSUPPORTED));
        }

        // Cross-check every member's decoded size/flags against the index before its
        // bytes are written, so a member the index doesn't vouch for is rejected up
        // front instead of landing on disk ahead of the whole-archive check below.
        let mut expected_members = HashMap::with_capacity(tables.file_count as usize);
        for shard in &tables.shards {
            for idx in 0..shard.files.len() {
                let file = &shard.files[idx];
                let path = shard.file_path(idx).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
                expected_members.insert(path.to_vec(), ExpectedMember { file_data_size: file.file_data_size, flags: file.flags });
            }
        }

        let observer = ValidatingRestoreObserver::new(&expected_members, TarStreamFilesystemRestoreObserver::new(root, options));
        let streamed = self.scan_seekable_payload(
            &tables,
            total_extraction_size_cap(self.options, self.observed_archive_bytes),
            observer,
            false,
            ParityReadPolicy::RepairOnly,
        )?;
        self.validate_streamed_payload_summary(&tables, &streamed, true, false)?;
        streamed.tar.members.into_iter().map(|member| Ok((utf8_path(&member.path)?, member.diagnostics))).collect()
    }

    fn collect_repair_patches_for_object(
        &self,
        blocks: &impl BlockProvider,
        source: &SeekableBlockSource,
        row: FecLayoutObjectRow,
        patches: &mut BTreeMap<u64, ArchiveRepairPatch>,
    ) -> Result<(), FormatError> {
        let (data_kind, parity_kind, data_max, parity_max) = self.fec_object_class_shape(row.object_class)?;
        let extent = ObjectExtent {
            first_block_index: row.first_block_index,
            data_block_count: row.data_block_count,
            parity_block_count: row.parity_block_count,
            encrypted_size: row.encrypted_size,
        };
        validate_object_extent(extent, &self.crypto_header, data_max, parity_max)?;

        let block_size = self.crypto_header.block_size as usize;
        let data_count = extent.data_block_count as usize;
        let parity_count = extent.parity_block_count as usize;
        let mut data_shards = Vec::with_capacity(data_count);
        let mut parity_shards = Vec::with_capacity(parity_count);

        for offset in 0..data_count {
            let block_index = checked_u64_add(extent.first_block_index, offset as u64, "object")?;
            match blocks.block(block_index)? {
                Some(record) => {
                    if record.kind != data_kind {
                        return Err(FormatError::InvalidArchive("object data block has unexpected kind"));
                    }
                    let should_be_last = offset + 1 == data_count;
                    if record.is_last_data() != should_be_last {
                        return Err(FormatError::InvalidArchive("object last-data flag is not on the final data block"));
                    }
                    data_shards.push(Some(record.payload.clone()));
                }
                None => data_shards.push(None),
            }
        }

        for offset in 0..parity_count {
            let block_index = checked_u64_add(extent.first_block_index, data_count as u64 + offset as u64, "object")?;
            match blocks.block(block_index)? {
                Some(record) => {
                    if record.kind != parity_kind {
                        return Err(FormatError::InvalidArchive("object parity block has unexpected kind"));
                    }
                    if record.is_last_data() {
                        return Err(FormatError::InvalidArchive("object parity block has last-data flag"));
                    }
                    parity_shards.push(Some(record.payload.clone()));
                }
                None => parity_shards.push(None),
            }
        }

        let repaired_data = repair_data_gf16(&data_shards, &parity_shards, block_size)?;
        for (offset, payload) in repaired_data.iter().enumerate() {
            if data_shards[offset].is_none() {
                let block_index = checked_u64_add(extent.first_block_index, offset as u64, "object")?;
                let flags = if offset + 1 == data_count { 0x01 } else { 0 };
                self.insert_repair_patch(patches, source, block_index, data_kind, flags, payload.clone())?;
            }
        }

        if parity_count > 0 {
            let repaired_parity = encode_parity_gf16(&repaired_data, parity_count)?;
            for (offset, payload) in repaired_parity.into_iter().enumerate() {
                if parity_shards[offset].as_ref() != Some(&payload) {
                    let block_index = checked_u64_add(extent.first_block_index, data_count as u64 + offset as u64, "object")?;
                    self.insert_repair_patch(patches, source, block_index, parity_kind, 0, payload)?;
                }
            }
        }

        Ok(())
    }

    fn insert_repair_patch(
        &self,
        patches: &mut BTreeMap<u64, ArchiveRepairPatch>,
        source: &SeekableBlockSource,
        block_index: u64,
        kind: BlockKind,
        flags: u8,
        payload: Vec<u8>,
    ) -> Result<(), FormatError> {
        let (volume_index, record_offset) = source.record_location(block_index)?;
        let record = BlockRecord { block_index, kind, flags, payload, record_crc32c: 0 };
        let patch = ArchiveRepairPatch { volume_index, block_index, record_offset, record_bytes: record.to_bytes() };
        if let Some(existing) = patches.insert(block_index, patch.clone()) {
            if existing != patch {
                return Err(FormatError::InvalidArchive("conflicting repair patch for BlockRecord"));
            }
        }
        Ok(())
    }

    fn load_payload_index_tables(&self) -> Result<PayloadIndexTables, FormatError> {
        if self.index_root.header.file_count > DIRECTORY_HINT_REQUIRED_FILE_COUNT && self.index_root.directory_hint_shards.is_empty() {
            return Err(FormatError::InvalidArchive("IndexRoot file_count requires directory hints"));
        }

        let shards = self.load_all_index_shards()?;
        let mut file_count = 0u64;
        let mut frames = BTreeMap::<u64, FrameEntry>::new();
        let mut envelopes = BTreeMap::<u64, EnvelopeEntry>::new();

        for shard in &shards {
            file_count = file_count.checked_add(shard.files.len() as u64).ok_or(FormatError::InvalidArchive("file count overflow"))?;
            for frame in &shard.frames {
                if let Some(existing) = frames.insert(frame.frame_index, frame.clone()) {
                    if existing != *frame {
                        return Err(FormatError::InvalidArchive("duplicate FrameEntry rows do not match"));
                    }
                }
            }
            for envelope in &shard.envelopes {
                if let Some(existing) = envelopes.insert(envelope.envelope_index, envelope.clone()) {
                    if existing != *envelope {
                        return Err(FormatError::InvalidArchive("duplicate EnvelopeEntry rows do not match"));
                    }
                }
            }
        }
        validate_global_file_table_order(&shards)?;

        if file_count != self.index_root.header.file_count {
            return Err(FormatError::InvalidArchive("IndexRoot file_count does not match decoded shards"));
        }
        verify_dense_keys(&frames, self.index_root.header.frame_count, "FrameEntry")?;
        verify_dense_keys(&envelopes, self.index_root.header.envelope_count, "EnvelopeEntry")?;
        validate_envelope_frame_coverage(&frames, &envelopes)?;
        self.validate_encrypted_object_block_ranges(&envelopes)?;

        let payload_block_count = envelopes.values().try_fold(0u64, |sum, envelope| {
            sum.checked_add(envelope.data_block_count as u64).ok_or(FormatError::InvalidArchive("payload block count overflow"))
        })?;
        if payload_block_count != self.index_root.header.payload_block_count {
            return Err(FormatError::InvalidArchive("IndexRoot payload_block_count does not match envelopes"));
        }

        Ok(PayloadIndexTables { shards, file_count, frames, envelopes })
    }

    fn scan_seekable_payload<O: TarStreamObserver>(
        &self,
        tables: &PayloadIndexTables,
        extraction_cap: u64,
        observer: O,
        hash_content: bool,
        parity_policy: ParityReadPolicy,
    ) -> Result<StreamedPayloadSummary, FormatError> {
        let mut tar = TarStreamSummaryValidator::with_observer(
            self.crypto_header.max_path_length,
            extraction_cap,
            usize::MAX,
            self.index_root.header.file_count,
            observer,
        );
        let mut content_hasher = hash_content.then(Sha256::new);
        let mut streamed_frames = Vec::with_capacity(tables.frames.len());
        let streamed_envelopes = tables
            .envelopes
            .values()
            .map(|envelope| StreamedEnvelopeSummary {
                envelope_index: envelope.envelope_index,
                first_block_index: envelope.first_block_index,
                data_block_count: envelope.data_block_count,
                parity_block_count: envelope.parity_block_count,
                encrypted_size: envelope.encrypted_size,
                plaintext_size: envelope.plaintext_size,
                first_frame_index: envelope.first_frame_index,
                frame_count: envelope.frame_count,
            })
            .collect::<Vec<_>>();
        // The tar-stream observer and the running content hash are strictly
        // order-dependent (the observer tracks a running byte offset, and a hash is
        // order-dependent by definition), so they stay on this single thread. Frame
        // decode -- load the envelope, repair it, decrypt it, decompress the frame --
        // is a pure function of the frame and its envelope, so that part is safe to
        // fan out. `push_decoded_frame` is the serial side of that split.
        let mut push_decoded_frame = |frame: &FrameEntry, decoded: Vec<u8>| -> Result<(), FormatError> {
            if decoded.is_empty() {
                return Err(FormatError::InvalidArchive("zstd payload frame decompressed to zero bytes"));
            }
            let tar_stream_offset = tar.tar_total_size();
            if let Some(hasher) = &mut content_hasher {
                hasher.update(&decoded);
            }
            tar.observe(&decoded)?;
            streamed_frames.push(StreamedFrameSummary {
                frame_index: frame.frame_index,
                envelope_index: frame.envelope_index,
                offset_in_envelope: frame.offset_in_envelope,
                compressed_size: frame.compressed_size,
                decompressed_size: u32::try_from(decoded.len()).map_err(|_| FormatError::InvalidArchive("FrameEntry.decompressed_size overflow"))?,
                tar_stream_offset,
            });
            Ok(())
        };

        let jobs = self.options.jobs;
        let frames = tables.frames.values().collect::<Vec<_>>();
        if jobs <= 1 || frames.len() <= 1 {
            let mut scratch = PayloadReadScratch::new(self)?;
            for frame in &frames {
                let envelope = tables.envelopes.get(&frame.envelope_index).ok_or(FormatError::InvalidArchive("FrameEntry references missing EnvelopeEntry"))?;
                let decoded = scratch.decode_frame(self, envelope, frame, parity_policy)?;
                push_decoded_frame(frame, decoded)?;
            }
        } else {
            // Decode a bounded batch of frames in parallel, then hand the whole batch
            // to the serial observer/hasher before starting the next one. This keeps
            // extra buffered memory bounded by `batch_size * READER_MAX_ENVELOPE_TARGET_SIZE`
            // in the worst case (an attacker-controlled archive can make every frame in
            // the batch claim the maximum decompressed size) rather than by the size of
            // the whole tar stream, at the cost of idling the decode workers while each
            // batch drains through the observer.
            let batch_size = jobs.saturating_mul(4).max(1);
            for batch in frames.chunks(batch_size) {
                let decoded_batch = parallel_map_ref_with_state(
                    batch,
                    jobs,
                    || PayloadReadScratch::new(self),
                    |scratch, frame| {
                        let envelope =
                            tables.envelopes.get(&frame.envelope_index).ok_or(FormatError::InvalidArchive("FrameEntry references missing EnvelopeEntry"))?;
                        scratch.decode_frame(self, envelope, frame, parity_policy)
                    },
                )?;
                for (frame, decoded) in batch.iter().zip(decoded_batch) {
                    push_decoded_frame(frame, decoded)?;
                }
            }
        }

        let mut content_sha256 = [0u8; 32];
        if let Some(hasher) = content_hasher {
            let digest = hasher.finalize();
            content_sha256.copy_from_slice(&digest);
        }
        Ok(StreamedPayloadSummary { tar: tar.finish()?, content_sha256, envelopes: streamed_envelopes, frames: streamed_frames })
    }

    fn validate_streamed_payload_summary(
        &self,
        tables: &PayloadIndexTables,
        streamed: &StreamedPayloadSummary,
        enforce_total_extraction_cap: bool,
        enforce_content_sha256: bool,
    ) -> Result<(), FormatError> {
        if enforce_total_extraction_cap && streamed.tar.total_extraction_size > total_extraction_size_cap(self.options, self.observed_archive_bytes) {
            return Err(FormatError::ReaderUnsupported("total extraction size exceeds configured cap"));
        }

        let streamed_payload_block_count = streamed.envelopes.iter().try_fold(0u64, |sum, envelope| {
            sum.checked_add(envelope.data_block_count as u64).ok_or(FormatError::InvalidArchive("payload block count overflow"))
        })?;
        if streamed_payload_block_count != self.index_root.header.payload_block_count {
            return Err(FormatError::InvalidArchive("streamed payload block count does not match IndexRoot"));
        }

        if streamed.tar.tar_total_size != self.index_root.header.tar_total_size {
            return Err(FormatError::InvalidArchive("IndexRoot tar_total_size does not match streamed tar stream"));
        }
        if enforce_content_sha256 && streamed.content_sha256 != self.index_root.header.content_sha256 {
            return Err(FormatError::InvalidArchive("IndexRoot content_sha256 does not match decoded tar stream"));
        }

        let streamed_envelopes = streamed.envelope_map()?;
        for envelope in tables.envelopes.values() {
            let actual =
                streamed_envelopes.get(&envelope.envelope_index).ok_or(FormatError::InvalidArchive("metadata references missing streamed payload envelope"))?;
            if actual.first_block_index != envelope.first_block_index
                || actual.data_block_count != envelope.data_block_count
                || actual.parity_block_count != envelope.parity_block_count
                || actual.encrypted_size != envelope.encrypted_size
                || actual.plaintext_size != envelope.plaintext_size
                || actual.first_frame_index != envelope.first_frame_index
                || actual.frame_count != envelope.frame_count
            {
                return Err(FormatError::InvalidArchive("EnvelopeEntry does not match streamed payload envelope"));
            }
        }

        let streamed_frames = streamed.frame_map()?;
        for frame in tables.frames.values() {
            let actual = streamed_frames.get(&frame.frame_index).ok_or(FormatError::InvalidArchive("metadata references missing streamed payload frame"))?;
            if actual.envelope_index != frame.envelope_index
                || actual.offset_in_envelope != frame.offset_in_envelope
                || actual.compressed_size != frame.compressed_size
                || actual.decompressed_size != frame.decompressed_size
                || actual.tar_stream_offset != frame.tar_stream_offset
                || streamed.frame_flags(actual)? != frame.flags
            {
                return Err(FormatError::InvalidArchive("FrameEntry does not match streamed payload frame"));
            }
        }

        let streamed_members = streamed.member_start_map()?;
        if streamed.tar.members.len() as u64 != tables.file_count {
            return Err(FormatError::InvalidArchive("streamed tar member count does not match decoded shards"));
        }
        let mut file_extents = Vec::new();
        let mut directory_hint_map = DirectoryHintMap::new();
        for (shard_row_index, shard) in tables.shards.iter().enumerate() {
            let shard_row_index = u32::try_from(shard_row_index).map_err(|_| FormatError::InvalidArchive("shard row index overflow"))?;
            for idx in 0..shard.files.len() {
                let file = &shard.files[idx];
                let start = shard.tar_member_group_start(idx).ok_or(FormatError::InvalidArchive("FileEntry tar member start is missing"))?;
                file_extents.push((start, file.tar_member_group_size));
                let path = shard.file_path(idx).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
                let member = streamed_members.get(&start).ok_or(FormatError::InvalidArchive("FileEntry tar member start is missing from streamed tar"))?;
                if member.path != path {
                    return Err(FormatError::InvalidArchive("tar member path does not match FileEntry path"));
                }
                if member.logical_size != file.file_data_size {
                    return Err(FormatError::InvalidArchive("tar member size does not match FileEntry file_data_size"));
                }
                if member.file_entry_flags != file.flags {
                    return Err(FormatError::InvalidArchive("streamed tar member metadata flags do not match FileEntry flags"));
                }
                if member.group_size != file.tar_member_group_size {
                    return Err(FormatError::InvalidArchive("FileEntry does not match streamed tar member"));
                }
                add_expected_directory_hint_rows(&mut directory_hint_map, shard_row_index, path, member.kind);
            }
        }
        validate_file_extent_coverage_ranges(&file_extents, self.index_root.header.tar_total_size)?;
        if !self.index_root.directory_hint_shards.is_empty() {
            let hint_tables = self.load_all_directory_hint_tables()?;
            validate_directory_hint_tables_against_expected(&hint_tables, &directory_hint_map)?;
        }

        Ok(())
    }

    pub(crate) fn from_streamed_parts(parts: StreamedArchiveOpenParts) -> Result<Self, FormatError> {
        let limits = metadata_limits(&parts.crypto_header);
        let index_root_plaintext = load_metadata_object_from_parts(
            &parts.blocks,
            ObjectLoadContext::index_root(
                &parts.volume_header,
                &parts.crypto_header,
                &parts.subkeys,
                ObjectExtent {
                    first_block_index: parts.manifest_footer.index_root_first_block,
                    data_block_count: parts.manifest_footer.index_root_data_block_count,
                    parity_block_count: parts.manifest_footer.index_root_parity_block_count,
                    encrypted_size: parts.manifest_footer.index_root_encrypted_size,
                },
            ),
            parts.manifest_footer.index_root_decompressed_size,
        )?;
        let index_root = IndexRoot::parse(&index_root_plaintext, parts.crypto_header.has_dictionary != 0, limits)?;
        let payload_dictionary = load_archive_dictionary(&parts.blocks, &parts.subkeys, &parts.volume_header, &parts.crypto_header, &index_root)?;

        Ok(Self {
            options: parts.options,
            observed_archive_bytes: parts.observed_archive_bytes,
            observed_volume_count: 1,
            subkeys: parts.subkeys,
            blocks: parts.blocks,
            lazy_blocks: None,
            crypto_header_bytes: parts.crypto_header_bytes,
            volume_header: parts.volume_header,
            crypto_header: parts.crypto_header,
            manifest_footer: parts.manifest_footer,
            volume_trailer: Some(parts.volume_trailer),
            root_auth_footer: parts.root_auth_footer,
            index_root,
            payload_dictionary,
        })
    }

    pub(crate) fn verify_streamed_payload_summary(&self, streamed: &StreamedPayloadSummary) -> Result<(), FormatError> {
        let tables = self.load_payload_index_tables()?;
        self.validate_streamed_payload_summary(&tables, streamed, true, true)
    }

    pub fn verify_root_auth_with<F>(&self, verifier: F) -> Result<RootAuthVerification, FormatError>
    where
        F: FnMut(&RootAuthFooterV1, &[u8; 32]) -> Result<bool, FormatError>,
    {
        let content_verification = self.verify_content()?;
        self.verify_root_auth_with_verified_content(&content_verification, verifier)
    }

    pub fn verify_root_auth_with_verified_content<F>(
        &self,
        content_verification: &ArchiveContentVerification<'_>,
        mut verifier: F,
    ) -> Result<RootAuthVerification, FormatError>
    where
        F: FnMut(&RootAuthFooterV1, &[u8; 32]) -> Result<bool, FormatError>,
    {
        if !std::ptr::eq(content_verification.archive, self) {
            return Err(FormatError::InvalidArchive("content verification does not match archive"));
        }
        if content_verification.mode != ContentVerificationMode::Full {
            return Err(FormatError::ReaderUnsupported("RootAuth verification requires full archive content verification"));
        }
        let footer = self.root_auth_footer.as_ref().ok_or(FormatError::ReaderUnsupported("root-auth footer is absent"))?;
        let material = self.recompute_root_auth_material(footer)?;
        if material.critical_metadata_digest != footer.critical_metadata_digest
            || material.index_digest != footer.index_digest
            || material.fec_layout_digest != footer.fec_layout_digest
            || material.data_block_merkle_root != footer.data_block_merkle_root
            || material.signer_identity_digest != footer.signer_identity_digest
            || material.archive_root != footer.archive_root
            || material.total_data_block_count != footer.total_data_block_count
        {
            return Err(FormatError::InvalidArchive("RootAuthFooter commitments do not match recomputed archive root"));
        }
        if !verifier(footer, &material.archive_root)? {
            return Err(FormatError::InvalidArchive("root-auth authenticator verification failed"));
        }
        Ok(RootAuthVerification {
            format_version: footer.format_version,
            volume_format_rev: footer.volume_format_rev,
            archive_root: material.archive_root,
            authenticator_id: footer.authenticator_id,
            signer_identity_type: footer.signer_identity_type,
            signer_identity_bytes: footer.signer_identity_bytes.clone(),
            total_data_block_count: footer.total_data_block_count,
            diagnostics: self.root_auth_success_diagnostics(),
        })
    }

    fn load_all_index_shards(&self) -> Result<Vec<IndexShard>, FormatError> {
        parallel_map_ref(&self.index_root.shards, self.options.jobs, |entry| self.load_index_shard(entry))
    }

    fn load_index_shard(&self, entry: &ShardEntry) -> Result<IndexShard, FormatError> {
        let block_provider = self.block_provider();
        let plaintext = load_metadata_object_from_parts(
            &block_provider,
            ObjectLoadContext::index_shard(&self.volume_header, &self.crypto_header, &self.subkeys, entry),
            entry.decompressed_size,
        )?;
        IndexShard::parse(&plaintext, entry, self.metadata_limits())
    }

    fn load_all_directory_hint_tables(&self) -> Result<Vec<DirectoryHintTable>, FormatError> {
        parallel_map_ref(&self.index_root.directory_hint_shards, self.options.jobs, |entry| self.load_directory_hint_table(entry))
    }

    fn load_directory_hint_table(&self, entry: &DirectoryHintShardEntry) -> Result<DirectoryHintTable, FormatError> {
        let block_provider = self.block_provider();
        let plaintext = load_metadata_object_from_parts(
            &block_provider,
            ObjectLoadContext::directory_hint(&self.volume_header, &self.crypto_header, &self.subkeys, entry),
            entry.decompressed_size,
        )?;
        DirectoryHintTable::parse(&plaintext, entry, self.index_root.header.shard_count, self.metadata_limits())
    }

    fn load_payload_envelope(&self, envelope: &EnvelopeEntry, parity_policy: ParityReadPolicy) -> Result<Vec<u8>, FormatError> {
        let block_provider = self.block_provider();
        let plaintext = load_decrypted_object_from_parts_with_parity_policy(
            &block_provider,
            ObjectLoadContext::payload(&self.volume_header, &self.crypto_header, &self.subkeys, envelope),
            parity_policy,
        )?;
        if plaintext.len() != envelope.plaintext_size as usize {
            return Err(FormatError::InvalidArchive("payload envelope plaintext_size mismatch"));
        }
        Ok(plaintext)
    }

    fn locate_index_file(&self, normalized: &[u8]) -> Result<Option<LocatedIndexFile>, FormatError> {
        let candidate_indexes = self.index_root.candidate_shards_for_path(normalized, self.metadata_limits())?;
        let mut winner: Option<LocatedIndexFile> = None;

        for row_index in candidate_indexes {
            let locating = self.index_root.shards.get(row_index).ok_or(FormatError::InvalidArchive("candidate shard row is out of bounds"))?;
            let shard = self.load_index_shard(locating)?;
            if let Some(file_index) = shard.lookup_file_index(normalized) {
                let start = shard.tar_member_group_start(file_index).ok_or(FormatError::InvalidArchive("FileEntry tar member start is missing"))?;
                if winner.as_ref().map(|existing| start > existing.start).unwrap_or(true) {
                    winner = Some(LocatedIndexFile { shard, file_index, start });
                }
            }
        }

        Ok(winner)
    }

    fn extract_loaded_member(&self, shard: &IndexShard, file_index: usize) -> Result<ExtractedArchiveMember, FormatError> {
        let member = self.extract_loaded_owned_tar_member(shard, file_index)?;
        Ok(ExtractedArchiveMember {
            path: utf8_path(&member.path)?,
            kind: member.kind,
            data: member.data,
            link_target: member.link_target.map(|target| utf8_path(&target)).transpose()?,
            reparse_placeholder: member.reparse_placeholder,
            diagnostics: member.diagnostics,
        })
    }

    fn extract_loaded_owned_tar_member(&self, shard: &IndexShard, file_index: usize) -> Result<OwnedTarMember, FormatError> {
        self.decode_loaded_owned_tar_member(shard, file_index, true)
    }

    fn stream_loaded_file_to_writer<W: Write>(&self, shard: &IndexShard, file_index: usize, writer: &mut W) -> Result<Vec<MetadataDiagnostic>, ExtractError> {
        let file = shard.files.get(file_index).ok_or(FormatError::InvalidArchive("FileEntry index out of bounds"))?;
        self.validate_total_extraction_size(file.file_data_size)?;
        let expected_path = shard.file_path(file_index).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
        let mut scratch = PayloadReadScratch::new(self)?;
        let mut reader = DecodedTarMemberGroupReader::new(self, shard, file, &mut scratch);
        stream_regular_tar_member_group_to_writer(
            &mut reader,
            expected_path,
            file.file_data_size,
            file.flags,
            file.tar_member_group_size,
            self.crypto_header.max_path_length,
            writer,
        )
    }

    fn stream_loaded_file_to_writer_with_progress<W: Write>(
        &self,
        shard: &IndexShard,
        file_index: usize,
        writer: &mut W,
        progress: &mut dyn ArchiveExtractProgressSink,
    ) -> Result<Vec<MetadataDiagnostic>, ExtractError> {
        let file = shard.files.get(file_index).ok_or(FormatError::InvalidArchive("FileEntry index out of bounds"))?;
        self.validate_total_extraction_size(file.file_data_size)?;
        let expected_path = shard.file_path(file_index).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
        let archive_path = utf8_path(expected_path)?;
        let mut progress_writer = ExtractProgressWriter::new(writer, &archive_path, file.file_data_size, progress);
        let mut scratch = PayloadReadScratch::new(self)?;
        let mut reader = DecodedTarMemberGroupReader::new(self, shard, file, &mut scratch);
        stream_regular_tar_member_group_to_writer(
            &mut reader,
            expected_path,
            file.file_data_size,
            file.flags,
            file.tar_member_group_size,
            self.crypto_header.max_path_length,
            &mut progress_writer,
        )
    }

    fn stream_loaded_file_to_path(
        &self,
        shard: &IndexShard,
        file_index: usize,
        root: &std::path::Path,
        options: SafeExtractionOptions,
        scratch: &mut PayloadReadScratch,
    ) -> Result<StreamedEntryRestore, FormatError> {
        let file = shard.files.get(file_index).ok_or(FormatError::InvalidArchive("FileEntry index out of bounds"))?;
        self.validate_total_extraction_size(file.file_data_size)?;
        let expected_path = shard.file_path(file_index).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
        let mut reader = DecodedTarMemberGroupReader::new(self, shard, file, scratch);
        restore_streaming_tar_member_group(
            root,
            StreamingMemberExpectation {
                path: expected_path,
                file_data_size: file.file_data_size,
                file_flags: file.flags,
                group_len: file.tar_member_group_size,
                max_path_length: self.crypto_header.max_path_length,
            },
            options,
            &mut reader,
        )
        .map_err(ExtractError::into_format_error)
    }

    fn extract_winning_index_entries_to(
        &self,
        shards: &[IndexShard],
        entries: Vec<(String, WinningIndexEntry)>,
        root: &std::path::Path,
        options: SafeExtractionOptions,
        jobs: usize,
        mode: IndexedRestoreMode,
    ) -> Result<IndexedRestoreResult, FormatError> {
        if entries.is_empty() {
            return Ok(IndexedRestoreResult::new(Vec::new(), Vec::new(), Vec::new()));
        }
        let decoded: Vec<Result<OwnedTarMember, FormatError>> = parallel_map_ref_with_state(
            &entries,
            jobs,
            || PayloadReadScratch::new(self),
            |scratch, (_, entry)| {
                let shard = shards.get(entry.shard_index).ok_or(FormatError::InvalidArchive("winning FileEntry shard is out of bounds"))?;
                Ok(self.decode_loaded_owned_tar_member_with_scratch(shard, entry.file_index, false, scratch))
            },
        )?;
        let mut entry_outcomes = Vec::new();
        let mut ready = Vec::with_capacity(entries.len());
        for ((path, entry), decoded) in entries.into_iter().zip(decoded) {
            match decoded {
                Ok(member) => ready.push((path, entry, member)),
                Err(error) => {
                    entry_outcomes.push(ArchiveEntryOutcome::from_error(path, ArchiveEntryStage::DecodeEntry, ArchiveEntryDisposition::FailedEntry, error))
                }
            }
        }
        let case_insensitive_paths = extraction_filesystem_is_case_insensitive(root)?;
        let mut accepted = vec![false; ready.len()];
        let mut selected_paths = BTreeMap::new();
        for (index, candidate) in ready.iter().enumerate() {
            match validate_next_owned_restore_member(&candidate.2, &selected_paths, options, case_insensitive_paths) {
                Ok(key) => {
                    selected_paths.insert(key, &candidate.2);
                    accepted[index] = true;
                }
                Err(error @ (FormatError::UnsafeArchivePath | FormatError::UnsafeOverwrite)) => entry_outcomes.push(ArchiveEntryOutcome::from_error(
                    candidate.0.clone(),
                    ArchiveEntryStage::Destination,
                    ArchiveEntryDisposition::Skipped,
                    error,
                )),
                Err(error @ FormatError::ReaderUnsupported(_)) if mode == IndexedRestoreMode::Salvage => entry_outcomes.push(ArchiveEntryOutcome::from_error(
                    candidate.0.clone(),
                    ArchiveEntryStage::RestoreMetadata,
                    ArchiveEntryDisposition::FailedEntry,
                    error,
                )),
                Err(error) => return Err(error),
            }
        }
        let mut unresolved_hardlinks = Vec::new();
        for (index, candidate) in ready.iter().enumerate() {
            if !accepted[index] || candidate.2.kind != TarEntryKind::Hardlink {
                continue;
            }
            if let Err(error) = validate_owned_hardlink_target(&candidate.2, &selected_paths, case_insensitive_paths) {
                let key = crate::tar_model::restore_path_collision_key(&candidate.2.path, case_insensitive_paths);
                unresolved_hardlinks.push((index, key, error));
            }
        }
        for (index, key, error) in unresolved_hardlinks {
            accepted[index] = false;
            selected_paths.remove(&key);
            entry_outcomes.push(ArchiveEntryOutcome::from_error(
                ready[index].0.clone(),
                ArchiveEntryStage::DecodeEntry,
                ArchiveEntryDisposition::FailedEntry,
                error,
            ));
        }
        drop(selected_paths);
        let safe_entries = ready.into_iter().zip(accepted).filter_map(|(candidate, accepted)| accepted.then_some(candidate)).collect::<Vec<_>>();
        if safe_entries.is_empty() {
            return Ok(IndexedRestoreResult::new(Vec::new(), entry_outcomes, Vec::new()));
        }
        let ready = safe_entries;
        let cap = total_extraction_size_cap(self.options, self.observed_archive_bytes);
        let regular_sizes = ready
            .iter()
            .filter(|(_, _, member)| member.kind == TarEntryKind::Regular)
            .map(|(_, _, member)| (member.path.clone(), member.logical_size))
            .collect::<BTreeMap<_, _>>();
        let total_selected_size = ready.iter().try_fold(0u64, |total, (_, _, member)| {
            let v45_metadata = member.v45_metadata.as_ref().ok_or(FormatError::InvalidArchive("revision-45 member metadata is missing"))?;
            let primary_size = if member.kind == TarEntryKind::Regular {
                member.logical_size
            } else if options.restore_policy == crate::entry_metadata::RestorePolicy::Content && member.kind == TarEntryKind::Hardlink {
                member.link_target.as_deref().and_then(|target| regular_sizes.get(target).copied()).unwrap_or(0)
            } else {
                0
            };
            let auxiliary_size = v45_metadata
                .auxiliary
                .iter()
                .filter(|record| Self::auxiliary_is_restored(record.restore_class, options))
                .try_fold(0u64, |sum, record| sum.checked_add(record.logical_size).ok_or(FormatError::InvalidArchive("total extraction size overflow")))?;
            total.checked_add(primary_size).and_then(|sum| sum.checked_add(auxiliary_size)).ok_or(FormatError::InvalidArchive("total extraction size overflow"))
        })?;
        if total_selected_size > cap {
            return Err(FormatError::ReaderUnsupported("total extraction size exceeds configured cap"));
        }
        let mut planned = ready;
        planned.sort_by(|left, right| restore_phase(&left.2).cmp(&restore_phase(&right.2)).then_with(|| left.2.path.cmp(&right.2.path)));
        let mut restored = Vec::with_capacity(planned.len());
        let mut policy_skips = Vec::new();
        let mut published_regular_paths = BTreeSet::new();
        let mut phase_start = 0;
        while phase_start < planned.len() {
            let current_phase = restore_phase(&planned[phase_start].2);
            let mut phase_end = phase_start + 1;
            while phase_end < planned.len() && restore_phase(&planned[phase_end].2) == current_phase {
                phase_end += 1;
            }
            let phase_entries = &planned[phase_start..phase_end];
            let restore_entry = |scratch: &mut PayloadReadScratch, (_, entry, member): &(String, WinningIndexEntry, OwnedTarMember)| {
                if member.kind == TarEntryKind::Hardlink {
                    let target = member.link_target.as_deref().ok_or(FormatError::InvalidArchive("hardlink target is missing"))?;
                    let target_key = crate::tar_model::restore_path_collision_key(target, case_insensitive_paths);
                    if !published_regular_paths.contains(&target_key) {
                        return Err(FormatError::ReaderUnsupported("hardlink target was not restored"));
                    }
                }
                let shard = &shards[entry.shard_index];
                self.stream_loaded_file_to_path(shard, entry.file_index, root, options, scratch)
            };
            let phase_results = if current_phase == 4 || phase_entries.len() <= 1 {
                let mut scratch = PayloadReadScratch::new(self)?;
                phase_entries.iter().map(|entry| restore_entry(&mut scratch, entry)).collect::<Vec<_>>()
            } else {
                parallel_map_ref_with_state(phase_entries, jobs, || PayloadReadScratch::new(self), |scratch, entry| Ok(restore_entry(scratch, entry)))?
            };
            for ((path, _, member), result) in phase_entries.iter().zip(phase_results) {
                match result {
                    Ok(StreamedEntryRestore::Restored(diagnostics)) => {
                        if member.kind == TarEntryKind::Regular && !member.reparse_placeholder {
                            published_regular_paths.insert(crate::tar_model::restore_path_collision_key(&member.path, case_insensitive_paths));
                        }
                        restored.push((path.clone(), diagnostics));
                    }
                    Ok(StreamedEntryRestore::Skipped { reason, diagnostics }) => {
                        policy_skips.push((path.clone(), diagnostics));
                        entry_outcomes.push(ArchiveEntryOutcome {
                            archive_path: path.clone(),
                            stage: ArchiveEntryStage::RestoreMetadata,
                            disposition: ArchiveEntryDisposition::Skipped,
                            cause: reason.to_owned(),
                            format_error: None,
                        });
                    }
                    Err(error @ FormatError::FilesystemExtractionFailed(_)) if mode == IndexedRestoreMode::Ordinary => return Err(error),
                    Err(error) => {
                        let destination_refusal = matches!(error, FormatError::UnsafeArchivePath | FormatError::UnsafeOverwrite);
                        let destination_failed = destination_refusal || matches!(error, FormatError::FilesystemExtractionFailed(_));
                        let stage = if destination_failed { ArchiveEntryStage::Destination } else { ArchiveEntryStage::RestoreMetadata };
                        let disposition = if destination_refusal { ArchiveEntryDisposition::Skipped } else { ArchiveEntryDisposition::FailedEntry };
                        entry_outcomes.push(ArchiveEntryOutcome::from_error(path.clone(), stage, disposition, error));
                    }
                }
            }
            phase_start = phase_end;
        }
        #[cfg(windows)]
        if options.restore_policy == crate::entry_metadata::RestorePolicy::System && options.system_authorized {
            let mut diagnostics_by_path = restored.drain(..).collect::<BTreeMap<_, _>>();
            for (path, _, member) in &planned {
                let Some(diagnostics) = diagnostics_by_path.get_mut(path) else { continue };
                if !matches!(member.kind, TarEntryKind::Regular | TarEntryKind::Symlink) {
                    continue;
                }
                let metadata = member.v45_metadata.as_ref().ok_or(FormatError::InvalidArchive("revision-45 member metadata is missing"))?;
                if let Err(error) = replay_windows_descendant_metadata(root, &member.path, member.kind, metadata, options, diagnostics) {
                    if mode == IndexedRestoreMode::Ordinary {
                        return Err(error);
                    }
                    entry_outcomes.push(ArchiveEntryOutcome::from_error(
                        path.clone(),
                        ArchiveEntryStage::RestoreMetadata,
                        ArchiveEntryDisposition::RestoredWithDegradation,
                        error,
                    ));
                }
            }
            restored = planned.iter().filter_map(|(path, _, _)| diagnostics_by_path.remove(path).map(|diagnostics| (path.clone(), diagnostics))).collect();
        }
        #[cfg(target_os = "macos")]
        if options.restore_policy != crate::entry_metadata::RestorePolicy::Content {
            let restored_by_path = restored.iter().map(|(path, diagnostics)| (path.as_str(), diagnostics.clone())).collect::<BTreeMap<_, _>>();
            let successful_plan = planned.iter().filter(|(path, _, _)| restored_by_path.contains_key(path.as_str())).cloned().collect::<Vec<_>>();
            let mut successful_restored = successful_plan
                .iter()
                .filter_map(|(path, _entry, _member)| restored_by_path.get(path.as_str()).map(|diagnostics| (path.clone(), diagnostics.clone())))
                .collect::<Vec<_>>();
            restore_macos_clone_groups(root, &successful_plan, &mut successful_restored);
            restored = successful_restored;
        }
        for (path, diagnostics) in &restored {
            let degraded = diagnostics
                .iter()
                .filter(|diagnostic| {
                    !(diagnostic.operation == crate::tar_model::MetadataOperation::Plan
                        && diagnostic.status == crate::tar_model::MetadataDiagnosticStatus::Skipped)
                        && diagnostic.status != crate::tar_model::MetadataDiagnosticStatus::Materialized
                })
                .map(|diagnostic| diagnostic.message.as_str())
                .collect::<Vec<_>>();
            if !degraded.is_empty() {
                entry_outcomes.push(ArchiveEntryOutcome {
                    archive_path: path.clone(),
                    stage: ArchiveEntryStage::RestoreMetadata,
                    disposition: ArchiveEntryDisposition::RestoredWithDegradation,
                    cause: degraded.join("; "),
                    format_error: None,
                });
            }
        }
        Ok(IndexedRestoreResult::new(restored, entry_outcomes, policy_skips))
    }

    fn auxiliary_is_restored(class: crate::entry_metadata::RestoreClass, options: SafeExtractionOptions) -> bool {
        use crate::entry_metadata::{RestoreClass, RestorePolicy};
        match class {
            RestoreClass::None => false,
            RestoreClass::Portable => options.restore_policy != RestorePolicy::Content,
            RestoreClass::SameOs => matches!(options.restore_policy, RestorePolicy::SameOs | RestorePolicy::System),
            RestoreClass::System => options.restore_policy == RestorePolicy::System && options.system_authorized,
        }
    }

    fn decode_loaded_owned_tar_member(&self, shard: &IndexShard, file_index: usize, enforce_extraction_cap: bool) -> Result<OwnedTarMember, FormatError> {
        let mut scratch = PayloadReadScratch::new(self)?;
        self.decode_loaded_owned_tar_member_with_scratch(shard, file_index, enforce_extraction_cap, &mut scratch)
    }

    fn decode_loaded_owned_tar_member_with_scratch(
        &self,
        shard: &IndexShard,
        file_index: usize,
        enforce_extraction_cap: bool,
        scratch: &mut PayloadReadScratch,
    ) -> Result<OwnedTarMember, FormatError> {
        let file = shard.files.get(file_index).ok_or(FormatError::InvalidArchive("FileEntry index out of bounds"))?;
        // Enforce the per-file extraction cap for both extraction and metadata
        // inspection. Metadata inspection streams payload bytes into a discard
        // handler; extraction materializes them only when explicitly requested.
        self.validate_total_extraction_size(file.file_data_size)?;
        let expected_path = shard.file_path(file_index).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?;
        if !enforce_extraction_cap {
            let mut reader = DecodedTarMemberGroupReader::new(self, shard, file, scratch);
            let member = inspect_streaming_tar_member_group(
                &mut reader,
                StreamingMemberExpectation {
                    path: expected_path,
                    file_data_size: file.file_data_size,
                    file_flags: file.flags,
                    group_len: file.tar_member_group_size,
                    max_path_length: self.crypto_header.max_path_length,
                },
            )
            .map_err(ExtractError::into_format_error)?;
            return Ok(OwnedTarMember {
                path: member.path,
                kind: member.kind,
                data: Vec::new(),
                link_target: member.link_target,
                mode: member.mode,
                mtime: member.mtime,
                logical_size: member.logical_size,
                reparse_placeholder: member.reparse_placeholder,
                v45_metadata: Some(member.v45_metadata),
                diagnostics: member.diagnostics,
            });
        }
        let offset = file.offset_in_first_frame_plaintext as usize;
        let group_len = to_usize(file.tar_member_group_size, "FileEntry")?;
        let required_bytes = offset.checked_add(group_len).ok_or(FormatError::InvalidArchive("member group offset overflow"))?;

        let frames = frame_range_for_file(shard, file)?;
        let mut decoded = Vec::new();

        for frame in frames {
            let envelope = envelope_by_index(shard, frame.envelope_index)?;
            decoded.extend_from_slice(&scratch.decode_frame(self, envelope, frame, ParityReadPolicy::RepairOnly)?);
            if decoded.len() >= required_bytes {
                break;
            }
        }

        let group = slice(&decoded, offset, group_len, "FileEntry")?;
        let member = parse_tar_member_group(group, self.crypto_header.max_path_length)?;
        if member.path != expected_path {
            return Err(FormatError::InvalidArchive("tar member path does not match FileEntry path"));
        }
        if member.logical_size != file.file_data_size {
            return Err(FormatError::InvalidArchive("tar member size does not match FileEntry file_data_size"));
        }
        if member.v45_metadata.file_entry_flags != file.flags {
            return Err(FormatError::InvalidArchive("FileEntry flags do not match decoded member-group metadata"));
        }
        if enforce_extraction_cap {
            member.to_owned_member()
        } else {
            Ok(member.to_owned_metadata())
        }
    }

    fn metadata_limits(&self) -> MetadataLimits {
        metadata_limits(&self.crypto_header)
    }

    fn recompute_root_auth_material(&self, footer: &RootAuthFooterV1) -> Result<RootAuthMaterial, FormatError> {
        if footer.format_version != self.volume_header.format_version {
            return Err(FormatError::InvalidArchive("RootAuthFooter format_version differs from authenticated VolumeHeader"));
        }
        if footer.volume_format_rev != self.volume_header.volume_format_rev {
            return Err(FormatError::InvalidArchive("RootAuthFooter volume_format_rev differs from authenticated VolumeHeader"));
        }
        let format_version = self.volume_header.format_version;
        let volume_format_rev = self.volume_header.volume_format_rev;
        let footer_length = footer.footer_length()?;
        let root_auth_descriptor_digest = root_auth_descriptor_digest_for_revision(
            format_version,
            volume_format_rev,
            footer.authenticator_id,
            footer.signer_identity_type,
            &footer.signer_identity_bytes,
            u32::try_from(footer.authenticator_value.len()).map_err(|_| FormatError::InvalidArchive("RootAuthFooter authenticator length overflow"))?,
            footer_length,
        )?;
        let signer_identity_digest = signer_identity_digest(footer.signer_identity_type, &footer.signer_identity_bytes)?;
        let manifest_pre_hmac = manifest_footer_global_pre_hmac_bytes(&self.manifest_footer);
        let crypto_pre_hmac_len =
            self.crypto_header_bytes.len().checked_sub(CRYPTO_HEADER_HMAC_LEN).ok_or(FormatError::InvalidArchive("CryptoHeader is too short"))?;
        let critical_metadata_digest = critical_metadata_digest(CriticalMetadataDigestInputs {
            archive_uuid: self.volume_header.archive_uuid,
            session_id: self.volume_header.session_id,
            format_version,
            volume_format_rev,
            stripe_width: self.crypto_header.stripe_width,
            total_volumes: self.manifest_footer.total_volumes,
            compression_algo: self.crypto_header.compression_algo,
            aead_algo: self.crypto_header.aead_algo,
            fec_algo: self.crypto_header.fec_algo,
            kdf_algo: self.crypto_header.kdf_algo,
            crypto_header_pre_hmac_bytes: &self.crypto_header_bytes[..crypto_pre_hmac_len],
            chunk_size: self.crypto_header.chunk_size,
            envelope_target_size: self.crypto_header.envelope_target_size,
            block_size: self.crypto_header.block_size,
            fec_data_shards: self.crypto_header.fec_data_shards,
            fec_parity_shards: self.crypto_header.fec_parity_shards,
            index_fec_data_shards: self.crypto_header.index_fec_data_shards,
            index_fec_parity_shards: self.crypto_header.index_fec_parity_shards,
            index_root_fec_data_shards: self.crypto_header.index_root_fec_data_shards,
            index_root_fec_parity_shards: self.crypto_header.index_root_fec_parity_shards,
            volume_loss_tolerance: self.crypto_header.volume_loss_tolerance,
            bit_rot_buffer_pct: self.crypto_header.bit_rot_buffer_pct,
            has_dictionary: self.crypto_header.has_dictionary,
            manifest_footer_global_pre_hmac_bytes: &manifest_pre_hmac,
            index_root_first_block: self.manifest_footer.index_root_first_block,
            index_root_data_block_count: self.manifest_footer.index_root_data_block_count,
            index_root_parity_block_count: self.manifest_footer.index_root_parity_block_count,
            index_root_encrypted_size: self.manifest_footer.index_root_encrypted_size,
            index_root_decompressed_size: self.manifest_footer.index_root_decompressed_size,
            root_auth_descriptor_digest,
        })?;
        let index_root_plaintext = self.index_root.to_bytes();
        let index_digest = index_digest_for_revision(format_version, volume_format_rev, &index_root_plaintext)?;
        let shards = self.load_all_index_shards()?;
        let fec_layout_rows = self.root_auth_fec_layout_rows(&shards)?;
        let fec_layout_digest = fec_layout_digest_for_revision(format_version, volume_format_rev, &fec_layout_rows)?;
        let data_leaf_hashes = self.root_auth_data_block_leaf_hashes(&fec_layout_rows)?;
        let total_data_block_count = u64::try_from(data_leaf_hashes.len()).map_err(|_| FormatError::InvalidArchive("root-auth data block count overflow"))?;
        let data_block_merkle_root = data_block_merkle_root_from_leaf_hashes_for_revision(format_version, volume_format_rev, &data_leaf_hashes)?;
        let archive_root = archive_root_for_revision(ArchiveRootInputs {
            archive_uuid: self.volume_header.archive_uuid,
            session_id: self.volume_header.session_id,
            format_version,
            volume_format_rev,
            compression_algo: self.crypto_header.compression_algo,
            aead_algo: self.crypto_header.aead_algo,
            fec_algo: self.crypto_header.fec_algo,
            kdf_algo: self.crypto_header.kdf_algo,
            critical_metadata_digest,
            index_digest,
            fec_layout_digest,
            total_data_block_count,
            data_block_merkle_root,
            root_auth_descriptor_digest,
            signer_identity_digest,
        })?;
        Ok(RootAuthMaterial {
            critical_metadata_digest,
            index_digest,
            fec_layout_digest,
            data_block_merkle_root,
            signer_identity_digest,
            archive_root,
            total_data_block_count,
        })
    }

    fn root_auth_fec_layout_rows(&self, shards: &[IndexShard]) -> Result<Vec<FecLayoutObjectRow>, FormatError> {
        let mut rows = Vec::new();
        rows.push(FecLayoutObjectRow {
            object_class: 1,
            present: true,
            object_id: 0,
            first_block_index: self.manifest_footer.index_root_first_block,
            data_block_count: self.manifest_footer.index_root_data_block_count,
            parity_block_count: self.manifest_footer.index_root_parity_block_count,
            encrypted_size: self.manifest_footer.index_root_encrypted_size,
            plain_size: self.manifest_footer.index_root_decompressed_size,
        });
        if self.crypto_header.has_dictionary != 0 {
            rows.push(FecLayoutObjectRow {
                object_class: 2,
                present: true,
                object_id: 0,
                first_block_index: self.index_root.header.dictionary_first_block,
                data_block_count: self.index_root.header.dictionary_data_block_count,
                parity_block_count: self.index_root.header.dictionary_parity_block_count,
                encrypted_size: self.index_root.header.dictionary_encrypted_size,
                plain_size: self.index_root.header.dictionary_decompressed_size,
            });
        } else {
            rows.push(FecLayoutObjectRow {
                object_class: 2,
                present: false,
                object_id: 0,
                first_block_index: 0,
                data_block_count: 0,
                parity_block_count: 0,
                encrypted_size: 0,
                plain_size: 0,
            });
        }
        for entry in &self.index_root.shards {
            rows.push(FecLayoutObjectRow {
                object_class: 3,
                present: true,
                object_id: entry.shard_index,
                first_block_index: entry.first_block_index,
                data_block_count: entry.data_block_count,
                parity_block_count: entry.parity_block_count,
                encrypted_size: entry.encrypted_size,
                plain_size: entry.decompressed_size,
            });
        }
        let mut envelopes = BTreeMap::<u64, EnvelopeEntry>::new();
        for shard in shards {
            for envelope in &shard.envelopes {
                if let Some(existing) = envelopes.insert(envelope.envelope_index, envelope.clone()) {
                    if existing != *envelope {
                        return Err(FormatError::InvalidArchive("duplicate EnvelopeEntry rows do not match"));
                    }
                }
            }
        }
        for envelope in envelopes.values() {
            rows.push(FecLayoutObjectRow {
                object_class: 4,
                present: true,
                object_id: envelope.envelope_index,
                first_block_index: envelope.first_block_index,
                data_block_count: envelope.data_block_count,
                parity_block_count: envelope.parity_block_count,
                encrypted_size: envelope.encrypted_size,
                plain_size: envelope.plaintext_size,
            });
        }
        for entry in &self.index_root.directory_hint_shards {
            rows.push(FecLayoutObjectRow {
                object_class: 5,
                present: true,
                object_id: entry.hint_shard_index,
                first_block_index: entry.first_block_index,
                data_block_count: entry.data_block_count,
                parity_block_count: entry.parity_block_count,
                encrypted_size: entry.encrypted_size,
                plain_size: entry.decompressed_size,
            });
        }
        Ok(rows)
    }

    fn fec_object_class_shape(&self, object_class: u8) -> Result<(BlockKind, BlockKind, u16, u16), FormatError> {
        match object_class {
            1 => Ok((
                BlockKind::IndexRootData,
                BlockKind::IndexRootParity,
                self.crypto_header.index_root_fec_data_shards,
                self.crypto_header.index_root_fec_parity_shards,
            )),
            2 => Ok((
                BlockKind::DictionaryData,
                BlockKind::DictionaryParity,
                self.crypto_header.index_root_fec_data_shards,
                self.crypto_header.index_root_fec_parity_shards,
            )),
            3 => Ok((
                BlockKind::IndexShardData,
                BlockKind::IndexShardParity,
                self.crypto_header.index_fec_data_shards,
                self.crypto_header.index_fec_parity_shards,
            )),
            4 => Ok((BlockKind::PayloadData, BlockKind::PayloadParity, self.crypto_header.fec_data_shards, self.crypto_header.fec_parity_shards)),
            5 => Ok((
                BlockKind::DirectoryHintData,
                BlockKind::DirectoryHintParity,
                self.crypto_header.index_fec_data_shards,
                self.crypto_header.index_fec_parity_shards,
            )),
            _ => Err(FormatError::InvalidArchive("unknown root-auth FEC row class")),
        }
    }

    fn root_auth_data_block_leaf_hashes(&self, rows: &[FecLayoutObjectRow]) -> Result<Vec<[u8; 32]>, FormatError> {
        let block_provider = self.block_provider();
        let present_rows = rows.iter().filter(|row| row.present).collect::<Vec<_>>();
        let chunks = parallel_map_ref(&present_rows, self.options.jobs, |row| {
            let row = **row;
            let (data_kind, parity_kind, data_max, parity_max) = self.fec_object_class_shape(row.object_class)?;
            let extent = ObjectExtent {
                first_block_index: row.first_block_index,
                data_block_count: row.data_block_count,
                parity_block_count: row.parity_block_count,
                encrypted_size: row.encrypted_size,
            };
            let repaired =
                load_repaired_object_data_shards_from_parts(&block_provider, &self.crypto_header, extent, data_kind, parity_kind, data_max, parity_max)?;
            let mut leaves = Vec::new();
            for (offset, payload) in repaired.into_iter().enumerate() {
                let block_index = checked_u64_add(row.first_block_index, offset as u64, "root-auth data block")?;
                let flags = if offset + 1 == row.data_block_count as usize { 0x01 } else { 0 };
                let hash = data_block_merkle_leaf_hash_for_revision(
                    self.volume_header.format_version,
                    self.volume_header.volume_format_rev,
                    block_index,
                    data_kind,
                    flags,
                    &payload,
                )?;
                leaves.push((block_index, hash));
            }
            Ok(leaves)
        })?;
        let mut leaves = Vec::new();
        for mut chunk in chunks {
            leaves.append(&mut chunk);
        }
        leaves.sort_by_key(|(block_index, _)| *block_index);
        Ok(leaves.into_iter().map(|(_, hash)| hash).collect())
    }

    fn validate_total_extraction_size(&self, logical_size: u64) -> Result<(), FormatError> {
        let cap = total_extraction_size_cap(self.options, self.observed_archive_bytes);
        if logical_size > cap {
            return Err(FormatError::ReaderUnsupported("total extraction size exceeds configured cap"));
        }
        Ok(())
    }

    fn new_payload_decompressor(&self) -> Result<zstd::bulk::Decompressor<'static>, FormatError> {
        match &self.payload_dictionary {
            Some(dictionary) => zstd::bulk::Decompressor::with_dictionary(dictionary),
            None => zstd::bulk::Decompressor::new(),
        }
        .map_err(|_| FormatError::ZstdDecompressionFailure)
    }

    fn decompress_payload_frame_with(
        &self,
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        compressed: &[u8],
        decompressed_size: u32,
    ) -> Result<Vec<u8>, FormatError> {
        validate_exact_zstd_frame(compressed)?;
        // Bound the allocation before zstd sees the untrusted size: the writer frames
        // payloads at envelope_target_size (≤ READER_MAX_ENVELOPE_TARGET_SIZE) before
        // compression, so any larger declared frame is corrupt or hostile.
        if decompressed_size as u64 > READER_MAX_ENVELOPE_TARGET_SIZE as u64 {
            return Err(FormatError::ReaderResourceLimitExceeded {
                field: "FrameEntry.decompressed_size",
                cap: READER_MAX_ENVELOPE_TARGET_SIZE as u64,
                actual: decompressed_size as u64,
            });
        }
        let expected = decompressed_size as usize;
        let decoded = decompressor.decompress(compressed, expected).map_err(|_| FormatError::ZstdDecompressionFailure)?;
        if decoded.len() != expected {
            return Err(FormatError::ZstdDecompressedSizeMismatch { expected, actual: decoded.len() });
        }
        Ok(decoded)
    }

    fn validate_encrypted_object_block_ranges(&self, envelopes: &BTreeMap<u64, EnvelopeEntry>) -> Result<(), FormatError> {
        let mut ranges = Vec::new();
        ranges.push(object_block_range(
            self.manifest_footer.index_root_first_block,
            self.manifest_footer.index_root_data_block_count,
            self.manifest_footer.index_root_parity_block_count,
            "IndexRoot",
        )?);
        for shard in &self.index_root.shards {
            ranges.push(object_block_range(shard.first_block_index, shard.data_block_count, shard.parity_block_count, "IndexShard")?);
        }
        for hint in &self.index_root.directory_hint_shards {
            ranges.push(object_block_range(hint.first_block_index, hint.data_block_count, hint.parity_block_count, "DirectoryHintShardEntry")?);
        }
        if self.crypto_header.has_dictionary != 0 {
            ranges.push(object_block_range(
                self.index_root.header.dictionary_first_block,
                self.index_root.header.dictionary_data_block_count,
                self.index_root.header.dictionary_parity_block_count,
                "dictionary",
            )?);
        }
        for envelope in envelopes.values() {
            ranges.push(object_block_range(envelope.first_block_index, envelope.data_block_count, envelope.parity_block_count, "EnvelopeEntry")?);
        }
        validate_non_overlapping_object_ranges(&mut ranges)?;
        if let Some(source) = &self.lazy_blocks {
            if source.is_complete_volume_set() {
                validate_exact_coverage_ranges_u64(
                    &mut ranges,
                    source.total_block_count()?,
                    "encrypted object block ranges do not cover complete archive exactly",
                )?;
            }
        }
        Ok(())
    }
}

impl<'a> DecodedTarMemberGroupReader<'a> {
    fn new(archive: &'a OpenedArchive, shard: &'a IndexShard, file: &'a FileEntry, scratch: &'a mut PayloadReadScratch) -> Self {
        Self {
            archive,
            shard,
            file,
            scratch,
            next_frame_offset: 0,
            current_frame: Vec::new(),
            current_frame_offset: 0,
            remaining_group_bytes: file.tar_member_group_size,
        }
    }

    fn ensure_frame_available(&mut self) -> Result<(), ExtractError> {
        while self.current_frame_offset >= self.current_frame.len() {
            if self.next_frame_offset >= self.file.frame_count as u64 {
                return Err(FormatError::InvalidArchive("tar member group exceeds frame range").into());
            }
            let frame_index =
                self.file.first_frame_index.checked_add(self.next_frame_offset).ok_or(FormatError::InvalidArchive("FileEntry frame range overflow"))?;
            let frame = frame_by_index(self.shard, frame_index)?;
            let envelope = envelope_by_index(self.shard, frame.envelope_index)?;
            let decoded = self.scratch.decode_frame(self.archive, envelope, frame, ParityReadPolicy::RepairOnly)?;
            let offset = if self.next_frame_offset == 0 { self.file.offset_in_first_frame_plaintext as usize } else { 0 };
            if offset > decoded.len() {
                return Err(FormatError::InvalidArchive("offset in first frame is outside the first referenced frame").into());
            }
            self.next_frame_offset += 1;
            self.current_frame = decoded;
            self.current_frame_offset = offset;
        }
        Ok(())
    }
}

impl TarMemberGroupReader for DecodedTarMemberGroupReader<'_> {
    fn read_some_member_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ExtractError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining_group_bytes == 0 {
            return Ok(0);
        }
        self.ensure_frame_available()?;
        let available = self.current_frame.len() - self.current_frame_offset;
        let len = available.min(buf.len()).min(to_usize(self.remaining_group_bytes, "FileEntry")?);
        if len == 0 {
            return Err(FormatError::InvalidArchive("tar member group exceeds frame range").into());
        }
        buf[..len].copy_from_slice(&self.current_frame[self.current_frame_offset..self.current_frame_offset + len]);
        self.current_frame_offset += len;
        self.remaining_group_bytes -= len as u64;
        Ok(len)
    }
}

pub(crate) fn frame_by_index(shard: &IndexShard, frame_index: u64) -> Result<&FrameEntry, FormatError> {
    shard
        .frames
        .binary_search_by_key(&frame_index, |entry| entry.frame_index)
        .map(|idx| &shard.frames[idx])
        .map_err(|_| FormatError::InvalidArchive("FileEntry references missing FrameEntry"))
}

pub(crate) fn envelope_by_index(shard: &IndexShard, envelope_index: u64) -> Result<&EnvelopeEntry, FormatError> {
    shard
        .envelopes
        .binary_search_by_key(&envelope_index, |entry| entry.envelope_index)
        .map(|idx| &shard.envelopes[idx])
        .map_err(|_| FormatError::InvalidArchive("FrameEntry references missing EnvelopeEntry"))
}

pub(crate) fn final_index_entry_winners(shards: &[IndexShard]) -> Result<BTreeMap<String, WinningIndexEntry>, FormatError> {
    let mut final_entries = BTreeMap::<String, WinningIndexEntry>::new();
    for (shard_index, shard) in shards.iter().enumerate() {
        for (idx, file) in shard.files.iter().enumerate() {
            let path = utf8_path(shard.file_path(idx).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?)?;
            let start = shard.tar_member_group_start(idx).ok_or(FormatError::InvalidArchive("FileEntry tar member start is missing"))?;
            if let Some(winner) = final_entries.get_mut(&path) {
                if start >= winner.start {
                    winner.start = start;
                    winner.file_data_size = file.file_data_size;
                    winner.shard_index = shard_index;
                    winner.file_index = idx;
                }
            } else {
                final_entries.insert(path, WinningIndexEntry { start, file_data_size: file.file_data_size, shard_index, file_index: idx });
            }
        }
    }
    Ok(final_entries)
}

pub(crate) fn archive_index_entry_from_loaded_file(shard: &IndexShard, file_index: usize) -> Result<ArchiveIndexEntry, FormatError> {
    let path = utf8_path(shard.file_path(file_index).ok_or(FormatError::InvalidArchive("FileEntry path is missing"))?)?;
    archive_index_entry_from_loaded_file_with_path(path, shard, file_index)
}

pub(crate) fn archive_index_entry_from_loaded_file_with_path(path: String, shard: &IndexShard, file_index: usize) -> Result<ArchiveIndexEntry, FormatError> {
    let file = shard.files.get(file_index).ok_or(FormatError::InvalidArchive("FileEntry index out of bounds"))?;
    let layout = archive_index_entry_layout(shard, file)?;

    let resolve_string = |offset: u32, len: u32| -> Result<Option<String>, FormatError> {
        if len == 0 {
            return Ok(None);
        }
        let end = offset.checked_add(len).ok_or(FormatError::InvalidArchive("String pool offset overflow"))?;
        let bytes = shard.string_pool.get(offset as usize..end as usize).ok_or(FormatError::InvalidArchive("String pool out of bounds"))?;
        Ok(Some(String::from_utf8(bytes.to_vec()).map_err(|_| FormatError::InvalidArchive("Invalid UTF-8 in string pool"))?))
    };

    Ok(ArchiveIndexEntry {
        name: archive_entry_name(&path),
        path,
        file_data_size: file.file_data_size,
        flags: file.flags,
        path_hash: file.path_hash,
        tar_member_group_size: file.tar_member_group_size,
        first_frame_index: file.first_frame_index,
        frame_count: file.frame_count,
        offset_in_first_frame_plaintext: file.offset_in_first_frame_plaintext,
        layout,
        kind: TarEntryKind::from_u8(file.kind),
        mtime: ArchiveTimestamp::new(file.mtime_sec, file.mtime_nsec),
        created: if (file.metadata_flags & 1) != 0 { Some(ArchiveTimestamp::new(file.created_sec, file.created_nsec)) } else { None },
        accessed: if (file.metadata_flags & 2) != 0 { Some(ArchiveTimestamp::new(file.accessed_sec, file.accessed_nsec)) } else { None },
        mode: file.mode,
        attributes: if (file.metadata_flags & 4) != 0 { Some(file.attributes) } else { None },
        uid: if file.uid == u64::MAX { None } else { Some(file.uid) },
        gid: if file.gid == u64::MAX { None } else { Some(file.gid) },
        uname: resolve_string(file.uname_offset, file.uname_length)?,
        gname: resolve_string(file.gname_offset, file.gname_length)?,
        link_target: resolve_string(file.link_target_offset, file.link_target_length)?,
    })
}

pub(crate) fn archive_index_entry_layout(shard: &IndexShard, file: &FileEntry) -> Result<ArchiveIndexEntryLayout, FormatError> {
    let frames = frame_range_for_file(shard, file)?;
    if let [frame] = frames {
        let envelope = envelope_by_index(shard, frame.envelope_index)?;
        return Ok(ArchiveIndexEntryLayout {
            compressed_size: frame.compressed_size as u64,
            decompressed_frame_size: frame.decompressed_size as u64,
            envelope_count: 1,
            first_envelope_index: Some(envelope.envelope_index),
            last_envelope_index: Some(envelope.envelope_index),
            first_payload_block_index: Some(envelope.first_block_index),
            payload_data_block_count: envelope.data_block_count as u64,
            payload_parity_block_count: envelope.parity_block_count as u64,
            payload_encrypted_size: envelope.encrypted_size as u64,
        });
    }

    let mut compressed_size = 0u64;
    let mut decompressed_frame_size = 0u64;
    let mut envelope_indexes = BTreeSet::new();

    for frame in frames {
        compressed_size = checked_u64_add(compressed_size, frame.compressed_size as u64, "ArchiveIndexEntry.compressed_size")?;
        decompressed_frame_size = checked_u64_add(decompressed_frame_size, frame.decompressed_size as u64, "ArchiveIndexEntry.decompressed_frame_size")?;
        envelope_indexes.insert(frame.envelope_index);
    }

    let mut first_payload_block_index = None::<u64>;
    let mut payload_data_block_count = 0u64;
    let mut payload_parity_block_count = 0u64;
    let mut payload_encrypted_size = 0u64;

    for envelope_index in &envelope_indexes {
        let envelope = envelope_by_index(shard, *envelope_index)?;
        first_payload_block_index =
            Some(first_payload_block_index.map(|existing| existing.min(envelope.first_block_index)).unwrap_or(envelope.first_block_index));
        payload_data_block_count = checked_u64_add(payload_data_block_count, envelope.data_block_count as u64, "ArchiveIndexEntry.payload_data_block_count")?;
        payload_parity_block_count =
            checked_u64_add(payload_parity_block_count, envelope.parity_block_count as u64, "ArchiveIndexEntry.payload_parity_block_count")?;
        payload_encrypted_size = checked_u64_add(payload_encrypted_size, envelope.encrypted_size as u64, "ArchiveIndexEntry.payload_encrypted_size")?;
    }

    Ok(ArchiveIndexEntryLayout {
        compressed_size,
        decompressed_frame_size,
        envelope_count: u32::try_from(envelope_indexes.len()).map_err(|_| FormatError::InvalidArchive("ArchiveIndexEntry envelope count overflow"))?,
        first_envelope_index: envelope_indexes.iter().next().copied(),
        last_envelope_index: envelope_indexes.iter().next_back().copied(),
        first_payload_block_index,
        payload_data_block_count,
        payload_parity_block_count,
        payload_encrypted_size,
    })
}

pub(crate) fn archive_entry_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_owned()
}

/// Re-establish APFS clone sharing once every selected member is on disk.
///
/// A post-pass by design: §16.11 classes the hint "optimization only; never
/// applied as authority", so the bytes are already correct before this runs.
/// That keeps it out of the extraction ordering, where it would have to
/// interleave with hardlink and directory sequencing for no correctness gain.
///
/// Failure is storage-layout degradation, never an error: the tree simply
/// restores unshared, which is what happens today on every non-APFS destination.
#[cfg(target_os = "macos")]
fn restore_macos_clone_groups(
    root: &std::path::Path,
    planned: &[(String, WinningIndexEntry, OwnedTarMember)],
    restored: &mut [(String, Vec<MetadataDiagnostic>)],
) {
    use std::collections::BTreeMap;

    let mut groups: BTreeMap<String, Vec<crate::macos_metadata::CloneMember>> = BTreeMap::new();
    for (_, _, member) in planned {
        if member.kind != TarEntryKind::Regular || member.reparse_placeholder {
            continue;
        }
        let Some(metadata) = member.v45_metadata.as_ref() else { continue };
        let Some(value) = metadata.primary_records.get("TZAP.macos.clone-group") else { continue };
        let Ok(group) = std::str::from_utf8(value) else { continue };
        // Resolve through the same no-follow traversal the rest of restore uses,
        // rather than joining the archive path onto the root. A member that will
        // not resolve safely is simply left unshared: the hint is optimization
        // only, so dropping it costs nothing and is never worth relaxing a path
        // check for.
        let Ok(resolved) = crate::tar_model::restore::existing_safe_regular_path(root, &member.path) else { continue };
        let (parent, leaf) = resolved.into_parts();
        groups.entry(group.to_owned()).or_default().push(crate::macos_metadata::CloneMember::new(std::sync::Arc::new(parent), leaf));
    }
    if groups.is_empty() {
        return;
    }

    for outcome in crate::macos_metadata::restore_clone_groups(&groups) {
        let crate::macos_metadata::CloneRestoreOutcome::NotShared { reason, shared, .. } = outcome else {
            continue;
        };
        // Say how far the group got. "Could not be recreated" on a group where
        // three of four partners were re-shared reads as if nothing happened.
        let extent = if shared == 0 { String::new() } else { format!("; {shared} partner(s) were shared before it stopped") };
        // Attach the degradation to the first restored entry: it describes the
        // tree's storage layout, not any single member's content.
        //
        // The reason travels with it. "Could not be recreated" alone cannot be
        // acted on, and the reasons are not interchangeable: a destination with
        // no clone support is expected and needs no attention, while "restored
        // clone partners differ; refusing to overwrite" says the two members came
        // out of the archive holding different bytes, which does.
        if let Some((path, diagnostics)) = restored.first_mut() {
            diagnostics.push(MetadataDiagnostic::new(
                path.as_bytes(),
                "macos-backup-v1",
                "clone-group",
                crate::tar_model::MetadataOperation::Restore,
                crate::tar_model::MetadataDiagnosticStatus::Skipped,
                format!("APFS clone sharing could not be recreated ({reason}){extent}; logical bytes are unaffected"),
            ));
        }
    }
}
